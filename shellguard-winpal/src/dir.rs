//! One open directory and single filenames inside it.
//!
//! Win32 path functions resolve a whole path again on every call. Use the
//! native API here, which opens a name relative to an open directory.

use crate::{
    check,
    fs::{self, Private, invalid},
    security::{self, Rule},
};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    mem::offset_of,
    os::windows::{
        ffi::OsStrExt,
        fs::MetadataExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
            FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformation,
            NtCreateFile, NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{
            NTSTATUS, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, STATUS_SUCCESS, UNICODE_STRING,
        },
        Storage::FileSystem::{
            DELETE, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_SHARE_NONE,
            FILE_SHARE_READ, FileDispositionInfo, SetFileInformationByHandle,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

fn status(code: NTSTATUS) -> io::Result<()> {
    if code == STATUS_SUCCESS {
        return Ok(());
    }
    // SAFETY: this translates a number and has no other effect.
    let error = unsafe { RtlNtStatusToDosError(code) };
    Err(io::Error::from_raw_os_error(error as i32))
}

/// Require one ordinary filename that means the same thing to every program.
/// The native API would accept names that Win32 maps to a device, to another
/// stream, or to a file without the trailing dots and spaces.
pub fn check_leaf(name: &OsStr) -> io::Result<()> {
    let bad = || invalid("expected one filename");
    let units: Vec<u16> = name.encode_wide().collect();
    let special = |c: u16| c < 32 || br#"\/:*?"<>|"#.iter().any(|&b| u16::from(b) == c);
    if units.is_empty() || units.len() > 255 || units.iter().any(|&c| special(c)) {
        return Err(bad());
    }
    if matches!(units.last(), Some(&c) if c == u16::from(b'.') || c == u16::from(b' ')) {
        return Err(bad());
    }
    let text = String::from_utf16_lossy(&units).to_uppercase();
    let stem = text.split('.').next().unwrap_or_default().trim_end();
    let numbered = |prefix| {
        stem.strip_prefix(prefix).is_some_and(|n: &str| {
            let mut n = n.chars();
            matches!(n.next(), Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'))
                && n.next().is_none()
        })
    };
    if matches!(stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || numbered("COM")
        || numbered("LPT")
    {
        return Err(bad());
    }
    Ok(())
}

/// An open directory. Nobody can rename or delete it while this is open.
pub struct Dir(File);

impl Dir {
    /// Walk to the parent of a local path without following links. Check who
    /// may replace each ancestor. Return the open parent and the filename.
    pub fn select(path: &Path) -> io::Result<(Self, OsString)> {
        let name = path
            .file_name()
            .ok_or_else(|| invalid("missing filename"))?;
        // `file_name` ignores a trailing separator or `\.`.
        let units: Vec<u16> = path.as_os_str().encode_wide().collect();
        let leaf: Vec<u16> = name.encode_wide().collect();
        if !units.ends_with(&leaf) {
            return Err(invalid("expected one filename"));
        }
        check_leaf(name)?;
        let path = fs::absolute(path)?;
        let parent = path.parent().ok_or_else(|| invalid("missing directory"))?;
        let mut held = fs::walk(parent)?;
        let dir = held.pop().ok_or_else(|| invalid("missing directory"))?;
        Ok((Self(dir), name.to_owned()))
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    /// Require that no other account can add, replace or remove files here.
    pub fn check(&self) -> io::Result<()> {
        security::check(&self.0, Rule::ReadOnly)
    }

    fn open(
        &self,
        name: &OsStr,
        access: u32,
        share: u32,
        disposition: u32,
        private: Option<&Private>,
    ) -> io::Result<File> {
        check_leaf(name)?;
        let mut name: Vec<u16> = name.encode_wide().collect();
        let bytes = (name.len() * 2) as u16;
        let name = UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: name.as_mut_ptr(),
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: self.0.as_raw_handle(),
            ObjectName: &name,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: private.map_or(ptr::null(), |p| p.descriptor().cast()),
            SecurityQualityOfService: ptr::null(),
        };
        let mut handle = ptr::null_mut();
        let mut result = IO_STATUS_BLOCK::default();
        // SAFETY: every pointer refers to a live local or to `private`. A
        // synchronous open writes its outputs before returning.
        status(unsafe {
            NtCreateFile(
                &mut handle,
                access,
                &attributes,
                &mut result,
                ptr::null(),
                FILE_ATTRIBUTE_NORMAL,
                share,
                disposition,
                FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
                ptr::null(),
                0,
            )
        })?;
        // SAFETY: a successful call returned a new handle that we alone own.
        let file = unsafe { File::from_raw_handle(handle) };
        if !fs::is_disk(&file)
            || file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(invalid("expected a regular file"));
        }
        Ok(file)
    }

    /// Open an existing regular file for reading. Until it is closed nobody
    /// can write to it, rename it or delete it.
    pub fn read(&self, name: &OsStr) -> io::Result<File> {
        self.open(name, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_OPEN, None)
    }

    /// Create a private file under a temporary name. Windows deletes it when
    /// the last handle closes, even after a crash, unless it is published.
    pub fn stage(&self, name: &OsStr) -> io::Result<(Staged, File)> {
        let private = Private::new("")?;
        // open() checks the new file's attributes for reparse points.
        let access = FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE;
        let file = self.open(name, access, FILE_SHARE_NONE, FILE_CREATE, Some(&private))?;
        let staged = Staged(file);
        staged.expendable(true)?;
        let writer = staged.0.try_clone()?;
        Ok((staged, writer))
    }
}

/// The authority to give one staged file its final name.
pub struct Staged(File);

impl Staged {
    fn expendable(&self, delete: bool) -> io::Result<()> {
        let info = FILE_DISPOSITION_INFO { DeleteFile: delete };
        // SAFETY: the handle has DELETE access. The input has the type and
        // size that this class requires.
        check(unsafe {
            SetFileInformationByHandle(
                self.0.as_raw_handle(),
                FileDispositionInfo,
                (&raw const info).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        })
    }

    /// Rename the file within `dir`, the directory that staged it. Fail if
    /// the name is taken.
    pub fn publish(self, dir: &Dir, name: &OsStr) -> io::Result<()> {
        check_leaf(name)?;
        let name: Vec<u16> = name.encode_wide().collect();
        let start = offset_of!(FILE_RENAME_INFORMATION, FileName);
        let len = (start + name.len() * 2).max(size_of::<FILE_RENAME_INFORMATION>());
        let mut info = vec![0u64; len.div_ceil(8)];
        let header = info.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
        // SAFETY: the zeroed buffer is aligned and long enough for the header
        // and the name. The remaining zero means no replacement. Both handles
        // stay open until the call below returns.
        unsafe {
            (*header).RootDirectory = dir.0.as_raw_handle();
            (*header).FileNameLength = (name.len() * 2) as u32;
            header
                .cast::<u8>()
                .add(start)
                .cast::<u16>()
                .copy_from_nonoverlapping(name.as_ptr(), name.len());
        }
        self.expendable(false)?;
        let mut result = IO_STATUS_BLOCK::default();
        // SAFETY: the handle has DELETE access and is synchronous. The buffer
        // holds `len` initialized bytes.
        let renamed = status(unsafe {
            NtSetInformationFile(
                self.0.as_raw_handle(),
                &mut result,
                info.as_ptr().cast(),
                len as u32,
                FileRenameInformation,
            )
        });
        if renamed.is_err() {
            let _ = self.expendable(true);
        }
        renamed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::tests::Scratch;
    use std::io::{Read, Write};

    #[test]
    fn ambiguous_names_are_rejected() {
        for name in [
            "",
            ".",
            "..",
            "a\\b",
            "a/b",
            "a:b",
            "a.",
            "a ",
            "a*",
            "a?",
            "\"",
            "<",
            ">",
            "|",
            "a\0",
            "a\n",
            "NUL",
            "nul.txt",
            "con",
            "Com1",
            "lpt9.x",
            "COM\u{b2}",
            "aux .c",
            "conin$",
        ] {
            assert!(check_leaf(name.as_ref()).is_err(), "{name:?}");
        }
        for name in ["a", ".a", "a b", "null", "com", "com10", "com1a", "\u{e9}"] {
            check_leaf(name.as_ref()).unwrap();
        }
    }

    #[test]
    fn a_staged_file_is_published_once_or_removed() -> io::Result<()> {
        let temp = Scratch::new()?;
        let (dir, leaf) = Dir::select(&temp.0.join("out"))?;
        dir.check()?;
        let count = || std::fs::read_dir(&temp.0).unwrap().count();

        // Nobody can open the temporary name, and closing it removes it.
        let (staged, mut file) = dir.stage("tmp".as_ref())?;
        file.write_all(b"x")?;
        assert!(File::open(temp.0.join("tmp")).is_err());
        drop(staged);
        file.write_all(b"y")?;
        drop(file);
        assert_eq!(count(), 0);

        let (staged, mut file) = dir.stage("tmp".as_ref())?;
        file.write_all(b"data")?;
        drop(file);
        assert!(!temp.0.join("out").exists());
        staged.publish(&dir, &leaf)?;
        let mut text = String::new();
        dir.read(&leaf)?.read_to_string(&mut text)?;
        assert_eq!(text, "data");
        assert_eq!(count(), 1);

        // A taken name keeps its contents and the temporary file goes away.
        let (staged, file) = dir.stage("tmp".as_ref())?;
        drop(file);
        let error = staged.publish(&dir, &leaf).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(temp.0.join("out"))?, b"data");
        assert_eq!(count(), 1);
        Ok(())
    }

    #[test]
    fn an_open_directory_and_source_cannot_be_replaced() -> io::Result<()> {
        let temp = Scratch::new()?;
        let parent = temp.0.join("dir");
        fs::create_private_dir(&parent)?;
        std::fs::write(parent.join("in"), b"x")?;
        let (dir, leaf) = Dir::select(&parent.join("in"))?;
        assert!(std::fs::rename(&parent, temp.0.join("moved")).is_err());
        let source = dir.read(&leaf)?;
        assert!(std::fs::write(parent.join("in"), b"y").is_err());
        assert!(std::fs::remove_file(parent.join("in")).is_err());
        drop((source, dir));
        std::fs::rename(&parent, temp.0.join("moved"))?;
        assert!(Dir::select(&temp.0.join("moved\\in\\")).is_err());
        assert!(Dir::select(&temp.0.join("moved\\..\\in")).is_err());
        assert!(Dir::select(r"\\localhost\c$\in".as_ref()).is_err());
        Ok(())
    }
}
