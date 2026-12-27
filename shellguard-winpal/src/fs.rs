//! Open trusted files and create private ones.

use crate::{
    check,
    identity::User,
    security::{self, Rule},
};
use std::{
    env,
    ffi::{OsStr, c_void},
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_TYPE_DISK, GetFileType, READ_CONTROL, SYNCHRONIZE,
    },
};

pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// True for a file on a disk, as opposed to a console, pipe or device.
pub fn is_disk(file: impl std::os::windows::io::AsHandle) -> bool {
    // SAFETY: the handle is borrowed for the duration of the call.
    unsafe { GetFileType(file.as_handle().as_raw_handle()) == FILE_TYPE_DISK }
}

fn open(path: &Path, directory: bool) -> io::Result<File> {
    // Ask for data access so our share mode counts. Without FILE_SHARE_DELETE
    // nobody can rename or delete this object while the handle is open.
    let mut options = OpenOptions::new();
    options
        .access_mode(FILE_GENERIC_READ)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    let file = options.open(path)?;
    if !is_disk(&file) {
        return Err(invalid("expected a file on disk"));
    }
    let attributes = file.metadata()?.file_attributes();
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid("links are not allowed in key paths"));
    }
    if (attributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
        return Err(invalid("key must be a regular file in a directory"));
    }
    Ok(file)
}

/// Make a local path absolute without resolving `..`, which could cross a
/// link. Reject network shares, device paths and alternate data streams.
pub(crate) fn absolute(path: &Path) -> io::Result<PathBuf> {
    let path = if path.is_absolute() {
        path.to_owned()
    } else if path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))) {
        return Err(invalid("expected an absolute or relative path"));
    } else {
        env::current_dir()?.join(path)
    };
    for part in path.components() {
        match part {
            Component::Prefix(p)
                if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) => {}
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) if !name.encode_wide().any(|c| c == u16::from(b':')) => {}
            Component::ParentDir => {
                return Err(invalid("parent traversal is not allowed in key paths"));
            }
            _ => return Err(invalid("expected a path on a local disk")),
        }
    }
    Ok(path)
}

/// Open and check a directory and all its ancestors, outermost first.
///
/// Hold each one open during the walk. Windows then refuses to rename or
/// delete any of them, so each longer path still starts with the directories
/// already checked.
pub(crate) fn walk(parent: &Path) -> io::Result<Vec<File>> {
    let mut held = Vec::new();
    let mut ancestors: Vec<_> = parent.ancestors().collect();
    ancestors.reverse();
    for dir in ancestors.iter().filter(|p| p.has_root()) {
        let last = *dir == parent;
        let handle = open(dir, true)?;
        security::check(&handle, if last { Rule::ReadOnly } else { Rule::Ancestor })?;
        held.push(handle);
    }
    Ok(held)
}

/// Open an existing file below trusted directories without following links.
pub fn open_trusted(path: &Path, rule: Rule) -> io::Result<File> {
    let path = absolute(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("missing key directory"))?;
    let _held = walk(parent)?;
    let file = open(&path, false)?;
    security::check(&file, rule)?;
    Ok(file)
}

pub(crate) fn wide(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = text.encode_wide().collect();
    if wide.contains(&0) {
        return Err(invalid("NUL in path"));
    }
    wide.push(0);
    Ok(wide)
}

/// A protected access list for the current user and SYSTEM. It inherits
/// nothing from the parent directory.
pub(crate) struct Private(*mut c_void);

impl Private {
    pub(crate) fn new(inherit: &str) -> io::Result<Self> {
        let sid = User::current()?.to_sddl();
        let sddl = format!("D:P(A;{inherit};FA;;;{sid})(A;{inherit};FA;;;SY)");
        let sddl = wide(OsStr::new(&sddl))?;
        let mut descriptor = ptr::null_mut();
        // SAFETY: the string is NUL-terminated and the output is writable.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        })?;
        Ok(Self(descriptor))
    }

    pub(crate) fn descriptor(&self) -> *mut c_void {
        self.0
    }

    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        // SAFETY: the conversion allocated this block and we free it once.
        unsafe { LocalFree(self.0) };
    }
}

fn create(path: &Path, access: u32) -> io::Result<File> {
    let private = Private::new("")?;
    let attributes = private.attributes();
    let path = wide(path.as_os_str())?;
    // SAFETY: the path is NUL-terminated. The attributes and the descriptor
    // they point to outlive the call.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful call returned a new handle that we alone own.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Create a new file that only the current user and SYSTEM can open. Set
/// the access list at creation so no permissive interval exists.
pub fn create_private(path: &Path) -> io::Result<File> {
    create(path, GENERIC_WRITE)
}

/// Append to an existing regular file, or create a private one. Never
/// follow a link in the last component.
pub fn append_private(path: &Path) -> io::Result<File> {
    const ACCESS: u32 = FILE_APPEND_DATA | SYNCHRONIZE | READ_CONTROL;
    match create(path, ACCESS) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        result => return result,
    }
    // Attribute access is always granted to a caller that can list the parent.
    let file = OpenOptions::new()
        .access_mode(ACCESS | windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if !is_disk(&file) || file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid("log must be a regular file"));
    }
    Ok(file)
}

/// Create a directory and any missing parents, all private to this user.
/// Then require that no other account can write to the final directory.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let path = absolute(path)?;
    let private = Private::new("OICI")?;
    let attributes = private.attributes();
    let mut missing: Vec<_> = path.ancestors().take_while(|p| !p.is_dir()).collect();
    while let Some(dir) = missing.pop() {
        let name = wide(dir.as_os_str())?;
        // SAFETY: the path is NUL-terminated. The attributes and the
        // descriptor they point to outlive the call.
        let result = check(unsafe { CreateDirectoryW(name.as_ptr(), &attributes) });
        if let Err(e) = result
            && e.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32)
        {
            return Err(e);
        }
    }
    security::check(open(&path, true)?, Rule::ReadOnly)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{
        fs,
        io::{Read, Write},
        process::Command,
        sync::atomic::{AtomicU32, Ordering},
    };

    pub(crate) struct Scratch(pub(crate) PathBuf);

    impl Scratch {
        pub(crate) fn new() -> io::Result<Self> {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = env::temp_dir().join(format!("sg-winpal-{}-{n}", std::process::id()));
            create_private_dir(&dir)?;
            Ok(Self(dir))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    // S-1-1-0 is Everyone in every display language.
    fn grant_everyone(path: &Path, access: &str) {
        let status = Command::new("icacls")
            .arg(path)
            .args(["/grant", &format!("*S-1-1-0:{access}")])
            .output()
            .unwrap();
        assert!(status.status.success(), "{status:?}");
    }

    #[test]
    fn private_files_are_exclusive_and_detect_wider_access() -> io::Result<()> {
        let temp = Scratch::new()?;
        let path = temp.0.join("key");
        create_private(&path)?.write_all(b"secret")?;
        assert_eq!(
            create_private(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let mut text = String::new();
        open_trusted(&path, Rule::Private)?.read_to_string(&mut text)?;
        assert_eq!(text, "secret");

        grant_everyone(&path, "R");
        assert!(open_trusted(&path, Rule::Private).is_err());
        open_trusted(&path, Rule::ReadOnly)?;
        grant_everyone(&path, "W");
        assert!(open_trusted(&path, Rule::ReadOnly).is_err());
        Ok(())
    }

    #[test]
    fn a_shared_directory_cannot_hold_a_pin() -> io::Result<()> {
        let temp = Scratch::new()?;
        let dir = temp.0.join("keys");
        create_private_dir(&dir)?;
        let path = dir.join("pin");
        create_private(&path)?;
        // Adding entries is harmless in an ancestor but not in the key directory.
        grant_everyone(&temp.0, "(WD,AD)");
        open_trusted(&path, Rule::Private)?;
        grant_everyone(&dir, "(WD)");
        assert!(open_trusted(&path, Rule::Private).is_err());
        assert!(create_private_dir(&dir).is_err());
        Ok(())
    }

    #[test]
    fn an_ancestor_others_can_replace_is_rejected() -> io::Result<()> {
        let temp = Scratch::new()?;
        let dir = temp.0.join("keys");
        create_private_dir(&dir)?;
        create_private(&dir.join("pin"))?;
        grant_everyone(&temp.0, "(DC)");
        assert!(open_trusted(&dir.join("pin"), Rule::Private).is_err());
        Ok(())
    }

    #[test]
    fn links_and_special_paths_are_rejected() -> io::Result<()> {
        let temp = Scratch::new()?;
        let real = temp.0.join("real");
        create_private_dir(&real)?;
        create_private(&real.join("pin"))?;
        // Unlike a symlink, a junction needs no privilege.
        let alias = temp.0.join("alias");
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([&alias, &real])
            .output()?;
        assert!(made.status.success(), "{made:?}");
        assert!(open_trusted(&alias.join("pin"), Rule::ReadOnly).is_err());
        fs::remove_dir(&alias)?;

        assert!(open_trusted(&real, Rule::ReadOnly).is_err());
        for path in [
            real.join("..").join("real").join("pin"),
            real.join("pin:stream"),
            real.join("NUL"),
            r"\\localhost\c$\pin".into(),
            r"\\.\pipe\pin".into(),
            r"C:pin".into(),
        ] {
            assert!(open_trusted(&path, Rule::ReadOnly).is_err(), "{path:?}");
        }
        Ok(())
    }

    #[test]
    fn logs_append() -> io::Result<()> {
        let temp = Scratch::new()?;
        let path = temp.0.join("log");
        append_private(&path)?.write_all(b"a")?;
        append_private(&path)?.write_all(b"b")?;
        assert_eq!(fs::read(&path)?, b"ab");
        Ok(())
    }
}
