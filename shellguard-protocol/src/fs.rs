//! Canonical, safe file transfer archive codec and Unix transfer engine.
//!
//! Frame a single file or directory tree over any byte stream (such as
//! ShellGuard's [`pipe`](crate::pipe) command streams). The wire format is
//! portable (`no_std + alloc`):
//!
//! - A 4-byte stream header [`MAGIC`] (`SGF\x01`).
//! - A sequence of length-prefixed postcard [`Record`] values, each prefixed
//!   with its big-endian `u32` byte length (at most [`MAX_RECORD`]).
//! - Terminated by [`Record::Done`] followed immediately by EOF.
//!
//! The Unix sender and receiver anchor every path operation at a directory
//! descriptor, reject symlinks (`O_NOFOLLOW`), reject absolute paths and
//! `..` traversal, strip setuid/setgid/sticky bits ([`sanitize_mode`]), write
//! each file to an owner-only temporary sibling, and atomically rename it
//! only after verifying both exact byte length and its BLAKE2s-256 digest.

use crate::Hash;
use alloc::{string::String, vec::Vec};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};

/// Stream header identifying ShellGuard file archive format version 1.
pub const MAGIC: &[u8; 4] = b"SGF\x01";
/// Maximum raw file bytes carried in one [`Record::FileData`] frame.
pub const MAX_CHUNK: usize = 16 * 1024;
/// Maximum encoded size of a single length-prefixed record payload.
pub const MAX_RECORD: usize = MAX_CHUNK + 4096;
/// Maximum UTF-8 byte length of a relative path inside the archive.
pub const MAX_PATH_BYTES: usize = 4096;
/// Maximum directory nesting depth.
pub const MAX_DEPTH: usize = 64;
/// Maximum number of filesystem entries (files + directories) per archive.
pub const MAX_ENTRIES: usize = 100_000;

/// One record in a canonical file transfer stream.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Record {
    /// Create or ensure a directory with sanitized permission bits.
    Dir {
        /// Relative POSIX path with `/` separators and no `.` or `..`.
        path: String,
        /// Permission bits; receiver masks with [`sanitize_mode`].
        mode: u32,
    },
    /// Begin streaming a regular file. Followed by zero or more
    /// [`Self::FileData`] records summing to `size`, then [`Self::FileEnd`].
    FileStart {
        /// Relative POSIX path with `/` separators and no `.` or `..`.
        path: String,
        /// Permission bits; receiver masks with [`sanitize_mode`].
        mode: u32,
        /// Exact expected file size in bytes.
        size: u64,
    },
    /// Next contiguous chunk of bytes for the active file (`1..=MAX_CHUNK`).
    FileData(Vec<u8>),
    /// Finish the active file and commit its BLAKE2s-256 digest.
    FileEnd {
        /// Unkeyed BLAKE2s-256 digest over the exact file bytes.
        digest: Hash,
    },
    /// End of archive. No trailing records or bytes may follow.
    Done,
}

/// Mask permission bits to ordinary `rwxrwxrwx`, stripping setuid, setgid,
/// and sticky bits.
pub fn sanitize_mode(mode: u32) -> u32 {
    mode & 0o777
}

/// Validate a relative POSIX path inside an archive. Rejects empty paths,
/// oversized paths, embedded NULs, leading/trailing slashes, empty segments,
/// `.`, `..`, and nesting deeper than [`MAX_DEPTH`].
pub fn validate_rel_path(path: &str) -> Result<()> {
    ensure!(!path.is_empty(), "empty archive path");
    ensure!(path.len() <= MAX_PATH_BYTES, "archive path too long");
    ensure!(!path.contains('\0'), "NUL in archive path");
    ensure!(
        !path.starts_with('/') && !path.ends_with('/'),
        "archive path must be relative without trailing slash"
    );
    let mut depth = 0usize;
    for part in path.split('/') {
        ensure!(!part.is_empty(), "empty path component in archive");
        ensure!(
            part != "." && part != "..",
            "traversal component in archive"
        );
        depth += 1;
        ensure!(depth <= MAX_DEPTH, "archive path exceeds maximum depth");
    }
    Ok(())
}

/// Validate record invariants independently of the codec.
pub fn validate_record(record: &Record) -> Result<()> {
    match record {
        Record::Dir { path, .. } | Record::FileStart { path, .. } => validate_rel_path(path),
        Record::FileData(data) => {
            ensure!(
                (1..=MAX_CHUNK).contains(&data.len()),
                "archive file chunk out of bounds"
            );
            Ok(())
        }
        Record::FileEnd { .. } | Record::Done => Ok(()),
    }
}

/// Encode a validated record with its 4-byte big-endian length prefix.
pub fn encode_record(record: &Record) -> Result<Vec<u8>> {
    validate_record(record)?;
    let mut out = alloc::vec![0u8; 4 + MAX_RECORD];
    let len = postcard::to_slice(record, &mut out[4..])
        .map_err(|e| anyhow!("encode fs record: {e}"))?
        .len();
    ensure!(len <= MAX_RECORD, "encoded fs record exceeds limit");
    out[..4].copy_from_slice(&(len as u32).to_be_bytes());
    out.truncate(4 + len);
    Ok(out)
}

/// Decode and validate a single record payload (excluding its 4-byte length
/// prefix). Rejects oversized payloads, malformed encodings, and trailing bytes.
pub fn decode_record(payload: &[u8]) -> Result<Record> {
    ensure!(
        !payload.is_empty() && payload.len() <= MAX_RECORD,
        "fs record payload size out of bounds"
    );
    let (record, trailing) = postcard::take_from_bytes::<Record>(payload)
        .map_err(|e| anyhow!("decode fs record: {e}"))?;
    ensure!(trailing.is_empty(), "trailing bytes in fs record");
    validate_record(&record)?;
    Ok(record)
}

#[cfg(feature = "std")]
mod unix {
    use super::*;
    use anyhow::bail;
    use blake2::{Blake2s256, Digest};
    use rustix::fs::{
        AtFlags, Dir, FileType, Mode, OFlags, fchmod, fstat, mkdirat, openat, renameat, unlinkat,
    };
    use std::{
        fs::File,
        io::{self, Read, Write},
        os::fd::{AsFd, OwnedFd},
        path::{Component, Path, PathBuf},
    };
    use zeroize::Zeroizing;

    fn write_record(out: &mut impl Write, record: &Record) -> Result<()> {
        let encoded = encode_record(record)?;
        out.write_all(&encoded)?;
        Ok(())
    }

    fn read_record(input: &mut impl Read) -> Result<Record> {
        let mut len_buf = [0u8; 4];
        input.read_exact(&mut len_buf)?;
        let len = u32::from_be_bytes(len_buf) as usize;
        ensure!(
            (1..=MAX_RECORD).contains(&len),
            "invalid archive record length"
        );
        let mut payload = vec![0u8; len];
        input.read_exact(&mut payload)?;
        decode_record(&payload)
    }

    fn file_name_utf8(path: &Path) -> Result<String> {
        let name = path
            .file_name()
            .ok_or_else(|| anyhow!("missing filename for {}", path.display()))?
            .to_str()
            .ok_or_else(|| anyhow!("non-UTF-8 path: {}", path.display()))?;
        ensure!(
            !name.is_empty() && name != "." && name != ".." && !name.contains('/'),
            "invalid filename component: {name}"
        );
        Ok(name.to_owned())
    }

    fn open_parent_dir(path: &Path) -> Result<(OwnedFd, String)> {
        let leaf = file_name_utf8(path)?;
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let fd = match parent {
            None => openat(rustix::fs::CWD, ".", dir_flags, Mode::empty())?,
            Some(p) => {
                // Walk normal components with NOFOLLOW while allowing standard
                // absolute system anchors (e.g. /tmp on macOS or Linux).
                let anchor = if p.is_absolute() { "/" } else { "." };
                let mut cur = openat(rustix::fs::CWD, anchor, dir_flags, Mode::empty())?;
                for comp in p.components() {
                    match comp {
                        Component::RootDir | Component::CurDir => {}
                        Component::ParentDir => {
                            cur = openat(&cur, "..", dir_flags, Mode::empty())?;
                        }
                        Component::Normal(seg) => {
                            cur = openat(&cur, seg, dir_flags | OFlags::NOFOLLOW, Mode::empty())?;
                        }
                        _ => bail!("unsupported path component in {}", path.display()),
                    }
                }
                cur
            }
        };
        Ok((fd, leaf))
    }

    fn send_file_fd(
        rel: String,
        fd: OwnedFd,
        out: &mut impl Write,
        entries: &mut usize,
    ) -> Result<()> {
        *entries += 1;
        ensure!(*entries <= MAX_ENTRIES, "too many archive entries");
        let st = fstat(&fd)?;
        ensure!(
            FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
            "refusing non-regular file {rel}"
        );
        let size = st.st_size.max(0) as u64;
        let mode = sanitize_mode(st.st_mode);
        write_record(
            out,
            &Record::FileStart {
                path: rel.clone(),
                mode,
                size,
            },
        )?;

        let mut file = File::from(fd);
        let mut hasher = Blake2s256::new();
        let mut buf = Zeroizing::new(vec![0u8; MAX_CHUNK]);
        let mut total = 0u64;
        loop {
            let n = match file.read(&mut buf[..]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            hasher.update(&buf[..n]);
            total = total
                .checked_add(n as u64)
                .ok_or_else(|| anyhow!("file size overflow for {rel}"))?;
            ensure!(total <= size, "file grew while reading {rel}");
            write_record(out, &Record::FileData(buf[..n].to_vec()))?;
        }
        ensure!(total == size, "file shrank while reading {rel}");
        write_record(
            out,
            &Record::FileEnd {
                digest: hasher.finalize().into(),
            },
        )?;
        Ok(())
    }

    fn send_dir_fd(
        rel: String,
        dir_fd: OwnedFd,
        depth: usize,
        out: &mut impl Write,
        entries: &mut usize,
    ) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, "directory nesting exceeds {MAX_DEPTH}");
        *entries += 1;
        ensure!(*entries <= MAX_ENTRIES, "too many archive entries");
        let st = fstat(&dir_fd)?;
        let mode = sanitize_mode(st.st_mode);
        write_record(
            out,
            &Record::Dir {
                path: rel.clone(),
                mode,
            },
        )?;

        let mut names = Vec::new();
        let iter = Dir::read_from(&dir_fd)?;
        for entry in iter {
            let entry = entry?;
            let bytes = entry.file_name().to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let name = core::str::from_utf8(bytes)
                .map_err(|_| anyhow!("non-UTF-8 entry in {rel}"))?
                .to_owned();
            names.push(name);
        }
        names.sort();

        for name in names {
            let child_rel = format!("{rel}/{name}");
            validate_rel_path(&child_rel)?;
            let child_fd = openat(
                &dir_fd,
                name.as_str(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let cst = fstat(&child_fd)?;
            match FileType::from_raw_mode(cst.st_mode) {
                FileType::RegularFile => send_file_fd(child_rel, child_fd, out, entries)?,
                FileType::Directory => {
                    send_dir_fd(child_rel, child_fd, depth + 1, out, entries)?;
                }
                _ => bail!("refusing unsupported file type at {child_rel}"),
            }
        }
        Ok(())
    }

    /// Stream one or more local files (or directories when `recursive` is
    /// true) as a canonical ShellGuard archive. Symlinks and special files
    /// are rejected.
    pub fn send_paths(sources: &[PathBuf], recursive: bool, out: &mut impl Write) -> Result<()> {
        ensure!(!sources.is_empty(), "no source paths given");
        // Validate every top-level source before emitting the archive header
        // so a failing call writes zero bytes.
        let mut opened = Vec::with_capacity(sources.len());
        for src in sources {
            let meta = std::fs::symlink_metadata(src)
                .map_err(|e| anyhow!("stat {}: {e}", src.display()))?;
            ensure!(
                !meta.file_type().is_symlink(),
                "refusing symlink: {}",
                src.display()
            );
            let (parent, leaf) = open_parent_dir(src)?;
            validate_rel_path(&leaf)?;
            let fd = openat(
                &parent,
                leaf.as_str(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| anyhow!("open {}: {e}", src.display()))?;
            let st = fstat(&fd)?;
            let ft = FileType::from_raw_mode(st.st_mode);
            match ft {
                FileType::RegularFile => {}
                FileType::Directory => {
                    ensure!(recursive, "omitting directory {} (use -r)", src.display());
                }
                _ => bail!("refusing unsupported file type: {}", src.display()),
            }
            opened.push((leaf, fd, ft));
        }
        out.write_all(MAGIC)?;
        let mut entries = 0usize;
        for (leaf, fd, ft) in opened {
            match ft {
                FileType::RegularFile => send_file_fd(leaf, fd, out, &mut entries)?,
                FileType::Directory => send_dir_fd(leaf, fd, 1, out, &mut entries)?,
                _ => unreachable!("pre-validated file type"),
            }
        }
        write_record(out, &Record::Done)?;
        out.flush()?;
        Ok(())
    }

    struct TempFileGuard {
        dir: OwnedFd,
        name: String,
        active: bool,
    }

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            if self.active {
                let _ = unlinkat(&self.dir, self.name.as_str(), AtFlags::empty());
            }
        }
    }

    fn ensure_dir_chain(root: &OwnedFd, rel_dir: &str, mode: Option<u32>) -> Result<OwnedFd> {
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut cur = root.as_fd().try_clone_to_owned()?;
        if rel_dir.is_empty() {
            return Ok(cur);
        }
        let parts: Vec<&str> = rel_dir.split('/').collect();
        for (i, part) in parts.iter().enumerate() {
            let create_mode = if i + 1 == parts.len() {
                Mode::from_raw_mode(sanitize_mode(mode.unwrap_or(0o755)) | 0o700)
            } else {
                Mode::from_raw_mode(0o755)
            };
            match mkdirat(&cur, *part, create_mode) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            cur = openat(&cur, *part, dir_flags, Mode::empty())?;
        }
        Ok(cur)
    }

    fn split_parent_leaf(rel: &str) -> (&str, &str) {
        match rel.rsplit_once('/') {
            Some((parent, leaf)) => (parent, leaf),
            None => ("", rel),
        }
    }

    fn open_temp_file(dir: &OwnedFd) -> Result<(File, TempFileGuard)> {
        let suffix: [u8; 8] = crate::keys::random()?;
        let name = format!(".sg-cp-{:016x}.tmp", u64::from_be_bytes(suffix));
        let fd = openat(
            dir,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        let guard = TempFileGuard {
            dir: dir.as_fd().try_clone_to_owned()?,
            name,
            active: true,
        };
        Ok((File::from(fd), guard))
    }

    enum DestMode {
        /// Extract directly into `dir` using archive relative paths.
        IntoDir(OwnedFd),
        /// Destination doesn't exist yet (or is a regular file). Resolve on
        /// the first archive entry: single file writes to `leaf`, top-level
        /// dir creates `leaf` and remaps the prefix.
        Pending { parent: OwnedFd, leaf: String },
        /// Single file committed; no further entries allowed.
        SingleDone,
        /// Top-level directory created and mapped from `prefix`.
        MappedDir { dir: OwnedFd, prefix: String },
    }

    /// Receive a canonical archive and extract it safely beneath `dest`.
    /// Rejects symlinks, traversal, mismatched digests, truncated streams,
    /// and trailing bytes. Every file is renamed into place atomically only
    /// after its exact byte count and BLAKE2s-256 digest match.
    pub fn recv_archive(dest: &Path, multi: bool, input: &mut impl Read) -> Result<()> {
        let mut magic = [0u8; 4];
        input.read_exact(&mut magic)?;
        ensure!(&magic == MAGIC, "invalid archive header");

        let trailing_slash = dest.as_os_str().to_str().is_some_and(|s| s.ends_with('/'));
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;

        let mut mode = match std::fs::symlink_metadata(dest) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink(),
                    "refusing symlink destination: {}",
                    dest.display()
                );
                if meta.is_dir() {
                    let (parent, leaf) = open_parent_dir(dest)?;
                    DestMode::IntoDir(openat(&parent, leaf.as_str(), dir_flags, Mode::empty())?)
                } else {
                    ensure!(
                        !multi && !trailing_slash,
                        "destination {} is not a directory",
                        dest.display()
                    );
                    let (parent, leaf) = open_parent_dir(dest)?;
                    DestMode::Pending { parent, leaf }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                ensure!(
                    !multi && !trailing_slash,
                    "destination directory {} does not exist",
                    dest.display()
                );
                let (parent, leaf) = open_parent_dir(dest)?;
                DestMode::Pending { parent, leaf }
            }
            Err(e) => return Err(e.into()),
        };

        struct ActiveFile {
            file: File,
            guard: TempFileGuard,
            leaf: String,
            mode: u32,
            size: u64,
            written: u64,
            hasher: Blake2s256,
        }

        let mut active: Option<ActiveFile> = None;
        let mut entries = 0usize;

        loop {
            let record = read_record(input)?;
            match record {
                Record::Dir {
                    path,
                    mode: dir_mode,
                } => {
                    ensure!(active.is_none(), "unexpected Dir inside active file");
                    entries += 1;
                    ensure!(entries <= MAX_ENTRIES, "too many archive entries");
                    match &mut mode {
                        DestMode::IntoDir(root) => {
                            let _ = ensure_dir_chain(root, &path, Some(dir_mode))?;
                        }
                        DestMode::Pending { parent, leaf } => {
                            ensure!(
                                !path.contains('/'),
                                "cannot create nested path {path} at non-directory destination"
                            );
                            let create_mode = Mode::from_raw_mode(sanitize_mode(dir_mode) | 0o700);
                            match mkdirat(&*parent, leaf.as_str(), create_mode) {
                                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                                Err(e) => return Err(e.into()),
                            }
                            let dir = openat(&*parent, leaf.as_str(), dir_flags, Mode::empty())?;
                            mode = DestMode::MappedDir { dir, prefix: path };
                        }
                        DestMode::MappedDir { dir, prefix } => {
                            let suffix = path
                                .strip_prefix(prefix.as_str())
                                .and_then(|s| s.strip_prefix('/'))
                                .ok_or_else(|| {
                                    anyhow!("unexpected directory {path} outside {prefix}")
                                })?;
                            let _ = ensure_dir_chain(dir, suffix, Some(dir_mode))?;
                        }
                        DestMode::SingleDone => bail!("unexpected directory after single file"),
                    }
                }
                Record::FileStart {
                    path,
                    mode: file_mode,
                    size,
                } => {
                    ensure!(active.is_none(), "nested FileStart in archive");
                    entries += 1;
                    ensure!(entries <= MAX_ENTRIES, "too many archive entries");
                    let (target_dir, target_leaf) = match &mut mode {
                        DestMode::IntoDir(root) => {
                            let (rel_parent, leaf) = split_parent_leaf(&path);
                            (ensure_dir_chain(root, rel_parent, None)?, leaf.to_owned())
                        }
                        DestMode::Pending { parent, leaf } => {
                            ensure!(
                                !path.contains('/'),
                                "cannot extract nested file {path} into single-file destination"
                            );
                            let dir = parent.as_fd().try_clone_to_owned()?;
                            let name = leaf.clone();
                            mode = DestMode::SingleDone;
                            (dir, name)
                        }
                        DestMode::MappedDir { dir, prefix } => {
                            let suffix = path
                                .strip_prefix(prefix.as_str())
                                .and_then(|s| s.strip_prefix('/'))
                                .ok_or_else(|| {
                                    anyhow!("unexpected file {path} outside {prefix}")
                                })?;
                            let (rel_parent, leaf) = split_parent_leaf(suffix);
                            (ensure_dir_chain(dir, rel_parent, None)?, leaf.to_owned())
                        }
                        DestMode::SingleDone => {
                            bail!("unexpected second file at single-file destination")
                        }
                    };
                    let (file, guard) = open_temp_file(&target_dir)?;
                    active = Some(ActiveFile {
                        file,
                        guard,
                        leaf: target_leaf,
                        mode: sanitize_mode(file_mode),
                        size,
                        written: 0,
                        hasher: Blake2s256::new(),
                    });
                }
                Record::FileData(data) => {
                    let cur = active
                        .as_mut()
                        .ok_or_else(|| anyhow!("FileData without active FileStart"))?;
                    let next = cur
                        .written
                        .checked_add(data.len() as u64)
                        .ok_or_else(|| anyhow!("file size overflow"))?;
                    ensure!(next <= cur.size, "file data exceeds declared size");
                    cur.file.write_all(&data)?;
                    cur.hasher.update(&data);
                    cur.written = next;
                }
                Record::FileEnd { digest } => {
                    let mut cur = active
                        .take()
                        .ok_or_else(|| anyhow!("FileEnd without active FileStart"))?;
                    ensure!(cur.written == cur.size, "file truncated before FileEnd");
                    let actual: Hash = cur.hasher.finalize().into();
                    ensure!(actual == digest, "file digest mismatch");
                    fchmod(&cur.file, Mode::from_raw_mode(cur.mode))?;
                    cur.file.flush()?;
                    drop(cur.file);
                    renameat(
                        &cur.guard.dir,
                        cur.guard.name.as_str(),
                        &cur.guard.dir,
                        cur.leaf.as_str(),
                    )?;
                    cur.guard.active = false;
                }
                Record::Done => {
                    ensure!(active.is_none(), "archive ended with unfinished file");
                    break;
                }
            }
        }

        let mut trailing = [0u8; 1];
        ensure!(
            input.read(&mut trailing)? == 0,
            "trailing bytes after archive end"
        );
        Ok(())
    }
}

#[cfg(feature = "std")]
pub use unix::{recv_archive, send_paths};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_validation_rejects_traversal_and_specials() {
        for good in ["file.txt", "a/b/c.bin", "dir/.hidden", "a-b_c.1"] {
            assert!(validate_rel_path(good).is_ok(), "{good:?}");
        }
        for bad in [
            "",
            "/abs",
            "rel/",
            ".",
            "..",
            "../escape",
            "a/../b",
            "a/./b",
            "a//b",
            "a\0b",
        ] {
            assert!(validate_rel_path(bad).is_err(), "{bad:?}");
        }
        let deep = vec!["d"; MAX_DEPTH + 1].join("/");
        assert!(validate_rel_path(&deep).is_err());
        assert_eq!(sanitize_mode(0o4755), 0o755);
        assert_eq!(sanitize_mode(0o2644), 0o644);
        assert_eq!(sanitize_mode(0o1777), 0o777);
    }

    #[test]
    fn record_round_trip_and_bounds() {
        let records = [
            Record::Dir {
                path: "sub/dir".into(),
                mode: 0o755,
            },
            Record::FileStart {
                path: "sub/dir/f".into(),
                mode: 0o644,
                size: 3,
            },
            Record::FileData(b"abc".to_vec()),
            Record::FileEnd { digest: [7; 32] },
            Record::Done,
        ];
        for r in &records {
            let encoded = encode_record(r).unwrap();
            let decoded = decode_record(&encoded[4..]).unwrap();
            assert_eq!(&decoded, r);
        }
        assert!(encode_record(&Record::FileData(Vec::new())).is_err());
        assert!(encode_record(&Record::FileData(vec![1; MAX_CHUNK + 1])).is_err());
        assert!(
            encode_record(&Record::Dir {
                path: "../x".into(),
                mode: 0o755
            })
            .is_err()
        );
        let mut with_trailing = encode_record(&Record::Done).unwrap();
        with_trailing.push(0);
        assert!(decode_record(&with_trailing[4..]).is_err());
    }

    #[cfg(feature = "std")]
    #[test]
    fn send_and_recv_files_dirs_and_reject_tampering() -> Result<()> {
        use std::{fs, os::unix::fs::PermissionsExt};

        let root = std::env::temp_dir().join(format!(
            "sg-fs-test-{}",
            u64::from_be_bytes(crate::keys::random()?)
        ));
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(src.join("nested"))?;
        fs::create_dir_all(&dst)?;

        let payload = vec![0x5a; MAX_CHUNK + 123];
        fs::write(src.join("big.bin"), &payload)?;
        fs::set_permissions(src.join("big.bin"), fs::Permissions::from_mode(0o751))?;
        fs::write(src.join("empty"), b"")?;
        fs::write(src.join("nested/note.txt"), b"hello")?;

        // Single file into a new filename.
        let mut buf = Vec::new();
        send_paths(&[src.join("big.bin")], false, &mut buf)?;
        let out_file = dst.join("copied.bin");
        recv_archive(&out_file, false, &mut buf.as_slice())?;
        assert_eq!(fs::read(&out_file)?, payload);
        assert_eq!(fs::metadata(&out_file)?.permissions().mode() & 0o777, 0o751);

        // Empty file.
        buf.clear();
        send_paths(&[src.join("empty")], false, &mut buf)?;
        recv_archive(&dst.join("empty"), false, &mut buf.as_slice())?;
        assert_eq!(fs::read(dst.join("empty"))?, b"");

        // Recursive directory into existing dir and new dir.
        buf.clear();
        assert!(send_paths(std::slice::from_ref(&src), false, &mut buf).is_err());
        assert!(buf.is_empty(), "failed send_paths must emit zero bytes");
        buf.clear();
        send_paths(std::slice::from_ref(&src), true, &mut buf)?;
        let into_existing = dst.join("existing");
        fs::create_dir_all(&into_existing)?;
        recv_archive(&into_existing, false, &mut buf.as_slice())?;
        assert_eq!(
            fs::read(into_existing.join("src/nested/note.txt"))?,
            b"hello"
        );

        let into_new = dst.join("renamed");
        recv_archive(&into_new, false, &mut buf.as_slice())?;
        assert_eq!(fs::read(into_new.join("nested/note.txt"))?, b"hello");

        // Setuid bit must be stripped on receive.
        use blake2::Digest as _;
        let mut forged = Vec::new();
        forged.extend_from_slice(MAGIC);
        forged.extend_from_slice(&encode_record(&Record::FileStart {
            path: "suid".into(),
            mode: 0o4755,
            size: 0,
        })?);
        let empty_digest: Hash = blake2::Blake2s256::digest([]).into();
        forged.extend_from_slice(&encode_record(&Record::FileEnd {
            digest: empty_digest,
        })?);
        forged.extend_from_slice(&encode_record(&Record::Done)?);
        recv_archive(&dst.join("suid"), false, &mut forged.as_slice())?;
        assert_eq!(
            fs::metadata(dst.join("suid"))?.permissions().mode() & 0o7777,
            0o755
        );

        // Bad digest fails and leaves no stray temp files.
        let mut bad = Vec::new();
        bad.extend_from_slice(MAGIC);
        bad.extend_from_slice(&encode_record(&Record::FileStart {
            path: "bad".into(),
            mode: 0o644,
            size: 3,
        })?);
        bad.extend_from_slice(&encode_record(&Record::FileData(b"abc".to_vec()))?);
        bad.extend_from_slice(&encode_record(&Record::FileEnd { digest: [0; 32] })?);
        bad.extend_from_slice(&encode_record(&Record::Done)?);
        let clean = dst.join("clean");
        fs::create_dir_all(&clean)?;
        assert!(recv_archive(&clean, false, &mut bad.as_slice()).is_err());
        assert_eq!(fs::read_dir(&clean)?.count(), 0);

        // Symlink source rejected.
        let link = root.join("link");
        std::os::unix::fs::symlink(src.join("empty"), &link)?;
        buf.clear();
        assert!(send_paths(&[link], false, &mut buf).is_err());

        // Symlink destination rejected.
        let dst_link = dst.join("dst_link");
        std::os::unix::fs::symlink(dst.join("empty"), &dst_link)?;
        buf.clear();
        send_paths(&[src.join("empty")], false, &mut buf)?;
        assert!(recv_archive(&dst_link, false, &mut buf.as_slice()).is_err());

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
