//! Pair the client and listener using [WireGuard device keys][wg].
//!
//! Run `sg init` on the client and `sgd init` on the server. Each creates
//! its own key pair and prints its public half. Compare those public values
//! over a trusted channel, then install each as the other end's `peer.pub`.
//! Pinning means selecting a specific key in advance. It lets the device
//! recognize the same peer even if its UDP address changes.
//!
//! | File | On the laptop | On the target |
//! | --- | --- | --- |
//! | `private.key` | Laptop's device secret | Target's device secret |
//! | `public.key` | Give this to the target | Give this to the laptop |
//! | `peer.pub` | Copy of target's public key | Copy of laptop's public key |
//!
//! [`secret`] and [`peer`] load the two inputs to [`Peer::new`](crate::Peer::new)
//! that identify the devices. Pairing is enough for a ping. Opening a shell
//! also requires [user authentication](crate::auth). The listener pins a
//! separate OpenSSH CA for that decision. Its key and the user's signing key
//! have different roles and file formats from those in the table.
//!
//! # Reading a pin
//!
//! A public key can be shared freely, but the listener needs to know who
//! could have changed its local copy. For `peer.pub`, `private.key`, and the
//! user CA pin, the loader opens each component from its checked parent.
//! Use a path without symlinks or `..`. The file and directories must belong
//! to root or the effective user and deny group and other writes. A root-owned
//! sticky directory such as `/tmp` may be an ancestor. The immediate key
//! directory still needs the stricter permissions.
//!
//! [wg]: https://www.wireguard.com/quickstart/#key-generation

use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    os::{
        fd::{AsRawFd, RawFd},
        unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path},
};

use anyhow::{Context, Result, ensure};
use base64ct::{Base64, Encoding};
use ctutils::CtEq;
use nix::{
    fcntl::{OFlag, openat},
    sys::stat::{Mode, SFlag, fstat},
    unistd::{self, Uid},
};
use rand::{TryRng, rngs::SysRng};
use sanstun::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// A decoded WireGuard key whose owned storage is wiped on drop. Keep
/// plaintext out of diagnostics and avoid making unprotected copies.
pub type Secret = Zeroizing<[u8; 32]>;

/// Request `N` independent random bytes from the operating system.
///
/// Use fresh values when creating an attempt ID or challenge nonce.
/// Retransmissions within an attempt reuse the original values.
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut data = [0; N];
    SysRng.try_fill_bytes(&mut data).context("OS randomness")?;
    Ok(data)
}

fn generate() -> Result<Secret> {
    let mut secret = Zeroizing::new(random()?);

    // Match wg genkey. X25519 reads a little-endian scalar (RFC 7748
    // section 5). Clearing the lowest three bits makes it divisible by
    // eight. Clearing bit 255 and setting bit 254 puts it in [2^254, 2^255).
    secret[0] &= 248;
    secret[31] = (secret[31] & 127) | 64;
    Ok(secret)
}

fn decode(input: impl Read) -> Result<Secret> {
    // A 32-byte WireGuard key takes 4 * ceil(32 / 3) = 44 characters
    // in padded base64. Leave room for whitespace, but bound the read
    // before allocating enough text for an arbitrary file.
    let mut text = Zeroizing::new(String::new());
    input.take(128).read_to_string(&mut text)?;

    // Public and private keys have the same representation. Protect
    // both buffers until decoding finishes and check the decoded length.
    // A full 128-byte read may be a truncated prefix, so reject it.
    let mut key = Zeroizing::new([0; 32]);
    let bytes = Base64::decode(text.trim(), &mut *key)
        .map_err(|_| anyhow::anyhow!("expected a base64 WireGuard key"))?;
    ensure!(bytes.len() == 32 && text.len() < 128, "invalid key length");
    Ok(key)
}

// nix 0.28 returns a raw descriptor from openat. Give it a single owner
// immediately so every return path, including a failed check, closes it.
struct Handle(RawFd);

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = unistd::close(self.0);
    }
}

impl Read for Handle {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        unistd::read(self.0, buf).map_err(Into::into)
    }
}

fn trusted_owner(uid: u32) -> bool {
    uid == 0 || uid == Uid::effective().as_raw()
}

impl Handle {
    fn private(self, name: &str) -> Result<Self> {
        ensure!(
            fstat(self.0)?.st_mode & 0o077 == 0,
            "{name} must have owner-only permissions"
        );
        Ok(self)
    }

    fn check_directory(&self, intermediate: bool) -> Result<()> {
        let stat = fstat(self.0)?;
        // A root-owned sticky directory such as /tmp may contain a private
        // subtree. Never accept shared write access to the pin directory.
        let sticky = intermediate && stat.st_uid == 0 && stat.st_mode & 0o1000 != 0;
        ensure!(
            trusted_owner(stat.st_uid) && (stat.st_mode & 0o022 == 0 || sticky),
            "untrusted owner or permissions on key directory"
        );
        Ok(())
    }

    fn open(path: &Path) -> Result<Self> {
        // Anchor relative paths at the actual working directory. Open one
        // component at a time from its checked parent, rejecting symlinks
        // throughout. A rename cannot redirect a descriptor already held.
        let flags = OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW;
        let directory = flags | OFlag::O_DIRECTORY;
        let anchor = if path.is_absolute() { "/" } else { "." };
        let mut dir = Self(openat(None, anchor, directory, Mode::empty())?);
        for component in path.parent().context("missing key directory")?.components() {
            match component {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => {
                    dir.check_directory(true)?;
                    dir = Self(openat(Some(dir.0), name, directory, Mode::empty())?);
                }
                _ => anyhow::bail!("parent traversal is not allowed in key paths"),
            }
        }
        dir.check_directory(false)?;

        // O_NONBLOCK keeps an unexpected FIFO from blocking startup before
        // fstat. Read from exactly the descriptor whose metadata we checked.
        let name = path.file_name().context("missing key filename")?;
        let file = Self(openat(
            Some(dir.0),
            name,
            flags | OFlag::O_NONBLOCK | OFlag::O_NOCTTY,
            Mode::empty(),
        )?);
        let stat = fstat(file.0)?;
        ensure!(
            stat.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFREG.bits(),
            "key must be a regular file"
        );
        ensure!(
            trusted_owner(stat.st_uid) && stat.st_mode & 0o022 == 0,
            "untrusted owner or permissions on key file"
        );
        Ok(file)
    }
}

/// Open an owner-only regular file using the same descriptor walk as [`secret`].
/// Callers must bound the read and validate the file's contents.
pub fn open_private(path: &Path) -> Result<impl Read + use<>> {
    Handle::open(path)?.private("private file")
}

/// Read one OpenSSH public key or certificate, including its optional comment.
pub(crate) fn read_pin(path: &Path) -> Result<String> {
    // Read one byte past the maximum to distinguish an exactly full file
    // from a prefix of a longer one. SSH keys can be much larger than
    // the fixed-width WireGuard keys decoded above.
    const LIMIT: u64 = 64 * 1024;
    let mut text = String::new();
    Handle::open(path)?
        .take(LIMIT + 1)
        .read_to_string(&mut text)?;
    ensure!(
        text.len() <= LIMIT as usize,
        "oversized SSH public key or certificate"
    );
    Ok(text)
}

/// Load `private.key` from the given configuration directory.
///
/// In addition to the path checks, require zero group and other permissions
/// on the file itself. The usual mode is `0600`.
pub fn secret(dir: &Path) -> Result<Secret> {
    let file = Handle::open(&dir.join("private.key")).context("open private.key (run sg init)")?;
    decode(file.private("private.key")?)
}

fn read_peer(dir: &Path) -> Result<Secret> {
    decode(Handle::open(&dir.join("peer.pub")).context("open peer.pub")?)
}

/// Load the remote device's pinned public key from `peer.pub`.
///
/// File and length checks cannot determine whose key it is. Compare the
/// public value at provisioning time before installing the pin.
pub fn peer(dir: &Path) -> Result<[u8; 32]> {
    Ok(*read_peer(dir)?)
}

fn public(key: Secret) -> String {
    Base64::encode_string(PublicKey::from(&StaticSecret::from(key)).as_bytes())
}

/// Generate only a private key. Prefer [`init`] to create both device files.
///
/// With a path, require a new destination and request mode `0600`. With
/// `None`, write the secret to standard output for use in a trusted pipe.
/// Refuse terminals and regular files that have another owner or any
/// group or other permissions.
pub fn genkey(output: Option<&Path>) -> Result<()> {
    let key = Zeroizing::new(Base64::encode_string(&*generate()?));
    if let Some(path) = output {
        // Create exclusively with restrictive permissions from the start.
        // The caller's umask can only remove permissions.
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .context("create private key without overwriting")?;
        writeln!(file, "{}", key.as_str())?;
    } else {
        // Redirection can open a file before this process starts. Inspect
        // the actual stdout descriptor before sending a secret to it.
        let out = io::stdout();
        let stat = fstat(out.as_raw_fd())?;
        ensure!(
            !out.is_terminal()
                && (stat.st_mode & SFlag::S_IFMT.bits() != SFlag::S_IFREG.bits()
                    || (stat.st_uid == Uid::effective().as_raw() && stat.st_mode & 0o077 == 0)),
            "use sg init or sg genkey --output PATH for private key files"
        );
        writeln!(out.lock(), "{}", key.as_str())?;
    }
    Ok(())
}

/// Read a base64 private key from standard input and print its public key.
/// Like `wg pubkey`, this derives the public half without writing a key file.
pub fn pubkey() -> Result<()> {
    println!("{}", public(decode(io::stdin().lock())?));
    Ok(())
}

/// Initialize the local device, leaving installation of `peer.pub` to the operator.
///
/// Writes `private.key` and `public.key` and prints only the public value.
/// Creates new files exclusively. The two writes are separate, so inspect
/// the directory after an I/O error before retrying.
pub fn init(dir: &Path) -> Result<()> {
    // Prepare a private directory and check for an existing public half
    // before starting the two-file update.
    DirBuilder::new().mode(0o700).recursive(true).create(dir)?;
    ensure!(
        fs::metadata(dir)?.permissions().mode() & 0o022 == 0,
        "config directory must not be writable by group or others"
    );
    ensure!(
        !dir.join("public.key").try_exists()?,
        "public.key already exists"
    );

    // Both files describe one device. Encode the private bytes before
    // moving the key into the public-key derivation.
    let key = generate()?;
    let encoded = Zeroizing::new(Base64::encode_string(&*key));
    let public = public(key);

    // Publish the public half only after the corresponding private file
    // has been created and written successfully.
    let mut private = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.join("private.key"))
        .context("create private.key without overwriting")?;
    writeln!(private, "{}", encoded.as_str())?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o644)
        .open(dir.join("public.key"))
        .context("create public.key")?;
    writeln!(file, "{public}")?;
    println!("{public}");
    Ok(())
}

/// Print the local public key and configured peer for `sg status`.
///
/// Derive the public half from the private key the transport would use.
/// A missing pin shows as unpaired. A malformed pin, an untrusted path,
/// or a pin containing the local private bytes aborts the report.
pub fn show(dir: &Path) -> Result<()> {
    let private = secret(dir)?;

    // Only a missing entry means unpaired. Even a dangling symlink must
    // pass through the same descriptor-based checks as any other entry.
    let peer = match fs::symlink_metadata(dir.join("peer.pub")) {
        Ok(_) => {
            // Both roles use the same base64 encoding. Compare decoded bytes
            // before formatting any output to catch renamed or copied keys
            // regardless of surrounding whitespace.
            let pin = read_peer(dir)?;
            ensure!(
                !bool::from(private.ct_eq(&*pin)),
                "peer.pub contains the local private key"
            );
            Base64::encode_string(&*pin)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => "(unpaired)".to_owned(),
        Err(error) => return Err(error.into()),
    };

    // Wait for all checks before printing either key. Deriving the local
    // value also avoids reporting a stale public.key after a rotation.
    let local = public(private);
    println!(
        "config: {}\npublic key: {local}\npeer: {peer}",
        dir.display()
    );
    Ok(())
}

/// Read an owner-only SSH signing identity using the same checked
/// descriptor walk as device keys. Reject oversized files before parsing.
#[cfg(feature = "network")]
pub fn service_identity(path: &Path) -> Result<ssh_key::PrivateKey> {
    const LIMIT: usize = 64 * 1024;
    let file = Handle::open(path)?;
    ensure!(
        fstat(file.0)?.st_mode & 0o077 == 0,
        "expected owner-only service key"
    );
    let mut bytes = Zeroizing::new(Vec::with_capacity(LIMIT + 1));
    file.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= LIMIT, "oversized service key");
    Ok(ssh_key::PrivateKey::from_openssh(&bytes[..])?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{os::unix::fs::symlink, path::PathBuf};

    pub(crate) struct Scratch(pub(crate) PathBuf);

    impl Scratch {
        pub(crate) fn new() -> Result<Self> {
            let nonce = u64::from_ne_bytes(random()?);
            let dir = std::env::temp_dir()
                .canonicalize()?
                .join(format!("sg-keys-{nonce:x}"));
            DirBuilder::new().mode(0o700).create(&dir)?;
            Ok(Self(dir))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn protected_key_output_never_overwrites() -> Result<()> {
        let tmp = Scratch::new()?;
        let path = tmp.0.join("private.key");
        genkey(Some(&path))?;
        let original = secret(&tmp.0)?;
        assert_eq!(path.metadata()?.permissions().mode() & 0o077, 0);
        assert!(genkey(Some(&path)).is_err());
        assert_eq!(original.as_slice(), secret(&tmp.0)?.as_slice());
        Ok(())
    }

    #[test]
    fn pin_reads_use_the_checked_file() -> Result<()> {
        let tmp = Scratch::new()?;
        let path = tmp.0.join("user_ca.pub");
        fs::write(&path, "first")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let mut file = Handle::open(&path)?;
        fs::rename(&path, tmp.0.join("old"))?;
        fs::write(&path, "second")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let mut original = String::new();
        file.read_to_string(&mut original)?;
        assert_eq!(original, "first");
        assert_eq!(read_pin(&path)?, "second");
        fs::write(&path, vec![b'a'; 65537])?;
        assert!(read_pin(&path).is_err());
        Ok(())
    }

    #[test]
    fn trusted_paths_reject_links_and_special_files() -> Result<()> {
        let tmp = Scratch::new()?;
        let real = tmp.0.join("real");
        init(&real)?;
        symlink(&real, tmp.0.join("alias"))?;
        assert!(secret(&tmp.0.join("alias")).is_err());
        symlink("public.key", real.join("peer.pub"))?;
        assert!(peer(&real).is_err());
        assert!(read_pin(&real).is_err());
        let fifo = real.join("fifo");
        unistd::mkfifo(&fifo, Mode::S_IRUSR | Mode::S_IWUSR)?;
        assert!(read_pin(&fifo).is_err());
        assert!(secret(&real.join("../real")).is_err());
        Ok(())
    }

    #[test]
    fn trusted_paths_check_file_and_directory_permissions() -> Result<()> {
        assert!(trusted_owner(0));
        assert!(trusted_owner(Uid::effective().as_raw()));
        assert!(!trusted_owner(if Uid::effective().as_raw() == 1 {
            2
        } else {
            1
        }));
        let tmp = Scratch::new()?;
        let dir = tmp.0.join("keys");
        init(&dir)?;
        let pin = dir.join("peer.pub");
        fs::copy(dir.join("public.key"), &pin)?;
        peer(&dir)?;
        secret(&dir)?;
        fs::set_permissions(dir.join("private.key"), fs::Permissions::from_mode(0o640))?;
        assert!(secret(&dir).is_err());
        fs::set_permissions(&pin, fs::Permissions::from_mode(0o664))?;
        assert!(peer(&dir).is_err());
        fs::set_permissions(&pin, fs::Permissions::from_mode(0o644))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o770))?;
        assert!(peer(&dir).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o777))?;
        assert!(peer(&dir).is_err());
        Ok(())
    }
}
