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
//! On Windows the owner and access list of each open handle take the place of
//! mode bits. Only the current user, SYSTEM and Administrators may be able to
//! replace a pin, and only they may read a private key. Junctions, network
//! shares and alternate data streams are refused along with symlinks.
//!
//! [wg]: https://www.wireguard.com/quickstart/#key-generation

use std::{
    fs,
    io::{self, IsTerminal, Read, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use base64ct::{Base64, Encoding};
use ctutils::CtEq;
use rand::{TryRng, rngs::SysRng};
use sanstun::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[cfg_attr(unix, path = "keys/unix.rs")]
#[cfg_attr(windows, path = "keys/windows.rs")]
mod os;
use os::Handle;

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

fn open_key(dir: &Path, name: &str) -> Result<Handle> {
    // Joining a filename to a verbatim Windows path normalizes away `..`.
    // Reject parent traversal while the caller's original path is intact.
    #[cfg(windows)]
    ensure!(
        !dir.components()
            .any(|c| c == std::path::Component::ParentDir),
        "parent traversal is not allowed in key paths"
    );
    Handle::open(&dir.join(name))
}

/// Load `private.key` from the given configuration directory.
///
/// In addition to the path checks, require zero group and other permissions
/// on the file itself. The usual mode is `0600`.
pub fn secret(dir: &Path) -> Result<Secret> {
    let file = open_key(dir, "private.key").context("open private.key (run sg init)")?;
    ensure!(
        file.owner_only()?,
        "private.key must have owner-only permissions"
    );
    decode(file)
}

fn read_peer(dir: &Path) -> Result<Secret> {
    decode(open_key(dir, "peer.pub").context("open peer.pub")?)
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
        let mut file =
            os::create_new(path, true).context("create private key without overwriting")?;
        writeln!(file, "{}", key.as_str())?;
    } else {
        // Redirection can open a file before this process starts. Inspect
        // the actual stdout descriptor before sending a secret to it.
        let out = io::stdout();
        ensure!(
            !out.is_terminal() && os::keeps_secret(&out)?,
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
    os::create_dir(dir)?;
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
    let mut private = os::create_new(&dir.join("private.key"), true)
        .context("create private.key without overwriting")?;
    writeln!(private, "{}", encoded.as_str())?;
    let mut file = os::create_new(&dir.join("public.key"), false).context("create public.key")?;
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
    ensure!(file.owner_only()?, "expected owner-only service key");
    let mut bytes = Zeroizing::new(Vec::with_capacity(LIMIT + 1));
    file.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= LIMIT, "oversized service key");
    Ok(ssh_key::PrivateKey::from_openssh(&bytes[..])?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;
    #[cfg(unix)]
    use {
        nix::{
            sys::stat::Mode,
            unistd::{self, Uid},
        },
        os::trusted_owner,
        std::os::unix::fs::{PermissionsExt, symlink},
    };

    pub(crate) struct Scratch(pub(crate) PathBuf);

    impl Scratch {
        pub(crate) fn new() -> Result<Self> {
            let nonce = u64::from_ne_bytes(random()?);
            let dir = std::env::temp_dir()
                .canonicalize()?
                .join(format!("sg-keys-{nonce:x}"));
            os::create_dir(&dir)?;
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
        #[cfg(unix)]
        assert_eq!(path.metadata()?.permissions().mode() & 0o077, 0);
        assert!(genkey(Some(&path)).is_err());
        assert_eq!(original.as_slice(), secret(&tmp.0)?.as_slice());
        Ok(())
    }

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    // The access list rules themselves are tested in shellguard-winpal.
    #[cfg(windows)]
    #[test]
    fn device_files_load_and_a_shared_private_key_is_refused() -> Result<()> {
        let tmp = Scratch::new()?;
        let dir = tmp.0.join("keys");
        init(&dir)?;
        assert!(init(&dir).is_err());
        fs::copy(dir.join("public.key"), dir.join("peer.pub"))?;
        secret(&dir)?;
        peer(&dir)?;
        show(&dir)?;
        // Preserve the literal parent component even with a verbatim prefix.
        let mut traversal = dir.as_os_str().to_owned();
        traversal.push(r"\..\keys");
        let traversal = Path::new(&traversal);
        assert!(secret(traversal).is_err());
        assert!(peer(traversal).is_err());
        let result = std::process::Command::new("icacls")
            .arg(dir.join("private.key"))
            .args(["/grant", "*S-1-1-0:R"])
            .output()?;
        ensure!(result.status.success(), "{result:?}");
        assert!(secret(&dir).is_err());
        Ok(())
    }
}
