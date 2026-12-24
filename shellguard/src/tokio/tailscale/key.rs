use std::{io::Read, path::Path};

use anyhow::{Context, Result, ensure};
use shellguard_protocol::keys::open_private;
use zeroize::Zeroizing;

const FILE: &str = "tailscale.authkey";
const LIMIT: usize = 4096;

/// Only forward an auth key to the Tailscale control plane. A private file
/// could also contain a ShellGuard device key or an unrelated credential.
pub(super) fn load(dir: &Path) -> Result<Zeroizing<String>> {
    let file = open_private(&dir.join(FILE)).context("open tailscale.authkey")?;
    // Reserve the extra byte up front so a growing buffer cannot leave
    // copies of the credential in freed allocations.
    let mut key = Zeroizing::new(String::with_capacity(LIMIT + 1));
    file.take((LIMIT + 1) as u64)
        .read_to_string(&mut key)
        .context("read tailscale.authkey")?;
    ensure!(key.len() <= LIMIT, "oversized tailscale.authkey");
    if key.ends_with('\n') {
        key.pop();
        if key.ends_with('\r') {
            key.pop();
        }
    }
    ensure!(
        key.strip_prefix("tskey-auth-").is_some_and(|body| {
            body.bytes().any(|b| b.is_ascii_alphanumeric())
                && body
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        }),
        "expected a single Tailscale auth key in tailscale.authkey"
    );
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::{self, Permissions},
        os::unix::fs::{PermissionsExt, symlink},
    };

    const EXAMPLE: &str = "tskey-auth-test-only";

    fn directory() -> Result<tempfile::TempDir> {
        Ok(tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize()?)?)
    }

    fn write(dir: &Path, contents: impl AsRef<[u8]>) -> Result<()> {
        let path = dir.join(FILE);
        fs::write(&path, contents)?;
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        Ok(())
    }

    #[test]
    fn accepts_one_auth_key_with_an_optional_line_ending() -> Result<()> {
        let tmp = directory()?;
        let dir = tmp.path();
        for ending in ["", "\n", "\r\n"] {
            write(dir, format!("{EXAMPLE}{ending}"))?;
            assert!(load(dir)?.as_str() == EXAMPLE);
        }
        Ok(())
    }

    #[test]
    fn rejects_accessible_files_and_symlinks() -> Result<()> {
        let tmp = directory()?;
        let dir = tmp.path();
        write(dir, EXAMPLE)?;
        let path = dir.join(FILE);
        fs::set_permissions(&path, Permissions::from_mode(0o640))?;
        assert!(load(dir).is_err());
        fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        fs::set_permissions(dir, Permissions::from_mode(0o770))?;
        assert!(load(dir).is_err());
        fs::set_permissions(dir, Permissions::from_mode(0o700))?;
        symlink(dir, dir.join("alias"))?;
        assert!(load(&dir.join("alias")).is_err());
        fs::rename(&path, dir.join("target"))?;
        symlink("target", path)?;
        assert!(load(dir).is_err());
        Ok(())
    }

    #[test]
    fn rejects_other_credentials_without_echoing_them() -> Result<()> {
        let tmp = directory()?;
        let dir = tmp.path();
        for contents in [
            "unrelated-private-material",
            "tskey-api-test-only",
            "tskey-client-test-only",
            "tskey-auth-",
            "tskey-auth-test only",
            "tskey-auth-test\t",
            "tskey-auth-test\r",
            "tskey-auth-test\n\n",
            "tskey-auth-test\0",
            "tskey-auth-test\nsecond",
        ] {
            write(dir, contents)?;
            let err = load(dir).err().context("accepted invalid auth key")?;
            assert!(!format!("{err:#}").contains(contents));
        }
        write(dir, b"tskey-auth-test\xff")?;
        assert!(load(dir).is_err());
        Ok(())
    }

    #[test]
    fn refuses_a_valid_prefix_of_an_oversized_file() -> Result<()> {
        let tmp = directory()?;
        let dir = tmp.path();
        let mut contents = EXAMPLE.to_owned() + &"a".repeat(LIMIT - EXAMPLE.len());
        write(dir, &contents)?;
        assert!(load(dir).is_ok());
        contents.push('\n');
        write(dir, contents)?;
        assert!(load(dir).is_err());
        Ok(())
    }
}
