//! Status and its alias must reject local key material before printing.

#![cfg(unix)]

#[allow(dead_code)]
mod support;

use anyhow::Result;
use base64ct::{Base64, Encoding};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    process::Command,
};

#[test]
fn status_keeps_private_key_out_of_diagnostics() -> Result<()> {
    let dir = support::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let private = dir.path().join("private.key");
    let pin = dir.path().join("peer.pub");
    let synthetic = Base64::encode_string(&[42; 32]);
    fs::write(&private, &synthetic)?;
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600))?;

    for action in ["status", "show"] {
        let run = || {
            Command::new(support::sg())
                .env_clear()
                .current_dir(dir.path())
                .args(["--config-dir", ".", action])
                .output()
        };
        let unpaired = run()?;
        assert!(unpaired.status.success());
        assert!(String::from_utf8(unpaired.stdout)?.contains("(unpaired)"));

        for setup in ["copy", "hardlink", "symlink", "dangling"] {
            match setup {
                "copy" => {
                    fs::write(&pin, format!("  {synthetic}\r\n"))?;
                    fs::set_permissions(&pin, fs::Permissions::from_mode(0o600))?;
                }
                "hardlink" => fs::hard_link(&private, &pin)?,
                "symlink" => symlink("private.key", &pin)?,
                _ => symlink("missing", &pin)?,
            }
            let output = run()?;
            // Keep diagnostics out of the test log even on failure.
            assert!(!output.status.success(), "{action} accepted {setup}");
            assert!(output.stdout.is_empty(), "{action} printed for {setup}");
            assert!(!String::from_utf8_lossy(&output.stderr).contains(&synthetic));
            fs::remove_file(&pin)?;
        }
    }
    Ok(())
}
