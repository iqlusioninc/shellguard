use anyhow::{Result, ensure};
use portable_pty::Child;
use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

/// Tests cross-built on another machine set SHELLGUARD_TEST_SG as well as
/// SHELLGUARD_TEST_SGD. Cargo's compiled path only exists on the build host.
pub fn sg() -> &'static str {
    static CLIENT: OnceLock<String> = OnceLock::new();
    CLIENT.get_or_init(|| {
        env::var("SHELLGUARD_TEST_SG").unwrap_or_else(|_| env!("CARGO_BIN_EXE_sg").into())
    })
}

/// Keep strict symlink rejection in the product and give it a physical path.
/// On macOS the default temporary directory lies below the /var symlink.
#[allow(dead_code)]
pub fn tempdir() -> Result<tempfile::TempDir> {
    Ok(tempfile::tempdir_in(env::temp_dir().canonicalize()?)?)
}

/// Cargo only exports CARGO_BIN_EXE_* for binaries in the package under test.
/// CI builds the daemon explicitly. For a standalone cargo test, build it
/// once before spawning the test processes, using the test's target directory.
pub fn server() -> &'static Path {
    static SERVER: OnceLock<PathBuf> = OnceLock::new();
    SERVER.get_or_init(|| {
        if let Some(path) = env::var_os("SHELLGUARD_TEST_SGD") {
            return PathBuf::from(path)
                .canonicalize()
                .expect("SHELLGUARD_TEST_SGD");
        }
        let profile = Path::new(env!("CARGO_BIN_EXE_sg")).parent().unwrap();
        let mut cargo = Command::new(env!("CARGO"));
        cargo.args(["build", "--locked", "-p", "sgd", "--bin", "sgd"]);
        #[cfg(feature = "ml-kem")]
        cargo.args(["--features", "ml-kem"]);
        #[cfg(feature = "network")]
        cargo.args(["--features", "network"]);
        cargo.arg("--target-dir").arg(profile.parent().unwrap());
        if profile.ends_with("release") {
            cargo.arg("--release");
        }
        assert!(cargo.status().expect("build sgd").success());
        profile
            .join("sgd")
            .with_extension(env::consts::EXE_EXTENSION)
    })
}

// A failed assertion must not leave a listener or an interactive shell running.
pub struct Process(pub Box<dyn Child>);

impl Drop for Process {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[allow(dead_code)]
pub fn run(dir: &Path, program: &str, args: &[&str]) -> Result<String> {
    let mut cmd = Command::new(program);
    cmd.args(args).env_clear().env("HOME", dir).current_dir(dir);
    // Windows cannot load its networking or crypto libraries without this.
    #[cfg(windows)]
    cmd.env("SystemRoot", env::var_os("SystemRoot").unwrap_or_default());
    let result = cmd.output()?;
    ensure!(result.status.success(), "{program} failed: {result:?}");
    Ok(String::from_utf8(result.stdout)?)
}
