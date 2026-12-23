//! End-to-end loopback tests for `sg cp` (canonical file transfer over `Exec`).

use super::*;
use std::io::{BufRead, BufReader};

struct CpPair {
    _root: tempfile::TempDir,
    key: &'static str,
    client: std::path::PathBuf,
    server: std::path::PathBuf,
}

impl CpPair {
    fn new() -> Result<Self> {
        let root = tempfile::tempdir()?;
        let client = root.path().join("client");
        let server = root.path().join("server");
        for dir in [&client, &server] {
            fs::DirBuilder::new().mode(0o700).create(dir)?;
            run(dir, SG, &["--config-dir", ".", "init"])?;
        }
        fs::copy(client.join("public.key"), server.join("peer.pub"))?;
        fs::copy(server.join("public.key"), client.join("peer.pub"))?;
        let key = issue_certificate(
            &client,
            &server,
            &shellguard_protocol::account()?,
            &Identity::MlDsa(Algorithm::MlDsa44),
        )?;
        Ok(Self {
            _root: root,
            key,
            client,
            server,
        })
    }

    fn start(&self) -> Result<(Process, String)> {
        let mut daemon = Command::new(support::server())
            .args(["--config-dir", ".", "--listen", LOCAL])
            .env_clear()
            .env("HOME", &self.server)
            .env("SHELL", "/bin/sh")
            .current_dir(&self.server)
            .stderr(Stdio::piped())
            .spawn()?;
        let mut log = BufReader::new(daemon.stderr.take().unwrap());
        let guard = Process(Box::new(daemon));
        for line in log.by_ref().lines() {
            if let Some((addr, _)) = line?
                .strip_prefix("Listening on ")
                .and_then(|s| s.split_once(" for "))
            {
                thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));
                return Ok((guard, addr.to_owned()));
            }
        }
        anyhow::bail!("listener exited")
    }

    fn cp(&self, addr: &str, args: &[&str]) -> Result<std::process::Output> {
        let port = addr.rsplit_once(':').unwrap().1;
        Ok(Command::new(SG)
            .env_clear()
            .env("HOME", &self.client)
            .current_dir(&self.client)
            .args([
                "--config-dir",
                ".",
                "cp",
                "-p",
                port,
                "-i",
                self.key,
                "--remote-sgd",
            ])
            .arg(support::server())
            .args(args)
            .output()?)
    }
}

#[test]
fn cp_upload_download_recursive_and_reject_symlink() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let pair = CpPair::new()?;
    let (_listener, addr) = pair.start()?;

    let payload = vec![0x42u8; 40_000];
    let local_src = pair.client.join("payload.bin");
    fs::write(&local_src, &payload)?;
    fs::set_permissions(&local_src, fs::Permissions::from_mode(0o751))?;

    let remote_file = pair.server.join("uploaded.bin");
    let up = pair.cp(
        &addr,
        &[
            local_src.to_str().unwrap(),
            &format!("127.0.0.1:{}", remote_file.display()),
        ],
    )?;
    ensure!(
        up.status.success(),
        "upload failed: {}",
        String::from_utf8_lossy(&up.stderr)
    );
    assert_eq!(fs::read(&remote_file)?, payload);
    assert_eq!(
        fs::metadata(&remote_file)?.permissions().mode() & 0o777,
        0o751
    );

    let (_l_down, addr_down) = pair.start()?;
    let local_dst = pair.client.join("downloaded.bin");
    let down = pair.cp(
        &addr_down,
        &[
            &format!("127.0.0.1:{}", remote_file.display()),
            local_dst.to_str().unwrap(),
        ],
    )?;
    ensure!(
        down.status.success(),
        "download failed: {}",
        String::from_utf8_lossy(&down.stderr)
    );
    assert_eq!(fs::read(&local_dst)?, payload);

    // Multi-file upload into an existing remote directory.
    let multi_a = pair.client.join("one.txt");
    let multi_b = pair.client.join("two.txt");
    fs::write(&multi_a, b"first")?;
    fs::write(&multi_b, b"second")?;
    let remote_multi = pair.server.join("multi_dir");
    fs::create_dir_all(&remote_multi)?;
    let (_l_multi, addr_multi) = pair.start()?;
    let up_multi = pair.cp(
        &addr_multi,
        &[
            multi_a.to_str().unwrap(),
            multi_b.to_str().unwrap(),
            &format!("127.0.0.1:{}", remote_multi.display()),
        ],
    )?;
    ensure!(
        up_multi.status.success(),
        "multi upload failed: {}",
        String::from_utf8_lossy(&up_multi.stderr)
    );
    assert_eq!(fs::read(remote_multi.join("one.txt"))?, b"first");
    assert_eq!(fs::read(remote_multi.join("two.txt"))?, b"second");

    // Recursive directory upload and download.
    let src_dir = pair.client.join("tree");
    fs::create_dir_all(src_dir.join("sub"))?;
    fs::write(src_dir.join("a.txt"), b"alpha")?;
    fs::write(src_dir.join("sub/b.txt"), b"beta")?;

    let (_l2, addr2) = pair.start()?;
    let remote_dir = pair.server.join("remote_tree");
    let up_dir = pair.cp(
        &addr2,
        &[
            "-r",
            src_dir.to_str().unwrap(),
            &format!("127.0.0.1:{}", remote_dir.display()),
        ],
    )?;
    ensure!(
        up_dir.status.success(),
        "dir upload failed: {}",
        String::from_utf8_lossy(&up_dir.stderr)
    );
    assert_eq!(fs::read(remote_dir.join("a.txt"))?, b"alpha");
    assert_eq!(fs::read(remote_dir.join("sub/b.txt"))?, b"beta");

    // Symlink source must fail cleanly.
    let (_l3, addr3) = pair.start()?;
    let link = pair.client.join("link.bin");
    std::os::unix::fs::symlink(&local_src, &link)?;
    let bad = pair.cp(
        &addr3,
        &[
            link.to_str().unwrap(),
            &format!("127.0.0.1:{}", pair.server.join("nope.bin").display()),
        ],
    )?;
    assert!(!bad.status.success());
    assert!(!pair.server.join("nope.bin").exists());
    Ok(())
}
