#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStringExt;

use anyhow::{Result, ensure};
use cap_async::{Dir, Pool, Source, Target};
use std::{
    ffi::OsString,
    fs,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};
use tempfile::TempDir;
use tokio::{runtime::Builder, sync::oneshot};

fn private_dir() -> Result<(TempDir, Dir)> {
    let temp = tempfile::tempdir()?;
    #[cfg(unix)]
    let dir = {
        use std::os::unix::fs::PermissionsExt;
        let file = fs::File::open(temp.path())?;
        file.set_permissions(fs::Permissions::from_mode(0o700))?;
        Dir::from_std_file(file)
    };
    #[cfg(windows)]
    let (dir, _) = Dir::select(&temp.path().join("leaf"))?;
    Ok((temp, dir))
}

#[tokio::test]
async fn selection_requires_one_literal_leaf() -> Result<()> {
    let (_temp, dir) = private_dir()?;
    // A missing file must not mask a failure to reject path syntax.
    let pool = Pool::new(|| Ok(()))?;
    for name in [
        "", ".", "..", "/", "/in", "./in", "a/b", "a//b", "in/", "in/.", "../in", "in\0",
    ] {
        let source = Source::open(&pool, dir.try_clone()?, name.into(), 0).await;
        let target = Target::open(&pool, dir.try_clone()?, name.into(), 0).await;
        for error in [source.err(), target.err()] {
            assert_eq!(
                error.expect("accepted a path").to_string(),
                "expected one filename"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn copy_blocks_and_publish_once_without_following_symlinks() -> Result<()> {
    let (temp, dir) = private_dir()?;
    let root = temp.path();
    let pool = Pool::new(|| Ok(()))?;
    // APFS only accepts UTF-8 names. Linux filenames are arbitrary bytes.
    #[cfg(target_os = "linux")]
    let input = OsString::from_vec(vec![b'x', 0xff]);
    #[cfg(not(target_os = "linux"))]
    let input = OsString::from("x\u{e9}");
    let data = vec![42; 16_389];
    let size = data.len() as u64;
    fs::write(root.join(&input), &data)?;
    // Creating a symlink on Windows needs a privilege. A plain file still
    // checks that publication never replaces a name.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&input, root.join("alias"))?;
        let source = Source::open(&pool, dir.try_clone()?, "alias".into(), size).await;
        assert!(source.is_err());
    }
    #[cfg(windows)]
    fs::write(root.join("alias"), &data)?;
    let mut source = Source::open(&pool, dir.try_clone()?, input, size).await?;
    let mut stage = Target::open(&pool, dir.try_clone()?, "out".into(), size)
        .await?
        .stage()
        .await?;
    while stage.remaining() > 0 {
        source = source.read().await?;
        stage.block().copy_from_slice(source.bytes());
        stage = stage.write().await?;
    }
    assert!(source.read().await?.bytes().is_empty());
    let ready = stage.finish().await?;
    assert!(!root.join("out").exists());
    ready.commit(|| Ok(()))?;
    assert_eq!(fs::read(root.join("out"))?, data);
    #[cfg(unix)]
    assert_eq!(
        std::os::unix::fs::MetadataExt::mode(&fs::metadata(root.join("out"))?) & 0o077,
        0
    );
    #[cfg(windows)]
    shellguard_winpal::fs::open_trusted(
        &root.join("out"),
        shellguard_winpal::security::Rule::Private,
    )?;

    for name in ["out", "alias"] {
        let ready = Target::open(&pool, dir.try_clone()?, name.into(), 0)
            .await?
            .stage()
            .await?
            .finish()
            .await?;
        assert!(ready.commit(|| Ok(())).is_err());
        assert_eq!(fs::read(root.join(name))?, data);
    }
    Ok(())
}

#[tokio::test]
async fn publication_requires_both_original_policy_and_owner() -> Result<()> {
    let (temp, dir) = private_dir()?;
    for revoke in [true, false] {
        let stopped = Arc::new(AtomicBool::new(false));
        let flag = stopped.clone();
        let pool = Pool::new(move || {
            ensure!(!flag.load(Ordering::SeqCst), "revoked");
            Ok(())
        })?;
        let ready = Target::open(&pool, dir.try_clone()?, "out".into(), 0)
            .await?
            .stage()
            .await?
            .finish()
            .await?;
        drop(pool);
        stopped.store(revoke, Ordering::SeqCst);
        let err = ready.commit(|| anyhow::bail!("owner denied")).unwrap_err();
        assert_eq!(
            err.to_string(),
            if revoke { "revoked" } else { "owner denied" }
        );
        assert_eq!(fs::read_dir(temp.path())?.count(), 0);
    }
    Ok(())
}

#[test]
fn dropping_a_queued_operation_aborts_it_before_start() -> Result<()> {
    let runtime = Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()?;
    runtime.block_on(async {
        let pool = Pool::new(|| Ok(()))?;
        let (entered, started) = oneshot::channel();
        let (release, gate) = mpsc::channel();
        let busy = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            gate.recv_timeout(Duration::from_secs(5))
        });
        started.await?;
        let (issued, check) = mpsc::channel();
        let queued = pool.blocking(move || {
            issued.send(())?;
            Ok(())
        });
        tokio::select! {
            biased;
            _ = queued => panic!("worker should be busy"),
            () = std::future::ready(()) => {}
        }
        release.send(())?;
        busy.await??;
        pool.blocking(|| Ok(())).await?;
        assert_eq!(check.try_recv(), Err(mpsc::TryRecvError::Disconnected));
        Ok(())
    })
}
