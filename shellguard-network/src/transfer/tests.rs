//! Exercise the async file interface both alone and under a live grant.
use super::{Body, Pool, drive, select};
use crate::service::{
    Msg,
    tests::{pair, pump_until, rotate},
};
use anyhow::Result;
use std::{fs, sync::mpsc, time::Duration};
#[cfg(unix)]
use std::{
    os::unix::fs::{PermissionsExt, symlink},
    sync::{Arc, Mutex},
};
use tempfile::tempdir;
use tokio::{runtime::Builder, sync::oneshot, time::timeout};

// Windows refuses these replacements. See shellguard_winpal::dir.
#[cfg(unix)]
#[test]
fn open_handles_survive_replacement_of_their_names() -> Result<()> {
    let temp = tempdir()?;
    let root = temp.path().canonicalize()?;
    let selected = root.join("selected");
    let moved = root.join("moved");
    fs::create_dir(&selected)?;
    fs::set_permissions(&selected, fs::Permissions::from_mode(0o700))?;
    fs::write(selected.join("in"), b"yes")?;

    Builder::new_current_thread().build()?.block_on(async {
        let pool = Pool::new(|| Ok(()))?;
        let source = select::source(&pool, &selected.join("in"), 3).await?;
        assert!(source.bytes().is_empty());
        let target = select::target(&pool, &selected.join("out"), 3).await?;

        // Change both names after selection. Neither read nor commit may
        // resolve the original path again.
        fs::rename(&selected, &moved)?;
        fs::create_dir(&selected)?;
        fs::write(selected.join("in"), b"bad")?;
        fs::rename(moved.join("in"), moved.join("old"))?;
        fs::write(moved.join("in"), b"new")?;

        let source = source.read().await?;
        assert_eq!(source.bytes(), b"yes");
        let mut stage = target.stage().await?;
        stage.block().copy_from_slice(source.bytes());
        assert!(source.read().await?.bytes().is_empty());
        let ready = stage.write().await?.finish().await?;
        assert!(!moved.join("out").exists());
        ready.commit(|| Ok(()))?;
        assert_eq!(fs::read(moved.join("out"))?, b"yes");
        assert!(!selected.join("out").exists());
        Ok(())
    })
}

#[test]
fn partial_abandoned_and_contended_copies_never_replace_a_name() -> Result<()> {
    let temp = tempdir()?;
    let dir = temp.path().canonicalize()?;
    let path = dir.join("out");
    Builder::new_current_thread().build()?.block_on(async {
        let pool = Pool::new(|| Ok(()))?;
        let stage = select::target(&pool, &path, 1).await?.stage().await?;
        assert!(stage.finish().await.is_err());
        let ready = select::target(&pool, &path, 0)
            .await?
            .stage()
            .await?
            .finish()
            .await?;
        drop(ready);
        assert_eq!(fs::read_dir(&dir)?.count(), 0);

        let ready = select::target(&pool, &path, 0)
            .await?
            .stage()
            .await?
            .finish()
            .await?;
        fs::write(&path, b"keep")?;
        assert!(ready.commit(|| Ok(())).is_err());
        assert_eq!(fs::read(path)?, b"keep");
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
        Ok(())
    })
}

#[cfg(unix)]
#[test]
fn selection_rejects_symlinks_and_shared_destinations_and_checks_eof() -> Result<()> {
    let temp = tempdir()?;
    let dir = temp.path().canonicalize()?;
    let src = dir.join("in");
    let alias = dir.join("alias");
    fs::write(&src, b"a")?;
    symlink("in", &alias)?;
    Builder::new_current_thread().build()?.block_on(async {
        let pool = Pool::new(|| Ok(()))?;
        assert!(select::source(&pool, &alias, 1).await.is_err());
        assert!(select::source(&pool, &src, 2).await.is_err());
        let source = select::source(&pool, &src, 1).await?;
        fs::write(&src, b"ab")?;
        assert!(source.read().await?.read().await.is_err());
        let source = select::source(&pool, &src, 2).await?;
        fs::write(&src, b"a")?;
        assert!(source.read().await.is_err());
        fs::create_dir(dir.join("x"))?;
        assert!(
            select::target(&pool, &dir.join("x/../out"), 0)
                .await
                .is_err()
        );
        let selected = select::target(&pool, &dir.join("out"), 0).await?;
        let ready = select::target(&pool, &dir.join("out"), 0)
            .await?
            .stage()
            .await?
            .finish()
            .await?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o770))?;
        assert!(selected.stage().await.is_err());
        assert!(
            ready
                .commit(|| panic!("invalid parent reached authorization"))
                .is_err()
        );
        assert!(select::target(&pool, &dir.join("out"), 0).await.is_err());
        Ok(())
    })
}

#[cfg(windows)]
#[test]
fn selection_checks_length_traversal_and_shared_directories() -> Result<()> {
    let temp = tempdir()?;
    let dir = temp.path().canonicalize()?;
    let src = dir.join("in");
    fs::write(&src, b"a")?;
    Builder::new_current_thread().build()?.block_on(async {
        let pool = Pool::new(|| Ok(()))?;
        assert!(select::source(&pool, &src, 2).await.is_err());
        let source = select::source(&pool, &src, 1).await?;
        // The open source blocks writers, so it cannot change underneath us.
        assert!(fs::write(&src, b"ab").is_err());
        assert_eq!(source.read().await?.bytes(), b"a");
        for name in ["x\\..\\out", "out:stream", "NUL", "out."] {
            let mut path = dir.as_os_str().to_owned();
            path.push("\\");
            path.push(name);
            let result = select::target(&pool, path.as_ref(), 0).await;
            assert!(result.is_err(), "{name}");
        }
        let selected = select::target(&pool, &dir.join("out"), 0).await?;
        let ready = select::target(&pool, &dir.join("out"), 0)
            .await?
            .stage()
            .await?
            .finish()
            .await?;
        let shared = std::process::Command::new("icacls")
            .arg(&dir)
            .args(["/grant", "*S-1-1-0:(OI)(CI)M"])
            .output()?;
        assert!(shared.status.success(), "{shared:?}");
        assert!(selected.stage().await.is_err());
        assert!(
            ready
                .commit(|| panic!("invalid parent reached authorization"))
                .is_err()
        );
        assert!(select::target(&pool, &dir.join("out"), 0).await.is_err());
        Ok(())
    })
}

const LIMIT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn the_local_lease_expires_without_a_disk_wake() -> Result<()> {
    let (_a, mut b) = pair(&["--upload", "in", "--bytes", "1"], false).await?;
    b.clock.lease = b.clock.start.elapsed() + Duration::from_millis(200);
    let result: Result<()> = timeout(
        LIMIT,
        drive(&mut b, Body::Receiving(1), std::future::pending()),
    )
    .await?;
    assert!(matches!(result, Err(e) if e.to_string().contains("lease expired")));
    Ok(())
}

#[tokio::test]
async fn an_early_receipt_stops_the_sender_before_the_first_block() -> Result<()> {
    let temp = tempdir()?;
    let src = temp.path().canonicalize()?.join("data");
    fs::write(&src, b"secret")?;
    let (mut a, mut b) = pair(&["--upload", "src", "--bytes", "6"], false).await?;
    b.write(super::PUBLISHED).await?;
    timeout(LIMIT, async {
        while !a.stream().can_recv() {
            b.step().await?;
            a.step().await?;
            tokio::task::yield_now().await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    let err = super::send(&mut a, &src, 6).await.unwrap_err();
    assert!(err.to_string().contains("premature file result"));
    b.step().await?;
    assert_eq!(a.stream().send_queue(), 0);
    assert_eq!(b.stream().recv_queue(), 0);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn cancellation_unlinks_the_file_even_when_the_write_finishes_later() -> Result<()> {
    let temp = tempdir()?;
    let dir = temp.path().canonicalize()?;
    let dst = dir.join("out");
    let (_a, mut b) = pair(&["--upload", "in", "--bytes", "1"], false).await?;
    let cancel = b.clock.stop.trigger()?;
    let check = b.clock.check_on_start();
    let pause = Arc::new(Mutex::new(
        None::<(oneshot::Sender<()>, mpsc::Receiver<()>)>,
    ));
    let next = pause.clone();
    let pool = Pool::new(move || {
        check()?;
        if let Some((entered, gate)) = next.lock().unwrap().take() {
            entered.send(()).unwrap();
            gate.recv_timeout(LIMIT + LIMIT)?;
        }
        Ok(())
    })?;
    let mut stage = select::target(&pool, &dst, 1).await?.stage().await?;
    stage.block().copy_from_slice(b"x");
    let pending = fs::read_dir(&dir)?.next().unwrap()?.path();
    let mut inode = fs::File::open(pending)?;

    // Hold the actual write just after the worker's start check. Keep a
    // second descriptor so we can inspect the unlinked inode afterwards.
    let (entered, started) = oneshot::channel();
    let (release, gate) = mpsc::channel();
    *pause.lock().unwrap() = Some((entered, gate));
    let (result, ()) = timeout(LIMIT, async {
        tokio::join!(drive(&mut b, Body::Receiving(0), stage.write()), async {
            started.await.unwrap();
            cancel();
        })
    })
    .await?;
    assert!(matches!(result, Err(e) if e.to_string().contains("revoked")));
    assert_eq!(fs::read_dir(&dir)?.count(), 0);
    assert_eq!(inode.metadata()?.len(), 0);
    release.send(())?;
    timeout(LIMIT, async {
        while inode.metadata().unwrap().len() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let mut bytes = vec![];
    std::io::Read::read_to_end(&mut inode, &mut bytes)?;
    assert_eq!(bytes, b"x");
    assert_eq!(fs::read_dir(&dir)?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn a_lost_receipt_keeps_disk_completion_behind_the_handover() -> Result<()> {
    let (mut a, mut b) = pair(&["--upload", "in", "--bytes", "1"], false).await?;
    let old = a.stack.binding;
    let (entered, started) = oneshot::channel();
    let (release, gate) = mpsc::channel();
    let (done, finished) = oneshot::channel();
    let mut hold = Some(release);
    b.peer.test_filter(move |out, _, msg| {
        use shellguard_protocol::TestAction;
        if !out
            && matches!(msg, Msg::Moved(..))
            && let Some(release) = hold.take()
        {
            release.send(()).unwrap();
            return TestAction::Drop;
        }
        TestAction::Pass
    });
    let pool = Pool::new(b.clock.check_on_start())?;
    let owner = async {
        drive(
            &mut b,
            Body::Receiving(1),
            pool.blocking(move || {
                entered.send(()).unwrap();
                gate.recv_timeout(LIMIT + LIMIT)?;
                Ok(())
            }),
        )
        .await?;
        assert_ne!(b.stack.binding, old);
        assert_eq!(b.continuity.as_ref().unwrap().epochs(), (1, 1));
        done.send(()).unwrap();
        Ok::<_, anyhow::Error>(())
    };
    let other = async {
        started.await?;
        rotate(&mut a)?;
        pump_until(&mut a, finished).await
    };
    timeout(LIMIT, async { tokio::try_join!(owner, other) }).await??;
    assert_eq!(a.stack.binding, b.stack.binding);
    Ok(())
}

#[test]
fn a_queued_worker_rechecks_revocation_even_if_the_owner_keeps_polling() -> Result<()> {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()?;
    runtime.block_on(async {
        let (_a, b) = pair(&["--upload", "in", "--bytes", "1"], false).await?;
        let pool = Pool::new(b.clock.check_on_start())?;
        let cancel = b.clock.stop.trigger()?;
        let (release, gate) = mpsc::channel();
        let (started, entered) = oneshot::channel();
        let (issued, check) = mpsc::channel();
        let busy = tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            gate.recv_timeout(LIMIT)
        });
        entered.await?;
        let queued = pool.blocking(move || {
            issued.send(())?;
            Ok(())
        });
        // Schedule behind the busy worker before revoking the grant.
        tokio::pin!(queued);
        tokio::select! {
            biased;
            _ = &mut queued => panic!("worker should be busy"),
            () = std::future::ready(()) => {}
        }
        cancel();
        release.send(())?;
        busy.await??;
        assert!(queued.await.unwrap_err().to_string().contains("revoked"));
        assert!(check.try_recv().is_err());
        Ok(())
    })
}
