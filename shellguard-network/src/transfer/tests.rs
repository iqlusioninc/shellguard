//! Exercise the async file interface both alone and under a live grant.
use super::{Body, Source, Target, drive, driver::Pool};
use crate::service::{
    Msg,
    tests::{pair, pump_until, rotate},
};
use anyhow::Result;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    sync::mpsc,
    time::Duration,
};
use tempfile::tempdir;
use tokio::{runtime::Builder, sync::oneshot, time::timeout};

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
        let pool = Pool::fixture();
        let source = Source::open(&pool, &selected.join("in"), 3).await?;
        assert!(source.bytes().is_empty());
        let target = Target::open(&pool, &selected.join("out"), 3).await?;

        // Change both names after selection. Neither read nor commit may
        // resolve the original path again.
        fs::rename(&selected, &moved)?;
        fs::create_dir(&selected)?;
        fs::write(selected.join("in"), b"bad")?;
        fs::rename(moved.join("in"), moved.join("old"))?;
        fs::write(moved.join("in"), b"new")?;

        let source = source.read(&pool).await?;
        assert_eq!(source.bytes(), b"yes");
        let mut stage = target.stage(&pool).await?;
        stage.block().copy_from_slice(source.bytes());
        assert!(source.read(&pool).await?.bytes().is_empty());
        let ready = stage.write(&pool).await?.finish(&pool).await?;
        assert!(!moved.join("out").exists());
        ready.commit()?;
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
        let pool = Pool::fixture();
        let stage = Target::open(&pool, &path, 1).await?.stage(&pool).await?;
        assert!(stage.finish(&pool).await.is_err());
        let ready = Target::open(&pool, &path, 0)
            .await?
            .stage(&pool)
            .await?
            .finish(&pool)
            .await?;
        drop(ready);
        assert_eq!(fs::read_dir(&dir)?.count(), 0);

        let ready = Target::open(&pool, &path, 0)
            .await?
            .stage(&pool)
            .await?
            .finish(&pool)
            .await?;
        fs::write(&path, b"keep")?;
        assert!(ready.commit().is_err());
        assert_eq!(fs::read(path)?, b"keep");
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
        Ok(())
    })
}

#[test]
fn selection_rejects_symlinks_and_shared_destinations_and_checks_eof() -> Result<()> {
    let temp = tempdir()?;
    let dir = temp.path().canonicalize()?;
    let src = dir.join("in");
    let alias = dir.join("alias");
    fs::write(&src, b"a")?;
    symlink("in", &alias)?;
    Builder::new_current_thread().build()?.block_on(async {
        let pool = Pool::fixture();
        assert!(Source::open(&pool, &alias, 1).await.is_err());
        assert!(Source::open(&pool, &src, 2).await.is_err());
        let source = Source::open(&pool, &src, 1).await?;
        fs::write(&src, b"ab")?;
        assert!(source.read(&pool).await?.read(&pool).await.is_err());
        let source = Source::open(&pool, &src, 2).await?;
        fs::write(&src, b"a")?;
        assert!(source.read(&pool).await.is_err());
        fs::create_dir(dir.join("x"))?;
        assert!(Target::open(&pool, &dir.join("x/../out"), 0).await.is_err());
        let selected = Target::open(&pool, &dir.join("out"), 0).await?;
        let ready = Target::open(&pool, &dir.join("out"), 0)
            .await?
            .stage(&pool)
            .await?
            .finish(&pool)
            .await?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o770))?;
        assert!(selected.stage(&pool).await.is_err());
        assert!(ready.check_parent().is_err());
        assert!(Target::open(&pool, &dir.join("out"), 0).await.is_err());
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

#[tokio::test]
async fn cancellation_unlinks_the_file_even_when_the_write_finishes_later() -> Result<()> {
    let temp = tempdir()?;
    let dir = temp.path().canonicalize()?;
    let dst = dir.join("out");
    let (_a, mut b) = pair(&["--upload", "in", "--bytes", "1"], false).await?;
    let cancel = b.clock.stop.trigger()?;
    let pool = Pool::new(&b);
    let mut stage = Target::open(&pool, &dst, 1).await?.stage(&pool).await?;
    stage.block().copy_from_slice(b"x");
    let pending = fs::read_dir(&dir)?.next().unwrap()?.path();
    let mut inode = fs::File::open(pending)?;

    // Hold the actual write just after the worker's start check. Keep a
    // second descriptor so we can inspect the unlinked inode afterwards.
    let (entered, started) = oneshot::channel();
    let (release, gate) = mpsc::channel();
    let held = pool.pause(entered, gate, LIMIT + LIMIT);
    let (result, ()) = timeout(LIMIT, async {
        tokio::join!(
            drive(&mut b, Body::Receiving(0), stage.write(&held)),
            async {
                started.await.unwrap();
                cancel();
            }
        )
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
    let pool = Pool::new(&b);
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
        let pool = Pool::new(&b);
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
