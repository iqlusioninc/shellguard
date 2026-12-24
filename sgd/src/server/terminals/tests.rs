use super::*;

const INITIAL: Scope = Scope {
    id: [2; 16],
    epoch: 0,
};

impl Sessions {
    fn try_move(&mut self, id: Id, from: ReplyPath, epoch: u64, to: ReplyPath) -> bool {
        let Some(active) = self.active() else {
            return false;
        };
        let proposed = Move::fixture(&active.key, Scope { id, epoch }, from, to);
        self.commit_handover(proposed)
    }
}

fn test_sessions() -> Result<Sessions> {
    let mut sessions = Sessions::default();
    for number in 1..=2 {
        let instance = sessions.terminals.instances.allocate().unwrap();
        let terminal = pty::test_terminal("/bin/sh", &["-i"])?;
        sessions.terminals.entries.push(Shell::new(
            instance,
            None,
            number,
            None,
            Owner::Sha256([1; 32]),
            terminal,
        ));
    }
    sessions.terminals.entries[1].install(
        Attachment {
            scope: INITIAL,
            binding: ReplyPath::fixture(3),
            key: Arc::new(HandoverKey::generate()?),
            validity: Validity(0..u64::MAX),
            confirmed: false,
        },
        #[cfg(feature = "network")]
        None,
    )?;
    Ok(sessions)
}

pub(in crate::server) fn test_link() -> Result<ServerLink> {
    use shellguard_protocol::{Peer, Timestamp};
    use std::{
        io,
        net::SocketAddr,
        task::{Context, Poll},
    };

    struct Disconnected;
    impl shellguard_network::udp::Datagram for Disconnected {
        fn try_recv_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            Err(io::ErrorKind::WouldBlock.into())
        }
        fn try_send_to(&self, _: &[u8], _: SocketAddr) -> io::Result<usize> {
            panic!("an unpaired listener cannot emit a reply");
        }
        fn poll_recv_ready(&self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    let peer = Peer::new(
        None,
        random()?.into(),
        [42; 32],
        random()?.into(),
        Timestamp::now(),
    )?;
    Ok(ServerLink::new(Disconnected, peer))
}

#[tokio::test]
async fn idle_listener_has_no_periodic_deadline() -> Result<()> {
    let mut link = test_link()?;
    link.tick()?;
    let mut deadlines = Deadlines::default();
    deadlines.include(Handshake::default().deadline());
    deadlines.include(Handover::default().deadline());
    let mut wait = Sessions::default().interests(&mut deadlines, &link)?;
    let until = deadlines.arm(&mut wait)?;
    assert!(until.is_none());
    tokio::select! {
        biased;
        result = wait.wait(link.wait(until)) => panic!("idle wake: {result:?}"),
        () = std::future::ready(()) => {}
    }
    Ok(())
}

#[test]
fn final_ack_is_scoped_and_expires_without_extending_on_retry() {
    let path = ReplyPath::fixture(3);
    let now = Instant::now();
    let mut receipt = CloseReceipt {
        scope: INITIAL,
        binding: path,
        validity: Validity(0..u64::MAX),
        accepted: 12,
        at: now,
    };
    assert_eq!(receipt.ack(INITIAL, path, now), Some(12));
    assert_eq!(
        receipt.ack(
            Scope {
                id: [9; 16],
                ..INITIAL
            },
            path,
            now
        ),
        None
    );
    assert_eq!(receipt.ack(INITIAL, path, now + CLOSE_WINDOW / 2), Some(12));
    assert_eq!(receipt.ack(INITIAL, path, now + CLOSE_WINDOW), None);
    assert_eq!(receipt.ack(INITIAL, ReplyPath::fixture(4), now), None);
    assert_eq!(
        receipt.ack(
            Scope {
                epoch: 1,
                ..INITIAL
            },
            path,
            now
        ),
        None
    );
    receipt.validity = Validity(0..1);
    assert_eq!(receipt.ack(INITIAL, path, now), None);
}

#[test]
fn duplicate_close_preserves_other_jobs_and_final_input_ack() -> Result<()> {
    let mut sessions = test_sessions()?;
    let mut link = test_link()?;
    let path = ReplyPath::fixture(3);
    for seq in 1..=7 {
        sessions.terminals.entries[1]
            .session
            .resize(seq, 80, 24, |_, _| Ok(()))?;
    }
    sessions.receive(&mut link, path, Msg::Close(INITIAL))?;
    sessions.receive(&mut link, path, Msg::Close(INITIAL))?;
    assert_eq!(sessions.terminals.entries.len(), 1);
    assert_eq!(sessions.terminals.entries[0].number, 1);
    let receipt = sessions.closed.as_ref().unwrap();
    assert_eq!(receipt.ack(INITIAL, path, receipt.at), Some(7));
    assert!(sessions.active().is_none());
    Ok(())
}

#[test]
fn pipe_and_pty_records_cannot_operate_on_each_other() -> Result<()> {
    use shellguard_protocol::pipe::{Command, Message};
    let mut sessions = test_sessions()?;
    let mut link = test_link()?;
    let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
    let owner = Owner::Sha256([1; 32]);
    let name = "test".parse().unwrap();
    let (spec, _) = Command::encode(name, &["true".into()], 5)?;
    let grant = |owner, request| {
        OwnerGrant::fixture(OwnerRequest {
            agent_workspace: None,
            owner,
            binding: a,
            size: (0, 0),
            request,
            validity: Validity(0..u64::MAX),
        })
    };
    let exec = SessionRequest::Exec(spec);
    sessions.receive(&mut link, a, Msg::Pipe(INITIAL, Message::Cancel))?;
    assert_eq!(sessions.unconfirmed(), Some(INITIAL.id));
    assert_eq!(
        sessions.login(grant(owner, exec))?,
        Admission::Reply(LoginReply::Busy)
    );
    sessions.retire();
    let Admission::Welcome(id, 0) = sessions.login(grant(owner, exec))? else {
        panic!("missing pipe attachment");
    };
    let scope = Scope { id, epoch: 0 };
    assert!(
        sessions
            .terminals
            .list(Instant::now())
            .iter()
            .flatten()
            .all(|s| !s.attached)
    );
    assert_eq!(
        sessions.login(grant(owner, exec))?,
        Admission::Reply(LoginReply::Busy)
    );
    let recover = SessionRequest::Recover(name, [None; 2]);
    assert_eq!(
        sessions.login(grant(Owner::Sha256([2; 32]), recover))?,
        Admission::Reply(LoginReply::Denied)
    );
    assert_eq!(
        sessions.login(grant(owner, recover))?,
        Admission::Reply(LoginReply::Busy)
    );
    sessions.receive(&mut link, a, Msg::Close(scope))?;
    sessions.receive(&mut link, b, Msg::Pipe(scope, Message::Cancel))?;
    assert_eq!(sessions.unconfirmed(), Some(id));
    assert!(sessions.try_move(id, a, 0, b));
    sessions.receive(&mut link, a, Msg::Pipe(scope, Message::Cancel))?;
    sessions.receive(&mut link, b, Msg::Pipe(scope, Message::Cancel))?;
    let moved = Scope { id, epoch: 1 };
    sessions.receive(&mut link, b, Msg::Pipe(moved, Message::Finish([0, 0])))?;
    assert!(sessions.job.is_some());
    sessions.finish_terminal(1, &mut link)?;
    assert!(sessions.handover_state().is_some());
    for _ in 0..2 {
        sessions.receive(&mut link, b, Msg::Pipe(moved, Message::Cancel))?;
    }
    assert!(sessions.active().is_none() && sessions.job.is_none());
    assert_eq!(sessions.terminals.entries.len(), 1);
    Ok(())
}

#[test]
fn recovery_after_expiry_changes_attachment_and_preserves_owner() -> Result<()> {
    use shellguard_protocol::pipe::{Command, Message};

    if nix::unistd::Uid::effective().is_root() {
        return Ok(());
    }
    let mut sessions = Sessions::default();
    let mut link = test_link()?;
    let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
    let owner = Owner::Sha256([1; 32]);
    let name = "retained".parse().unwrap();
    let grant = |owner, binding, request| {
        OwnerGrant::fixture(OwnerRequest {
            agent_workspace: None,
            owner,
            binding,
            size: (0, 0),
            request,
            validity: Validity(0..u64::MAX),
        })
    };
    let (spec, argv) = Command::encode(name, &["/bin/cat".into()], 30)?;
    let Admission::Welcome(id, 0) = sessions.login(grant(owner, a, SessionRequest::Exec(spec)))?
    else {
        panic!("missing original attachment");
    };
    let old = Scope { id, epoch: 0 };
    sessions.receive(&mut link, a, Msg::Pipe(old, Message::Input(0, &argv)))?;
    sessions.poll_job(&mut link)?;
    let previous = Arc::clone(&sessions.active().unwrap().key);
    sessions.collector.as_mut().unwrap().validity = Validity(0..1);
    sessions.poll(&mut test_link()?)?;
    assert!(sessions.active().is_none());
    assert!(sessions.job.is_some());

    let recover = SessionRequest::Recover(name, [Some(0), Some(0)]);
    assert_eq!(
        sessions.login(grant(Owner::Sha256([2; 32]), b, recover))?,
        Admission::Reply(LoginReply::Denied)
    );
    let Admission::Welcome(new_id, 0) = sessions.login(grant(owner, b, recover))? else {
        panic!("missing recovery");
    };
    assert_ne!(new_id, id);
    assert!(sessions.active().unwrap().key.welcome_bytes() != previous.welcome_bytes());
    let new = Scope {
        id: new_id,
        epoch: 0,
    };
    for (binding, scope) in [(a, old), (b, old), (a, new)] {
        sessions.receive(&mut link, binding, Msg::Pipe(scope, Message::Cancel))?;
        assert_eq!(sessions.unconfirmed(), Some(new_id));
        assert!(sessions.job.is_some());
    }
    sessions.receive(&mut link, b, Msg::Pipe(new, Message::Cancel))?;
    assert!(sessions.active().is_none() && sessions.job.is_none());
    Ok(())
}

#[test]
fn a_failed_detached_parser_leaves_the_viewer_alive() -> Result<()> {
    let mut sessions = test_sessions()?;
    assert!(
        sessions.terminals.entries[0]
            .terminal
            .fail_parser()
            .is_err()
    );
    sessions.poll(&mut test_link()?)?;
    assert_eq!(sessions.terminals.entries.len(), 1);
    assert_eq!(sessions.terminals.entries[0].number, 2);
    assert_eq!(sessions.unconfirmed(), Some([2; 16]));
    sessions.terminals.entries[0].terminal.snapshot()?;
    Ok(())
}

#[test]
fn a_failed_active_snapshot_closes_only_its_pty() -> Result<()> {
    let mut sessions = test_sessions()?;
    assert!(
        sessions.terminals.entries[1]
            .terminal
            .fail_parser()
            .is_err()
    );
    sessions.receive(
        &mut test_link()?,
        ReplyPath::fixture(3),
        Msg::Pull(INITIAL, Default::default()),
    )?;
    assert!(sessions.active().is_none());
    assert_eq!(sessions.terminals.entries.len(), 1);
    assert_eq!(sessions.terminals.entries[0].number, 1);
    sessions.terminals.entries[0].terminal.snapshot()?;
    Ok(())
}

#[test]
fn stale_records_cannot_confirm_or_change_the_current_attachment() -> Result<()> {
    let mut sessions = test_sessions()?;
    let mut link = test_link()?;
    let original = ReplyPath::fixture(3);
    let contact = sessions.terminals.entries[1].session.last_contact();
    for (path, scope) in [
        (
            original,
            Scope {
                id: [9; 16],
                ..INITIAL
            },
        ),
        (
            original,
            Scope {
                epoch: 1,
                ..INITIAL
            },
        ),
        // Even the right ID and epoch on a different handshake must
        // never move a binding, confirm a welcome, or affect the PTY.
        (ReplyPath::fixture(4), INITIAL),
    ] {
        for msg in [
            Msg::Resize(scope, 1, 80, 24),
            Msg::Input(scope, 1, b"x"),
            Msg::Pull(scope, Default::default()),
            Msg::SignalsAck(scope, 1),
            Msg::ScrollPull(scope, 0, 0),
            Msg::Detach(scope),
            Msg::Close(scope),
        ] {
            sessions.receive(&mut link, path, msg)?;
            assert_eq!(sessions.unconfirmed(), Some(INITIAL.id));
            assert_eq!(sessions.terminals.entries[1].session.accepted(), 0);
            assert_eq!(
                sessions.terminals.entries[1].session.last_contact(),
                contact
            );
            assert_eq!(sessions.active().unwrap().binding, original);
        }
    }
    assert!(
        sessions.terminals.entries[1]
            .terminal
            .scrollback(1)
            .is_none()
    );
    sessions.receive(&mut link, original, Msg::ScrollPull(INITIAL, 0, 0))?;
    assert!(
        sessions.terminals.entries[1]
            .terminal
            .scrollback(1)
            .is_some()
    );
    sessions.receive(&mut link, original, Msg::Pull(INITIAL, Default::default()))?;
    assert!(sessions.unconfirmed().is_none());
    sessions.receive(&mut link, original, Msg::Detach(INITIAL))?;
    assert!(sessions.active().is_none());
    assert_eq!(sessions.detached.as_ref().unwrap().binding, original);
    sessions.receive(&mut link, original, Msg::ScrollPull(INITIAL, 0, 0))?;
    assert!(
        sessions.terminals.entries[1]
            .terminal
            .scrollback(1)
            .is_none()
    );
    Ok(())
}

#[test]
fn scrollback_survives_handover_and_only_the_current_reader_can_finish_exit() -> Result<()> {
    let mut sessions = test_sessions()?;
    let mut link = test_link()?;
    let (original, target) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
    sessions.receive(&mut link, original, Msg::ScrollPull(INITIAL, 0, 0))?;
    let terminal = &mut sessions.terminals.entries[1].terminal;
    terminal.scrollback(0).unwrap().push("hello");
    assert_eq!(terminal.scroll_end(), 6);
    assert!(sessions.try_move(INITIAL.id, original, 0, target));
    let moved = Scope {
        epoch: 1,
        ..INITIAL
    };
    let shell = &mut sessions.terminals.entries[1];
    assert_eq!(shell.terminal.scroll_end(), 6);
    assert!(!shell.session.poll_exit(shell.started.elapsed(), true));
    sessions.receive(&mut link, target, Msg::Pull(moved, Default::default()))?;
    let screen = shellguard_protocol::Request {
        seen: 1,
        ..Default::default()
    };
    for (path, scope, offset) in [
        (original, INITIAL, 6),
        (target, INITIAL, 6),
        (original, moved, 6),
        (target, moved, 7),
        (target, moved, 0),
    ] {
        sessions.receive(&mut link, path, Msg::ScrollPull(scope, 0, offset))?;
        sessions.receive(&mut link, target, Msg::Pull(moved, screen))?;
        assert!(sessions.active().is_some());
    }
    sessions.receive(&mut link, target, Msg::ScrollPull(moved, 0, 6))?;
    sessions.receive(&mut link, target, Msg::Pull(moved, screen))?;
    assert!(sessions.active().is_none());
    assert_eq!(sessions.terminals.entries.len(), 1);
    Ok(())
}

#[test]
fn handover_preserves_partial_input_and_retires_the_previous_epoch() -> Result<()> {
    let mut sessions = test_sessions()?;
    let mut link = test_link()?;
    let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
    let session = &mut sessions.terminals.entries[1].session;
    session.resize(1, 80, 24, |_, _| Ok(()))?;
    assert!(session.queue(2, b"sent-pending"));
    session.written(5, Duration::ZERO)?;
    let contact = session.last_contact();
    assert!(!sessions.try_move(INITIAL.id, b, 0, a));
    assert!(!sessions.try_move(INITIAL.id, a, 1, b));
    assert!(!sessions.try_move([9; 16], a, 0, b));
    assert!(!sessions.try_move(INITIAL.id, a, 0, a));
    assert!(sessions.try_move(INITIAL.id, a, 0, b));
    assert!(sessions.unconfirmed().is_none());
    assert!(!sessions.try_move(INITIAL.id, a, 0, b));
    let moved = Scope {
        epoch: 1,
        ..INITIAL
    };
    for (path, scope) in [(a, INITIAL), (b, INITIAL), (a, moved)] {
        sessions.receive(&mut link, path, Msg::Close(scope))?;
    }
    let active = sessions.active().unwrap();
    assert_eq!(active.scope, moved);
    assert_eq!(active.binding, b);
    let shell = &sessions.terminals.entries[1];
    assert_eq!(shell.session.accepted(), 1);
    assert_eq!(shell.session.pending(), Some(b"pending".as_slice()));
    assert_eq!(shell.session.last_contact(), contact);

    sessions.receive(&mut link, b, Msg::Detach(moved))?;
    assert!(!sessions.try_move(INITIAL.id, b, 1, a));
    assert!(sessions.terminals.entries[1].session.pending().is_none());
    assert_eq!(sessions.detached.as_ref().unwrap().scope, moved);
    Ok(())
}

#[test]
fn a_welcome_borrows_one_live_key_and_retires_on_confirmation() -> Result<()> {
    let mut sessions = test_sessions()?;
    let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
    let attempt = [7; 16];
    let reply = Admission::Welcome(INITIAL.id, 2);
    let stamp = sessions.welcome_target(a, INITIAL.id);
    assert!(sessions.login_message(a, attempt, reply, None).is_none());
    let active = sessions.active().unwrap();
    let original = Arc::downgrade(&active.key);
    for _ in 0..2 {
        let Some(Msg::Welcome(echo, id, 2, bytes)) =
            sessions.login_message(a, attempt, reply, stamp)
        else {
            panic!("missing welcome");
        };
        assert_eq!((echo, id), (attempt, INITIAL.id));
        assert!(std::ptr::eq(bytes, active.key.welcome_bytes()));
    }
    assert!(sessions.login_message(b, attempt, reply, stamp).is_none());
    for stale in [
        Admission::Welcome([0; 16], 2),
        Admission::Welcome(INITIAL.id, 1),
    ] {
        assert!(sessions.login_message(a, attempt, stale, stamp).is_none());
    }
    assert!(sessions.try_move(INITIAL.id, a, 0, b));
    assert!(sessions.login_message(a, attempt, reply, stamp).is_none());
    assert!(sessions.login_message(b, attempt, reply, stamp).is_none());
    sessions.retire();
    assert!(original.upgrade().is_none());
    assert!(sessions.login_message(a, attempt, reply, stamp).is_none());
    Ok(())
}

#[test]
fn expiry_retires_io_and_handover_but_preserves_the_job_for_fresh_resume() -> Result<()> {
    let mut sessions = test_sessions()?;
    let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
    let stamp = sessions.welcome_target(a, INITIAL.id);
    let previous = Arc::clone(&sessions.active().unwrap().key);
    sessions.terminals.entries[1]
        .driver
        .as_mut()
        .unwrap()
        .channel
        .validity = Validity(0..1);
    assert!(sessions.terminals.entries[1].session.queue(1, b"x"));
    assert!(sessions.handover_state().is_none());
    assert!(
        sessions
            .login_message(a, [5; 16], Admission::Welcome(INITIAL.id, 2), stamp)
            .is_none()
    );
    assert!(!sessions.try_move(INITIAL.id, a, 0, b));
    sessions.poll(&mut test_link()?)?;
    assert!(sessions.active().is_none());
    assert_eq!(sessions.terminals.entries.len(), 2);
    assert!(sessions.terminals.entries[1].session.pending().is_none());
    assert_eq!(sessions.terminals.entries[1].session.accepted(), 0);
    let resume = OwnerGrant::fixture(OwnerRequest {
        agent_workspace: None,
        owner: Owner::Sha256([1; 32]),
        binding: b,
        size: (80, 24),
        request: SessionRequest::Resume(Some("2".parse().unwrap())),
        validity: Validity(0..u64::MAX),
    });
    let Admission::Welcome(id, 2) = sessions.login(resume)? else {
        panic!("resume failed");
    };
    assert_ne!(id, INITIAL.id);
    let active = sessions.active().unwrap();
    assert_eq!(active.scope, Scope { id, epoch: 0 });
    assert!(active.key.welcome_bytes() != previous.welcome_bytes());
    assert!(!sessions.try_move(INITIAL.id, a, 0, b));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn named_and_anonymous_prompts_expire_after_one_day() -> Result<()> {
    // Use actual job-control PTYs and advance the Instant passed to
    // finished() so the exact cutoff can be exercised without sleeping.
    let day = Duration::from_secs(86_400);
    for name in [None, Some("build".parse().unwrap())] {
        let mut terminal = pty::test_terminal("/bin/sh", &["-i"])?;
        let start = Instant::now();
        while terminal.shell_in_foreground() != Some(true) {
            anyhow::ensure!(
                start.elapsed() < Duration::from_secs(5) && !terminal.exited()?,
                "shell did not get the PTY"
            );
            std::thread::sleep(Duration::from_millis(3));
        }
        let mut shell = Shell::new(
            Instances::default().allocate().unwrap(),
            None,
            1,
            name,
            Owner::Sha256([1; 32]),
            terminal,
        );
        shell.started = start;
        assert!(!shell.finished(start + day - Duration::from_millis(1))?);
        assert!(shell.finished(start + day)?);
        assert!(
            !shell.session.ended(),
            "the child exited before idle expiry"
        );
    }
    Ok(())
}

// Pause after the production dispatcher stamped the record. Force even
// the random public scope to repeat, so a test cannot pass solely because
// startup generated a different ID. No credentials or keys are reused.
#[derive(Clone, Copy)]
enum Target {
    Original,
    Resumed,
    Replacement(u8),
}

fn deferred(target: Target) -> Result<()> {
    let mut s = Sessions::default();
    let mut link = test_link()?;
    let path = ReplyPath::fixture(3);
    let name = Some("build".parse().unwrap());
    let open = |s: &mut Sessions, owner: u8, request| -> Result<()> {
        let grant = OwnerGrant::fixture(OwnerRequest {
            agent_workspace: None,
            owner: Owner::Sha256([owner; 32]),
            binding: path,
            size: (80, 24),
            request,
            validity: Validity(0..u64::MAX),
        });
        assert!(matches!(s.login(grant)?, Admission::Welcome(_, 1)));
        assert_eq!(s.terminals.entries[0].name, name);
        s.terminals.entries[0]
            .driver
            .as_mut()
            .unwrap()
            .channel
            .scope = INITIAL;
        Ok(())
    };
    open(&mut s, 1, SessionRequest::New(name))?;
    let welcome = s.welcome_target(path, INITIAL.id);
    let input =
        dispatch::Record::fixture(&s.terminals, path, INITIAL, Msg::Input(INITIAL, 1, b"x"));
    let pull = dispatch::Record::fixture(
        &s.terminals,
        path,
        INITIAL,
        Msg::Pull(INITIAL, Default::default()),
    );
    let proposed = Move::fixture(
        &s.active().unwrap().key,
        INITIAL,
        path,
        ReplyPath::fixture(4),
    );
    match target {
        Target::Original => {}
        Target::Resumed => {
            s.receive(&mut link, path, Msg::Detach(INITIAL))?;
            open(&mut s, 1, SessionRequest::Resume(None))?;
        }
        Target::Replacement(owner) => {
            s.receive(&mut link, path, Msg::Close(INITIAL))?;
            assert!(s.empty());
            // Exercise the inventory directly even though the CLI listener
            // normally drains after its last shell exits.
            open(&mut s, owner, SessionRequest::New(name))?;
        }
    }
    let original = matches!(target, Target::Original);
    let receipt = Admission::Welcome(INITIAL.id, 1);
    assert_eq!(
        s.login_message(path, [9; 16], receipt, welcome).is_some(),
        original
    );
    s.receive_terminal(&mut link, input)?;
    s.receive_terminal(&mut link, pull)?;
    assert_eq!(
        s.terminals.entries[0].terminal.input_attempts,
        usize::from(original)
    );
    assert_eq!(link.frame_attempts > 0, original);
    assert_eq!(s.active().unwrap().confirmed, original);
    assert_eq!(s.commit_handover(proposed), original);
    Ok(())
}

#[test]
fn stamped_work_reaches_the_original_terminal() -> Result<()> {
    deferred(Target::Original)
}

#[test]
fn a_new_driver_on_the_same_terminal_rejects_old_work() -> Result<()> {
    deferred(Target::Resumed)
}

#[test]
fn same_subject_and_label_cannot_retarget_work() -> Result<()> {
    deferred(Target::Replacement(1))
}

#[test]
fn a_replacement_subject_cannot_inherit_work() -> Result<()> {
    deferred(Target::Replacement(2))
}

#[test]
fn inventory_order_never_selects_a_driver() -> Result<()> {
    let mut s = test_sessions()?;
    let mut link = test_link()?;
    let path = ReplyPath::fixture(3);
    s.terminals.entries.reverse();
    s.receive(&mut link, path, Msg::Input(INITIAL, 1, b"x"))?;
    assert_eq!(s.terminals.entries[0].terminal.input_attempts, 1);
    assert_eq!(s.terminals.entries[1].terminal.input_attempts, 0);
    s.receive(&mut link, path, Msg::Close(INITIAL))?;
    assert_eq!(s.terminals.entries.len(), 1);
    assert_eq!(s.terminals.entries[0].number, 1);
    Ok(())
}

#[test]
fn rekey_preserves_queued_bytes_but_retires_unsubmitted_records() -> Result<()> {
    let mut s = test_sessions()?;
    let mut link = test_link()?;
    let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
    let pull = dispatch::Record::fixture(
        &s.terminals,
        a,
        INITIAL,
        Msg::Pull(INITIAL, Default::default()),
    );
    let session = &mut s.terminals.entries[1].session;
    assert!(session.queue(1, b"xy"));
    session.written(1, Duration::ZERO)?;
    assert!(s.try_move(INITIAL.id, a, 0, b));
    s.receive_terminal(&mut link, pull)?;
    assert_eq!(link.frame_attempts, 0);
    let shell = &mut s.terminals.entries[1];
    assert_eq!(shell.session.pending(), Some(&b"y"[..]));
    shell.flush()?;
    assert_eq!(shell.terminal.input_attempts, 1);
    assert_eq!(shell.session.accepted(), 1);
    Ok(())
}

#[cfg(feature = "network")]
#[tokio::test(flavor = "current_thread")]
async fn agent_route_requires_confirmation_survives_rekey_and_expires_with_driver() -> Result<()> {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UnixListener, UnixStream},
        time::timeout,
    };

    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let target = root.path().canonicalize()?.join("blue.sock");
    let mut sessions = test_sessions()?;
    let mapping = format!("blue={}", target.display());
    for invalid in [
        "bad".to_string(),
        "0=/bad".into(),
        "blue=relative".into(),
        mapping.clone(),
    ] {
        assert!(Agents::new(None, vec![mapping.clone(), invalid]).is_err());
    }
    sessions.shell_agent = Agents::new(None, vec![mapping])?;
    let (path, dir) = sessions.shell_agent.shell()?;
    let path = path.unwrap();
    let mut link = test_link()?;
    let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
    sessions.retire();
    sessions.terminals.entries[1].agent_dir = dir;
    let expiry = SystemTime::now() + Duration::from_secs(300);
    let grant = OwnerGrant::fixture(OwnerRequest {
        owner: Owner::Sha256([1; 32]),
        binding: a,
        size: (80, 24),
        request: SessionRequest::Resume(Some("2".parse().unwrap())),
        agent_workspace: Some("blue".parse().unwrap()),
        validity: Validity(0..expiry.duration_since(SystemTime::UNIX_EPOCH)?.as_secs()),
    });
    let Admission::Welcome(id, 2) = sessions.login(grant)? else {
        panic!("resume failed")
    };
    let scope = Scope { id, epoch: 0 };
    sessions.receive(&mut link, b, Msg::Pull(scope, Default::default()))?;
    assert!(!path.try_exists()?);
    sessions.receive(&mut link, a, Msg::Pull(scope, Default::default()))?;
    let socket = fs::symlink_metadata(&path)?;
    assert!(socket.file_type().is_socket());
    // The target can start after the PTY. A handover must preserve the
    // listener and open streams, and a stale detach cannot revoke either.
    let listener = UnixListener::bind(&target)?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
    let deadline = Duration::from_secs(3);
    let mut local = UnixStream::connect(&path).await?;
    let (mut remote, _) = timeout(deadline, listener.accept()).await??;
    assert!(sessions.try_move(id, a, 0, b));
    sessions.receive(&mut link, a, Msg::Detach(scope))?;
    assert_eq!(fs::symlink_metadata(&path)?.ino(), socket.ino());
    local.write_all(b"x").await?;
    assert_eq!(timeout(deadline, remote.read_u8()).await??, b'x');
    sessions.expire(expiry);
    assert!(!path.try_exists()?);
    for mut stream in [local, remote] {
        assert_eq!(timeout(deadline, stream.read(&mut [0])).await??, 0);
    }
    Ok(())
}
