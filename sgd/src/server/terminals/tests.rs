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
    sessions.terminals.entries[1].install(Attachment {
        scope: INITIAL,
        binding: ReplyPath::fixture(3),
        key: Arc::new(HandoverKey::generate()?),
        validity: Validity(0..u64::MAX),
        confirmed: false,
    })?;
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
    sessions.receive(&mut link, original, Msg::Pull(INITIAL, Default::default()))?;
    assert!(sessions.unconfirmed().is_none());
    sessions.receive(&mut link, original, Msg::Detach(INITIAL))?;
    assert!(sessions.active().is_none());
    assert_eq!(sessions.detached.as_ref().unwrap().binding, original);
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
    let stamp = sessions
        .welcome_target(a, INITIAL.id)
        .map(WelcomeTarget::Driver);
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
    let stamp = sessions
        .welcome_target(a, INITIAL.id)
        .map(WelcomeTarget::Driver);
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
        s.login_message(path, [9; 16], receipt, welcome.map(WelcomeTarget::Driver),)
            .is_some(),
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

fn open_send_target(s: &mut Sessions, owner: u8, name: SessionName, path: ReplyPath) -> Result<()> {
    let grant = OwnerGrant::fixture(OwnerRequest {
        owner: Owner::Sha256([owner; 32]),
        binding: path,
        size: (80, 24),
        request: SessionRequest::New(Some(name)),
        validity: Validity(0..u64::MAX),
    });
    assert!(matches!(s.login(grant)?, Admission::Welcome(_, 1)));
    Ok(())
}

fn admit_send_for(
    s: &mut Sessions,
    owner: u8,
    path: ReplyPath,
    name: SessionName,
    payload: &[u8],
) -> Result<Id> {
    let spec = SendSpec::new(shellguard_protocol::Selector::Name(name), payload)?;
    let grant = SendGrant::fixture(SendRequest {
        owner: Owner::Sha256([owner; 32]),
        binding: path,
        spec,
        validity: Validity(0..u64::MAX),
    });
    let Admission::SendWelcome(id) = s.login_send(grant)? else {
        panic!("expected send welcome");
    };
    Ok(id)
}

#[test]
fn send_input_enforces_exact_payload_blocks_close_and_dedups_retry() -> Result<()> {
    let mut s = Sessions::default();
    let mut link = test_link()?;
    let owner_path = ReplyPath::fixture(3);
    let send_path = ReplyPath::fixture(4);
    let name: SessionName = "target".parse().unwrap();
    open_send_target(&mut s, 1, name, owner_path)?;
    let driver_scope = s.active().unwrap().scope;
    s.receive(&mut link, owner_path, Msg::Detach(driver_scope))?;

    let payload = b"echo hi\n";
    let send_id = admit_send_for(&mut s, 1, send_path, name, payload)?;
    let send_scope = Scope {
        id: send_id,
        epoch: 0,
    };

    // Wrong payload bytes or length are rejected with zero effect.
    for bad in [b"echo no\n".as_slice(), b"echo hi".as_slice()] {
        s.receive(
            &mut link,
            send_path,
            Msg::Send(send_scope, SendMsg::Bytes(bad)),
        )?;
    }
    // Disallowed commands on a SendInput scope have zero effect.
    for forbidden in [
        Msg::Close(send_scope),
        Msg::Resize(send_scope, 1, 100, 40),
        Msg::Input(send_scope, 1, payload),
        Msg::Pull(send_scope, Default::default()),
        Msg::Detach(send_scope),
    ] {
        s.receive(&mut link, send_path, forbidden)?;
    }
    assert_eq!(s.terminals.entries.len(), 1);
    assert_eq!(s.terminals.entries[0].terminal.input_attempts, 0);
    assert_eq!(s.terminals.entries[0].session.accepted(), 0);
    assert!(s.active().is_some());

    // Exact payload commits once, retires SendInput driver, and records send_acked.
    s.receive(
        &mut link,
        send_path,
        Msg::Send(send_scope, SendMsg::Bytes(payload)),
    )?;
    assert_eq!(s.terminals.entries[0].terminal.input_attempts, 1);
    assert!(s.active().is_none());
    assert!(s.send_acked.is_some());

    // Retry recovers ACK from send_acked without a second PTY write.
    s.receive(
        &mut link,
        send_path,
        Msg::Send(send_scope, SendMsg::Bytes(payload)),
    )?;
    assert_eq!(s.terminals.entries[0].terminal.input_attempts, 1);

    // Shell remains detached and resumable.
    let resume = OwnerGrant::fixture(OwnerRequest {
        owner: Owner::Sha256([1; 32]),
        binding: owner_path,
        size: (80, 24),
        request: SessionRequest::Resume(Some(shellguard_protocol::Selector::Name(name))),
        validity: Validity(0..u64::MAX),
    });
    assert!(matches!(s.login(resume)?, Admission::Welcome(_, 1)));
    Ok(())
}

#[test]
fn send_input_is_mutually_exclusive_with_interactive_driver() -> Result<()> {
    let mut s = Sessions::default();
    let mut link = test_link()?;
    let path = ReplyPath::fixture(3);
    let name: SessionName = "busy".parse().unwrap();
    open_send_target(&mut s, 1, name, path)?;
    let driver_scope = s.active().unwrap().scope;
    let spec = SendSpec::new(shellguard_protocol::Selector::Name(name), b"x")?;

    let send_grant = || {
        SendGrant::fixture(SendRequest {
            owner: Owner::Sha256([1; 32]),
            binding: path,
            spec,
            validity: Validity(0..u64::MAX),
        })
    };
    assert!(matches!(
        s.login_send(send_grant())?,
        Admission::Reply(LoginReply::Busy)
    ));

    s.receive(&mut link, path, Msg::Detach(driver_scope))?;
    assert!(matches!(
        s.login_send(send_grant())?,
        Admission::SendWelcome(_)
    ));

    // Resume must see Busy while the SendInput driver is active.
    let resume = OwnerGrant::fixture(OwnerRequest {
        owner: Owner::Sha256([1; 32]),
        binding: path,
        size: (80, 24),
        request: SessionRequest::Resume(Some(shellguard_protocol::Selector::Name(name))),
        validity: Validity(0..u64::MAX),
    });
    assert!(matches!(
        s.login(resume)?,
        Admission::Reply(LoginReply::Busy)
    ));
    Ok(())
}

#[test]
fn send_input_short_write_survives_handover_and_completes_on_new_binding() -> Result<()> {
    let mut s = Sessions::default();
    let mut link = test_link()?;
    let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
    let name: SessionName = "move".parse().unwrap();
    open_send_target(&mut s, 1, name, a)?;
    let driver_scope = s.active().unwrap().scope;
    s.receive(&mut link, a, Msg::Detach(driver_scope))?;

    let send_id = admit_send_for(&mut s, 1, a, name, b"xy")?;
    let send_scope = Scope {
        id: send_id,
        epoch: 0,
    };
    let stale_record = dispatch::SendRecord::fixture(
        &s.terminals,
        a,
        send_scope,
        Msg::Send(send_scope, SendMsg::Bytes(b"xy")),
    );

    // Simulate a 1-byte short write mid-delivery.
    let shell = &mut s.terminals.entries[0];
    let Some(driver) = &mut shell.driver else {
        panic!("missing send driver");
    };
    let DriverKind::SendInput { submitted, .. } = &mut driver.kind else {
        panic!("expected send driver");
    };
    *submitted = true;
    driver.channel.confirmed = true;
    assert!(shell.session.queue(1, b"xy"));
    shell.session.written(1, Duration::ZERO)?;
    assert!(s.send_acked.is_none());

    // Handover preserves the 1-byte suffix and rejects the stale pre-move record.
    assert!(s.try_move(send_id, a, 0, b));
    s.receive_send(&mut link, stale_record)?;
    assert_eq!(s.terminals.entries[0].terminal.input_attempts, 0);
    assert_eq!(s.terminals.entries[0].session.pending(), Some(&b"y"[..]));

    // poll_terminals flushes the remaining byte, retires the driver, and
    // records send_acked on the moved binding at epoch 1.
    s.poll_terminals(&mut link)?;
    assert_eq!(s.terminals.entries[0].terminal.input_attempts, 1);
    assert!(s.active().is_none());
    let receipt = s.send_acked.as_ref().expect("missing send_acked receipt");
    assert_eq!(receipt.binding, b);
    assert_eq!(
        receipt.scope,
        Scope {
            id: send_id,
            epoch: 1
        }
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum SendTarget {
    Original,
    Resumed,
    ReplacedSameSubject,
    ReplacedDifferentSubject,
    Expired,
}

fn deferred_send(target: SendTarget) -> Result<()> {
    let mut s = Sessions::default();
    let mut link = test_link()?;
    let path = ReplyPath::fixture(3);
    let name: SessionName = "build".parse().unwrap();
    open_send_target(&mut s, 1, name, path)?;
    let driver_scope = s.active().unwrap().scope;
    s.receive(&mut link, path, Msg::Detach(driver_scope))?;
    let send_id = admit_send_for(&mut s, 1, path, name, b"z")?;
    let send_scope = Scope {
        id: send_id,
        epoch: 0,
    };
    let welcome = s.send_welcome_target(path, send_id);
    let record = dispatch::SendRecord::fixture(
        &s.terminals,
        path,
        send_scope,
        Msg::Send(send_scope, SendMsg::Bytes(b"z")),
    );
    let proposed = Move::fixture(
        &s.active().unwrap().key,
        send_scope,
        path,
        ReplyPath::fixture(5),
    );

    match target {
        SendTarget::Original => {}
        SendTarget::Resumed => {
            s.terminals.entries[0].retire();
            let grant = OwnerGrant::fixture(OwnerRequest {
                owner: Owner::Sha256([1; 32]),
                binding: path,
                size: (80, 24),
                request: SessionRequest::Resume(Some(shellguard_protocol::Selector::Name(name))),
                validity: Validity(0..u64::MAX),
            });
            assert!(matches!(s.login(grant)?, Admission::Welcome(_, 1)));
            s.terminals.entries[0]
                .driver
                .as_mut()
                .unwrap()
                .channel
                .scope = send_scope;
        }
        SendTarget::ReplacedSameSubject => {
            s.terminals.entries.remove(0);
            open_send_target(&mut s, 1, name, path)?;
            let driver_scope = s.active().unwrap().scope;
            s.receive(&mut link, path, Msg::Detach(driver_scope))?;
            admit_send_for(&mut s, 1, path, name, b"z")?;
            s.terminals.entries[0]
                .driver
                .as_mut()
                .unwrap()
                .channel
                .scope = send_scope;
        }
        SendTarget::ReplacedDifferentSubject => {
            s.terminals.entries.remove(0);
            open_send_target(&mut s, 2, name, path)?;
            let driver_scope = s.active().unwrap().scope;
            s.receive(&mut link, path, Msg::Detach(driver_scope))?;
            admit_send_for(&mut s, 2, path, name, b"z")?;
            s.terminals.entries[0]
                .driver
                .as_mut()
                .unwrap()
                .channel
                .scope = send_scope;
        }
        SendTarget::Expired => {
            s.terminals.entries[0]
                .driver
                .as_mut()
                .unwrap()
                .channel
                .validity = Validity(0..1);
        }
    }

    let original = matches!(target, SendTarget::Original);
    assert_eq!(
        s.login_message(
            path,
            [9; 16],
            Admission::SendWelcome(send_id),
            welcome.map(WelcomeTarget::Send),
        )
        .is_some(),
        original
    );
    if !original {
        s.receive_send(&mut link, record)?;
        assert_eq!(s.terminals.entries[0].terminal.input_attempts, 0);
        assert!(s.send_acked.is_none());
        assert!(!s.commit_handover(proposed));
    } else {
        // Handover succeeds while the send driver is still live; committing
        // the send payload then completes and retires the driver.
        assert!(s.commit_handover(proposed));
        let moved_scope = Scope {
            id: send_id,
            epoch: 1,
        };
        let moved_record = dispatch::SendRecord::fixture(
            &s.terminals,
            ReplyPath::fixture(5),
            moved_scope,
            Msg::Send(moved_scope, SendMsg::Bytes(b"z")),
        );
        s.receive_send(&mut link, record)?;
        assert_eq!(s.terminals.entries[0].terminal.input_attempts, 0);
        s.receive_send(&mut link, moved_record)?;
        assert_eq!(s.terminals.entries[0].terminal.input_attempts, 1);
        assert!(s.send_acked.is_some());
    }
    Ok(())
}

#[test]
fn deferred_send_work_follows_exact_object_and_tenure() -> Result<()> {
    for target in [
        SendTarget::Original,
        SendTarget::Resumed,
        SendTarget::ReplacedSameSubject,
        SendTarget::ReplacedDifferentSubject,
        SendTarget::Expired,
    ] {
        deferred_send(target)?;
    }
    Ok(())
}
