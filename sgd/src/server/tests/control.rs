use super::*;
use shellguard_protocol::control::{ControlMsg, ControlRequest, digest};

#[test]
fn abandoned_wait_releases_its_slot_before_certificate_expiry() -> Result<()> {
    let mut sessions = Sessions::default();
    sessions.shells.push(test_shell(1)?);
    let binding = ReplyPath::fixture(3);
    let grant = OwnerGrant::fixture(OwnerRequest {
        owner: Owner::Sha256([1; 32]),
        binding,
        size: (0, 0),
        request: SessionRequest::Control(ControlRequest::Wait {
            target: "1".parse().unwrap(),
            kind: shellguard_protocol::control::WaitKind::Exit,
            timeout_secs: 86_400,
        }),
        validity: Validity(0..u64::MAX),
    });
    let id = writer_id(sessions.login(grant)?);
    assert!(sessions.is_unconfirmed(id));
    sessions.control_ops[0].contact = Instant::now() - Duration::from_secs(31);
    sessions.expire_control(SystemTime::now());
    assert!(sessions.control_ops.is_empty());
    assert!(!sessions.is_unconfirmed(id));
    Ok(())
}

#[test]
fn send_input_cannot_follow_a_reused_slot() -> Result<()> {
    check_writer_reuse(
        |bytes| ControlRequest::SendInput {
            target: "1".parse().unwrap(),
            len: bytes.len() as u16,
            digest: digest(bytes),
        },
        |scope, bytes| Msg::Control(scope, ControlMsg::SendBytes { bytes }),
    )
}

#[test]
fn writable_shared_viewer_cannot_follow_a_reused_name() -> Result<()> {
    check_writer_reuse(
        |_| ControlRequest::AttachShared {
            target: Some("work".parse().unwrap()),
            read_only: false,
        },
        |scope, bytes| Msg::Input(scope, 1, bytes),
    )
}

fn writer_id(admission: Admission) -> Id {
    match admission {
        Admission::ControlWelcome(id, _) | Admission::SharedWelcome(id, _) => id,
        _ => panic!("missing writer grant"),
    }
}

fn check_writer_reuse(
    request: impl Fn(&[u8]) -> ControlRequest,
    input: impl Fn(Scope, &'static [u8]) -> Msg<'static>,
) -> Result<()> {
    // Neither output marker appears in the shell's echo of its command.
    const OLD: &[u8] = b"printf 'stale%s\\n' writer\r";
    const NEW: &[u8] = b"printf 'fresh%s\\n' writer\r";
    let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
    let original = Owner::Sha256([1; 32]);
    let other = Owner::Sha256([2; 32]);
    let grant = |owner, bytes| {
        OwnerGrant::fixture(OwnerRequest {
            owner,
            binding: a,
            size: (0, 0),
            request: SessionRequest::Control(request(bytes)),
            validity: Validity(0..u64::MAX),
        })
    };
    let named_shell = |owner| -> Result<Shell> {
        let mut shell = test_shell(1)?;
        shell.name = Some("work".parse().unwrap());
        shell.owner = owner;
        Ok(shell)
    };

    for (owner, outsider) in [(original, other), (other, original)] {
        let mut sessions = Sessions::default();
        let mut link = test_link()?;
        sessions.shells.push(named_shell(original)?);
        let old = sessions.login(grant(original, OLD))?;
        let id = writer_id(old);
        let attempt = [5; 16];
        assert!(matches!(
            sessions.login_message(a, attempt, old),
            Some(Msg::Welcome(_, target, _, _)) if target == id
        ));
        assert!(sessions.login_message(b, attempt, old).is_none());
        let key = Arc::downgrade(sessions.handover_state().unwrap().key);

        // Do not give the expiry sweep a chance to observe the vacant slot.
        sessions.discard(0);
        sessions.shells.push(named_shell(owner)?);
        assert!(!sessions.is_unconfirmed(id));
        assert!(sessions.login_message(a, attempt, old).is_none());
        assert!(sessions.handover_state().is_none());
        assert!(key.upgrade().is_none());
        assert!(!sessions.commit_handover(id, a, 0, b));
        let stale = Scope { id, epoch: 0 };
        sessions.receive(&mut link, a, input(stale, OLD))?;
        sessions.receive(&mut link, a, Msg::Close(stale))?;
        assert_eq!(sessions.shells.len(), 1);

        assert_eq!(
            sessions.login(grant(outsider, NEW))?,
            Admission::Reply(LoginReply::Denied)
        );
        let fresh = writer_id(sessions.login(grant(owner, NEW))?);
        assert!(fresh != id);
        assert!(sessions.commit_handover(fresh, a, 0, b));
        let moved = Scope {
            id: fresh,
            epoch: 1,
        };
        sessions.receive(&mut link, b, input(moved, NEW))?;

        let terminal = &mut sessions.shells[0].terminal;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(!terminal.exited()?);
            let screen = String::from_utf8(terminal.capture(true, 0)?)?;
            assert!(!screen.contains("stalewriter"));
            if screen.contains("freshwriter") {
                break;
            }
            anyhow::ensure!(Instant::now() < deadline, "missing fresh PTY output");
            thread::sleep(TURN);
        }
    }
    Ok(())
}
