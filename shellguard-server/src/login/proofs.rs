//! The verifier has authenticated the original decision. Treat its final
//! packet as opaque bytes, just as the receipt cache does.

use super::*;

mod shikaku;

const ATTEMPT: Id = [1; 16];
const ATTACHMENT: Id = [2; 16];
const PATH: u8 = 3;
const PACKET: [u8; 2] = [4, 5];

fn decision() -> Decision<u8> {
    Decision {
        exchange: Exchange {
            attempt: ATTEMPT,
            binding: PATH,
        },
        packet: PACKET.to_vec(),
        role: Role::Owner,
    }
}

#[kani::proof]
#[kani::unwind(17)]
fn welcome_requires_current_certificate_when_recorded() {
    let start = kani::any();
    let end = kani::any();
    let present = kani::any::<bool>();
    let validity = present.then_some(start..end);
    let now = Time {
        elapsed: Duration::ZERO,
        unix: kani::any(),
    };
    let allowed = validity.is_some() && now.unix.is_some_and(|s| start <= s && s < end);
    let mut login = Login::default();
    let welcome = Admission::Welcome(ATTACHMENT, 1);
    let result = login.record(now, decision(), welcome, validity);
    let expected = if allowed {
        welcome
    } else {
        Admission::Reply(LoginReply::Unavailable)
    };
    assert!(result == expected);
    assert!(login.welcome.is_some() == allowed);
    kani::cover!(
        allowed && now.unix == Some(start),
        "valid from the first second"
    );
    kani::cover!(
        present && start < end && now.unix == Some(end),
        "exclusive upper bound"
    );
}

#[kani::proof]
#[kani::unwind(17)]
fn welcome_retry_requires_the_original_live_exchange() {
    check_retry(decision(), Admission::Welcome(ATTACHMENT, 1));
}

#[kani::proof]
#[kani::unwind(17)]
fn observer_welcome_retry_requires_the_original_live_exchange() {
    let observer = Decision {
        role: Role::Observe(JobRef([6; 16])),
        ..decision()
    };
    check_retry(observer, Admission::ObserverWelcome(ATTACHMENT));
}

fn check_retry(decision: Decision<u8>, welcome: Admission) {
    let mut login = Login::default();
    let issued = Time {
        elapsed: Duration::ZERO,
        unix: Some(10),
    };
    assert!(login.record(issued, decision, welcome, Some(10..20)) == welcome);

    let now = Time {
        elapsed: kani::any(),
        unix: kani::any(),
    };
    let unconfirmed: Option<Id> = kani::any();
    login.expire(now, unconfirmed);
    let path = kani::any();
    let attempt = kani::any();
    let packet: [u8; 2] = kani::any();
    let response = login.receive(now, path, (&packet, Msg::Proof(attempt, &packet)));
    let live = now.elapsed < Duration::from_secs(15)
        && matches!(now.unix, Some(10..=19))
        && unconfirmed == Some(ATTACHMENT);
    let allowed = live && path == PATH && attempt == ATTEMPT && packet == PACKET;
    assert!(matches!(response, Some(Action::Retry(ATTEMPT, reply)) if reply == welcome) == allowed);
    assert!(response.is_none() == !allowed);
    kani::cover!(allowed, "lost welcome");
    kani::cover!(
        live && path != PATH && attempt == ATTEMPT && packet == PACKET,
        "same bytes on another path"
    );
}

/// Interleave one reader decision with a lost owner Welcome. Check both
/// entries' lifetimes. The separate Welcome retry proof checks packet
/// matching. Reader policy is checked again outside this cache.
#[kani::proof]
#[kani::unwind(17)]
fn status_does_not_change_owner_recovery() {
    use crate::jobs::{Plan, Window};
    use shellguard_protocol::jobs::{OperationId, Summary};

    let now = Time {
        elapsed: Duration::ZERO,
        unix: Some(10),
    };
    let owner = Admission::Welcome(ATTACHMENT, 1);
    let mut cache = Login::default();
    assert!(cache.record(now, decision(), owner, Some(10..30)) == owner);
    // A lost ordinary reply can coexist with the unconfirmed Welcome.
    // Distinct times and packets expose accidental renewal or substitution.
    let mut previous = decision();
    previous.exchange.attempt = [11; 16];
    previous.packet = [12, 13].to_vec();
    let known = Admission::Reply(LoginReply::Jobs(Reply::Known(JobRef([14; 16]))));
    assert!(cache.record(now, previous, known, Some(10..40)) == known);

    // Obtain an opaque receipt through the same public API as the host.
    let job = JobRef([6; 16]);
    let op = OperationId {
        window: [7; 16],
        nonce: [8; 16],
    };
    let mut w = Window::<u8, u8>::with_status_reader(1, op.window, now.elapsed, 2, LOGIN).unwrap();
    assert!(matches!(
        w.authorize(&1)
            .unwrap()
            .claim(op, job, Plan::Shell(None, 80, 24), now.elapsed, None),
        crate::jobs::Decision::Proceed(())
    ));
    let receipt = w.status(&2, job, now.elapsed, || unreachable!()).unwrap();

    // Vary both the signed target and the proposed response. Even a raw
    // summary for the right job would bypass the delivery-time policy.
    let attempt = [9; 16];
    let target = JobRef(kani::any());
    let mut reader = decision();
    reader.exchange.attempt = attempt;
    reader.packet = [15, 16].to_vec();
    reader.role = Role::Status(target);
    let kind: u8 = kani::any();
    let candidate = match kind {
        0 => Admission::Status(receipt),
        1 => owner,
        2 => Admission::Reply(LoginReply::Jobs(Reply::Summary(
            job,
            Summary::DispatchPossible,
        ))),
        _ => Admission::Reply(LoginReply::Jobs(Reply::Known(job))),
    };
    let accepted = kind == 0 && target == job;
    let expected = |reply| match reply {
        Admission::Status(r) => accepted && r == receipt,
        Admission::Reply(LoginReply::Denied) => !accepted,
        _ => false,
    };
    let observed = Time {
        elapsed: Duration::from_secs(2),
        unix: Some(12),
    };
    assert!(expected(cache.record(
        observed,
        reader,
        candidate,
        Some(12..20)
    )));
    let other = cache.other.unwrap();
    assert!(other.decision.attempt() == [11; 16] && other.decision.binding() == PATH);
    assert!(other.decision.packet == [12, 13] && other.decision.role == Role::Owner);
    assert!(other.reply == known && other.at == now.elapsed && other.validity == Some(10..40));
    let welcome = cache.welcome.unwrap();
    assert!(welcome.at == now.elapsed && welcome.validity == Some(10..30));
    assert!(welcome.decision.attempt() == ATTEMPT);
    assert!(welcome.decision.binding() == PATH);
    assert!(welcome.decision.packet == PACKET);
    assert!(welcome.decision.role == Role::Owner);
    assert!(matches!(welcome.reply, Admission::Welcome(ATTACHMENT, 1)));
    let status = cache.status.unwrap();
    assert!(status.decision.attempt() == attempt);
    assert!(status.decision.binding() == PATH);
    assert!(status.decision.packet == [15, 16]);
    assert!(status.at == observed.elapsed && status.validity == Some(12..20));
    assert!(status.decision.role == Role::Status(target));
    assert!(expected(status.reply));

    // A retry must respect both the original certificate interval and
    // the independent receipt deadline, even if the wall clock moves back.
    let later = Time {
        elapsed: kani::any(),
        unix: kani::any(),
    };
    kani::assume(later.elapsed >= observed.elapsed);
    let owner_live = later.elapsed < Duration::from_secs(15) && matches!(later.unix, Some(10..=29));
    let reader_live = later.elapsed < Duration::from_secs(17)
        && (!accepted || matches!(later.unix, Some(12..=19)));
    assert!(welcome.live(later) == owner_live);
    assert!(status.live(later) == reader_live);
    kani::cover!(
        accepted && reader_live && owner_live,
        "both entries survive"
    );
    kani::cover!(
        accepted && reader_live && later.elapsed == Duration::from_secs(15),
        "owner retry deadline leaves the later reader receipt intact"
    );
    kani::cover!(
        accepted && !reader_live && owner_live && later.unix == Some(20),
        "only reader certificate expired"
    );
    kani::cover!(
        kind == 0 && target != job && owner_live,
        "another signed target"
    );
    kani::cover!(kind == 1 && owner_live, "owner welcome proposed for reader");
    kani::cover!(kind == 2 && owner_live, "pre-encoded summary rejected");
    kani::cover!(kind > 2 && owner_live, "owner metadata rejected");
}
