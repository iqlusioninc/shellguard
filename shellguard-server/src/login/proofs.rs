//! The verifier has authenticated the original decision. Treat its final
//! packet as opaque bytes, just as the receipt cache does.

use super::*;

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
        status: None,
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
    let mut login = Login::default();
    let issued = Time {
        elapsed: Duration::ZERO,
        unix: Some(10),
    };
    let welcome = Admission::Welcome(ATTACHMENT, 1);
    assert!(login.record(issued, decision(), welcome, Some(10..20)) == welcome);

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
