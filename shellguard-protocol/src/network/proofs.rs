//! Shikaku policies for permissions, effects, handover, service lifetime, and TCP tuples.
use super::{
    Dials, Effect,
    Effect::{Forward, Publish, Send},
    Endpoint::{Connect, Listen},
    Operation,
    Operation::{Download, Local, Remote, Upload},
    Permission, Permissions, admits, confirmed, live,
};
use shikaku::{Facts, Program};

fn compare_permission(flags: [bool; 6], request: Permission) -> bool {
    let [account, dedicated, pty, forward, upload, download] = flags;
    let permissions = Permissions {
        account,
        dedicated,
        pty,
        forward,
        upload,
        download,
    };
    let bytes: &[u8; 46] = include_bytes!("../../tests/shikaku/permissions.shkc");
    let expected = Program::validate(bytes)
        .unwrap()
        .evaluate(
            Facts {
                flags: &[
                    account,
                    dedicated,
                    pty,
                    forward,
                    upload,
                    download,
                    request == Permission::Shell,
                    request == Permission::Forward,
                    request == Permission::Upload,
                    request == Permission::Download,
                ],
                words: &[],
                ids: &[],
            },
            21,
        )
        .unwrap();
    let allowed = permissions.allows(request);
    assert!(allowed == expected);

    // Erase every unrelated permission. Neither a service extension nor
    // a dedicated principal can affect the shell decision. Each service
    // must likewise give the same answer without any other extension.
    let isolated = Permissions {
        account,
        dedicated: dedicated && request != Permission::Shell,
        pty: pty && request == Permission::Shell,
        forward: forward && request == Permission::Forward,
        upload: upload && request == Permission::Upload,
        download: download && request == Permission::Download,
    };
    assert!(allowed == isolated.allows(request));
    allowed
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(22)]
fn permissions_match_shikaku() {
    let request = match kani::any::<[bool; 2]>() {
        [false, false] => Permission::Shell,
        [false, true] => Permission::Forward,
        [true, false] => Permission::Upload,
        [true, true] => Permission::Download,
    };
    let flags = kani::any();
    let [account, dedicated, pty, forward, upload, download] = flags;
    let allowed = compare_permission(flags, request);
    let service_only = dedicated && !account && !pty;
    kani::cover!(
        allowed && request == Permission::Shell && !forward && !upload && !download,
        "shell alone"
    );
    kani::cover!(
        allowed && service_only && !upload && !download,
        "forward alone"
    );
    kani::cover!(
        allowed && service_only && !forward && !download,
        "upload alone"
    );
    kani::cover!(
        allowed && service_only && !forward && !upload,
        "download alone"
    );
    kani::cover!(
        !allowed
            && request == Permission::Shell
            && !account
            && dedicated
            && pty
            && forward
            && upload
            && download,
        "dedicated principal cannot log in"
    );
    kani::cover!(
        !allowed && !account && !dedicated && pty && forward && upload && download,
        "no principal"
    );
}

#[test]
fn all_certificate_permissions_match_shikaku() {
    use Permission::*;
    // Of the 64 combinations, shell requires both account and PTY.
    // A service accepts three principal combinations and requires its
    // own extension, leaving the other three extension flags free.
    for (request, count) in [(Shell, 16), (Forward, 24), (Upload, 24), (Download, 24)] {
        let mut accepted = 0;
        for mask in 0..64 {
            let flags = core::array::from_fn(|i| mask & (1 << i) != 0);
            accepted += usize::from(compare_permission(flags, request));
        }
        assert_eq!(accepted, count);
    }
}

// Give Shikaku the operation and an independently chosen proposal.
// Neither the action nor the value in this proposal comes from effect().
fn compare_effect(operation: Operation, client: bool, proposed: Effect) -> bool {
    let (listen, backend, length) = match operation {
        Local(a, b) | Remote(a, b) => (a, b, 0),
        Upload(n) | Download(n) => (0, 0, n),
    };
    let value = match proposed {
        Forward(Listen(p) | Connect(p)) => u64::from(p),
        Send(n) | Publish(n) => n,
    };
    let bytes: &[u8; 114] = include_bytes!("../../tests/shikaku/effect.shkc");
    let expected = Program::validate(bytes)
        .unwrap()
        .evaluate(
            Facts {
                flags: &[
                    client,
                    matches!(operation, Local(..)),
                    matches!(operation, Remote(..)),
                    matches!(operation, Upload(_)),
                    matches!(operation, Download(_)),
                    matches!(proposed, Forward(Listen(_))),
                    matches!(proposed, Forward(Connect(_))),
                    matches!(proposed, Send(_)),
                    matches!(proposed, Publish(_)),
                ],
                words: &[u64::from(listen), u64::from(backend), length, value],
                ids: &[],
            },
            55,
        )
        .unwrap();
    let exact = operation.effect(client) == proposed;
    assert!(exact == expected);
    // Check the required permission against the independently accepted
    // local effect. In particular, the server publishes an upload.
    if expected {
        let required = match (proposed, client) {
            (Forward(_), _) => Permission::Forward,
            (Send(_), true) | (Publish(_), false) => Permission::Upload,
            (Publish(_), true) | (Send(_), false) => Permission::Download,
        };
        assert!(operation.permission() == required);
    }
    exact
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(56)]
fn effect_matches_shikaku() {
    let client = kani::any();
    let [listen, backend] = kani::any();
    let length = kani::any();
    let operation = match kani::any::<[bool; 2]>() {
        [false, false] => Local(listen, backend),
        [false, true] => Remote(listen, backend),
        [true, false] => Upload(length),
        [true, true] => Download(length),
    };
    let proposed = match kani::any::<[bool; 2]>() {
        [false, false] => Forward(Listen(kani::any())),
        [false, true] => Forward(Connect(kani::any())),
        [true, false] => Send(kani::any()),
        [true, true] => Publish(kani::any()),
    };
    let ok = compare_effect(operation, client, proposed);
    let local = matches!(operation, Local(..)) && listen != backend;
    let remote = matches!(operation, Remote(..)) && listen != backend;
    let upload = matches!(operation, Upload(_));
    let download = matches!(operation, Download(_));
    kani::cover!(
        ok && local && client && proposed == Forward(Listen(listen)),
        "L listener"
    );
    kani::cover!(
        ok && local && !client && proposed == Forward(Connect(backend)),
        "L backend"
    );
    kani::cover!(
        ok && remote && !client && proposed == Forward(Listen(listen)),
        "R listener"
    );
    kani::cover!(
        ok && remote && client && proposed == Forward(Connect(backend)),
        "R backend"
    );
    kani::cover!(
        ok && upload && client && proposed == Send(length),
        "upload sender"
    );
    kani::cover!(
        ok && upload && !client && proposed == Publish(length),
        "upload receiver"
    );
    kani::cover!(
        ok && download && !client && proposed == Send(length),
        "download sender"
    );
    kani::cover!(
        ok && download && client && proposed == Publish(length),
        "download receiver"
    );
    kani::cover!(
        !ok && local && !client && proposed == Forward(Connect(listen)),
        "wrong port"
    );
    kani::cover!(
        !ok && upload && client && proposed == Publish(length),
        "reversed file direction"
    );
    kani::cover!(
        !ok && download && client && proposed == Publish(length ^ (1 << 63)),
        "wrong high bit"
    );
    kani::cover!(
        !ok && remote && client && proposed == Send(u64::from(backend)),
        "port as length"
    );
}

#[test]
fn only_the_exact_action_and_value_match_each_role() {
    let n = u64::MAX;
    for operation in [
        Local(0, 80),
        Remote(80, 80),
        Local(80, u16::MAX),
        Remote(u16::MAX, 80),
        Upload(0),
        Download(80),
        Upload(n),
        Download(n),
    ] {
        for client in [false, true] {
            let mut accepted = 0;
            for p in [0, 80, u16::MAX] {
                for proposal in [Forward(Listen(p)), Forward(Connect(p))] {
                    accepted += usize::from(compare_effect(operation, client, proposal));
                }
            }
            for length in [0, 80, n ^ (1 << 63), n] {
                for proposal in [Send(length), Publish(length)] {
                    accepted += usize::from(compare_effect(operation, client, proposal));
                }
            }
            assert_eq!(accepted, 1);
        }
    }
}

fn halves(id: [u8; 32]) -> [[u8; 16]; 2] {
    let (first, last) = id.split_at(16);
    [first.try_into().unwrap(), last.try_into().unwrap()]
}

fn compare_confirmed(
    outgoing: [u8; 32],
    incoming: [u8; 32],
    observed: [u8; 32],
    present: bool,
) -> bool {
    let bytes: &[u8; 38] = include_bytes!("../../tests/shikaku/confirmed.shkc");
    let [a, b] = halves(outgoing);
    let [c, d] = halves(incoming);
    let [e, f] = halves(observed);
    let expected = Program::validate(bytes)
        .unwrap()
        .evaluate(
            Facts {
                flags: &[present],
                words: &[],
                ids: &[a, b, c, d, e, f],
            },
            17,
        )
        .unwrap();
    let allowed = confirmed(&outgoing, &incoming, present.then_some(&observed));
    assert!(allowed == expected);
    allowed
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(33)]
fn confirmed_matches_shikaku() {
    let [outgoing, incoming, observed] = kani::any();
    let present = kani::any();
    let ok = compare_confirmed(outgoing, incoming, observed, present);
    kani::cover!(ok, "both directions confirmed");
    kani::cover!(
        !ok && !present && outgoing == incoming && incoming == observed,
        "no sending binding"
    );
    kani::cover!(!ok && present && outgoing == observed, "receipt alone");
    kani::cover!(
        !ok && present && incoming == observed,
        "verified peer proof alone"
    );
    kani::cover!(
        !ok && present && outgoing == incoming,
        "transport moved again"
    );
}

#[test]
fn both_moves_must_match_the_current_sending_binding() {
    let binding = [1; 32];
    assert!(compare_confirmed(binding, binding, binding, true));
    assert!(!compare_confirmed(binding, binding, binding, false));
    for i in 0..32 {
        let mut other = binding;
        other[i] ^= 1;
        assert!(!compare_confirmed(other, binding, binding, true));
        assert!(!compare_confirmed(binding, other, binding, true));
        assert!(!compare_confirmed(binding, binding, other, true));
    }
}

fn compare_live(
    approved: [u8; 32],
    observed: [u8; 32],
    present: bool,
    revoked: bool,
    elapsed: u64,
    lease: u64,
) -> bool {
    let bytes: &[u8; 36] = include_bytes!("../../tests/shikaku/live.shkc");
    let [a, b] = halves(approved);
    let [c, d] = halves(observed);
    let expected = Program::validate(bytes)
        .unwrap()
        .evaluate(
            Facts {
                flags: &[present, revoked],
                words: &[elapsed, lease],
                ids: &[a, b, c, d],
            },
            16,
        )
        .unwrap();
    let allowed = live(
        &approved,
        present.then_some(&observed),
        revoked,
        elapsed,
        lease,
    );
    assert!(allowed == expected);
    allowed
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(33)]
fn live_matches_shikaku() {
    let [approved, observed]: [[u8; 32]; 2] = kani::any();
    let [present, revoked] = kani::any();
    let [elapsed, lease] = kani::any();
    let ok = compare_live(approved, observed, present, revoked, elapsed, lease);
    let timely = elapsed < lease;
    let bound = present && approved == observed;
    kani::cover!(ok && elapsed == u64::MAX - 1, "last valid tick");
    kani::cover!(
        !ok && bound && !revoked && elapsed == lease && lease > 0,
        "deadline"
    );
    kani::cover!(!ok && bound && revoked && timely, "revoked before expiry");
    kani::cover!(
        !ok && !present && !revoked && timely && approved == observed,
        "no binding"
    );
    let current = present && !revoked && timely;
    kani::cover!(
        !ok && current && approved[..16] == observed[..16],
        "second half changed"
    );
    kani::cover!(
        !ok && current && approved[16..] == observed[16..],
        "first half changed"
    );
}

#[test]
fn delivery_rechecks_the_complete_binding_and_lease() {
    let approved = [1; 32];
    assert!(compare_live(approved, approved, true, false, 99, 100));
    assert!(!compare_live(approved, approved, true, false, 100, 100));
    assert!(!compare_live(approved, approved, true, true, 99, 100));
    assert!(!compare_live(approved, approved, false, false, 99, 100));
    for i in 0..32 {
        let mut observed = approved;
        observed[i] ^= 1;
        assert!(!compare_live(approved, observed, true, false, 99, 100));
    }
}

fn compare(client: bool, active: bool, listener: bool, src: u16, dst: u16) -> bool {
    let bytes: &[u8; 94] = include_bytes!("../../tests/shikaku/network.shkc");
    let allowed = Program::validate(bytes)
        .unwrap()
        .evaluate(
            Facts {
                flags: &[client, active, listener],
                words: &[u64::from(src), u64::from(dst), 49151, 9000, 49152, 9001],
                ids: &[],
            },
            45,
        )
        .unwrap();
    let sender = active.then_some(listener);
    let receiver = active.then_some(!listener);
    assert!(admits(client, true, sender, src, dst) == allowed);
    assert!(admits(!client, false, receiver, src, dst) == allowed);
    allowed
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(46)]
fn tuples_match_shikaku() {
    let [client, active, listener] = kani::any();
    let [src, dst] = kani::any();
    let ok = compare(client, active, listener, src, dst);
    kani::cover!(ok && client && !active, "setup request");
    kani::cover!(ok && !client && !active, "setup response");
    kani::cover!(ok && client && src == 49152, "first local forward");
    kani::cover!(ok && !client && src == 49159, "last reverse forward");
    kani::cover!(ok && src == 9001 && client, "reverse forward reply");
    kani::cover!(!ok && !active && src == 49152 && dst == 9001, "early data");
    kani::cover!(
        !ok && active && !listener && src == 49152 && dst == 9001,
        "wrong direction"
    );
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(9)]
fn dial_claims_are_permanent_and_independent() {
    // Start with arbitrary prior claims. Check the complete successor
    // state so the step also applies after an arbitrary number of retries.
    let before: [bool; 8] = kani::any();
    let mut dials = Dials(before);
    let source: u16 = kani::any();
    let granted = dials.claim(source);
    let mut expected = false;
    for (i, spent) in before.into_iter().enumerate() {
        assert!(!Dials::default().0[i]);
        let selected = source == 49152 + i as u16;
        expected |= selected && !spent;
        assert!(dials.0[i] == (spent || selected));
    }
    assert!(granted == expected);
    assert!(!dials.claim(source));
    kani::cover!(granted && source == 49152 && before[7], "independent claim");
    kani::cover!(granted && source == 49159, "last port");
    kani::cover!(!granted && source == 49152, "spent port");
    kani::cover!(!granted && source == u16::MAX, "out of range");
}

#[test]
fn both_ends_match_the_sender_policy() {
    let ports = || {
        [0, u16::MAX]
            .into_iter()
            .chain(8999..=9002)
            .chain(49150..=49160)
    };
    let mut accepted = 0;
    for client in [false, true] {
        for role in [None, Some(false), Some(true)] {
            for src in ports() {
                for dst in ports() {
                    accepted += usize::from(compare(
                        client,
                        role.is_some(),
                        role == Some(true),
                        src,
                        dst,
                    ));
                }
            }
        }
    }
    // Two setup senders in all three states and eight source ports in
    // both directions for each kind of forward.
    assert_eq!(accepted, 2 * 3 + 8 * 2 * 2);
}

#[test]
fn failed_or_closed_dials_stay_spent() {
    let mut dials = Dials::default();
    for port in 0..=u16::MAX {
        assert_eq!(dials.claim(port), (49152..=49159).contains(&port));
    }
    for port in 0..=u16::MAX {
        assert!(!dials.claim(port));
    }
}
