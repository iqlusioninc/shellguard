//! Compare each step of the production fold with the independent policy.
//! Inputs to Shikaku are the two tuples, prefix bits, rule kind, and revisions.
//! Neither the match result nor a freshness decision crosses that boundary.

use super::*;
use shikaku::{Facts, Program};

fn compare(prefix: Prefix, rule: Rule, packet: Flow, bound: Revision, current: Revision) -> bool {
    let scope = rule.scope;
    let words = [
        u64::from(scope.local.network.0),
        u64::from(packet.local.network.0),
        u64::from(scope.local.zone.0),
        u64::from(packet.local.zone.0),
        u64::from(scope.peer.network.0),
        u64::from(packet.peer.network.0),
        u64::from(scope.peer.zone.0),
        u64::from(packet.peer.zone.0),
        u64::from(scope.port),
        u64::from(packet.port),
        bound.0,
        current.0,
        scope.direction as u64,
        packet.direction as u64,
    ];
    let bytes: &[u8; 126] = include_bytes!("../../tests/shikaku/firewall.shkc");
    let expected = Program::validate(bytes)
        .unwrap()
        .evaluate(
            Facts {
                flags: &[prefix.allowed, prefix.denied, rule.grant],
                words: &words,
                ids: &[],
            },
            61,
        )
        .unwrap();

    // Check both retained facts, even when this step cannot release a packet.
    // A bad summary could otherwise surface only after another rule.
    let next = prefix.extend(rule, packet);
    let same = scope.local.network == packet.local.network
        && scope.local.zone == packet.local.zone
        && scope.peer.network == packet.peer.network
        && scope.peer.zone == packet.peer.zone
        && scope.port == packet.port
        && scope.direction == packet.direction;
    assert!(next.allowed == (prefix.allowed || (same && rule.grant)));
    assert!(next.denied == (prefix.denied || (same && !rule.grant)));
    let actual = next.release(bound, current);
    assert!(actual == expected);
    actual
}

#[cfg(kani)]
fn flow() -> Flow {
    let location = || Location {
        network: NetworkId(kani::any()),
        zone: Zone(kani::any()),
    };
    Flow {
        local: location(),
        peer: location(),
        port: kani::any(),
        direction: if kani::any() {
            Direction::Send
        } else {
            Direction::Receive
        },
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(62)]
fn rule_step_matches_shikaku() {
    let prefix = Prefix {
        allowed: kani::any(),
        denied: kani::any(),
    };
    let rule = Rule {
        scope: flow(),
        grant: kani::any(),
    };
    let packet = flow();
    let bound = Revision(kani::any());
    let current = Revision(kani::any());

    // Base case and inductive step for an arbitrary prefix summary.
    let empty = Prefix::default();
    assert!(!empty.allowed && !empty.denied);
    assert!(!current.permits(bound, &[], packet));
    let release = compare(prefix, rule, packet, bound, current);
    kani::cover!(release && !prefix.allowed, "new grant");
    kani::cover!(
        release && rule.scope != packet,
        "unrelated rule preserves grant"
    );
    kani::cover!(
        !release && prefix.allowed && !prefix.denied && bound == current,
        "deny overrides"
    );
    kani::cover!(
        !release && prefix.denied && rule.grant && rule.scope == packet && bound == current,
        "deny sticks"
    );
    kani::cover!(
        !release && bound != current && !prefix.denied && prefix.allowed,
        "stale attachment"
    );
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn replacement_cannot_revive_an_attachment() {
    let current = Revision(kani::any());
    let bound = Revision(kani::any());
    kani::assume(bound.0 <= current.0);
    let packet = flow();
    let other = Rule {
        scope: flow(),
        grant: kani::any(),
    };
    let rules = [Rule::allow(packet), other];
    let reverse = [other, Rule::allow(packet)];
    let before = current.permits(bound, &rules, packet);
    assert!(before == current.permits(bound, &reverse, packet));
    assert!(before == (current == bound && (other.grant || other.scope != packet)));

    // A later revision always exceeds every outstanding stamp, including
    // after a grant is restored. Exhaustion has no successor.
    if let Some(next) = current.next() {
        assert!(next.0 > current.0);
        assert!(!next.permits(bound, &rules, packet));
        kani::cover!(
            before && next.permits(next, &rules, packet),
            "fresh attachment can use restored grant"
        );
        kani::cover!(bound != current, "older queued traffic");
    } else {
        assert!(current.0 == u64::MAX);
        kani::cover!(before, "last revision");
    }
}

#[test]
fn conflicting_rules_and_overlapping_domains() {
    let at = |id| Location {
        network: NetworkId(id),
        zone: Zone(7),
    };
    let packet = Flow {
        local: at(1),
        peer: at(2),
        port: 51821,
        direction: Direction::Send,
    };
    let now = Revision(4);
    let grant = Rule::allow(packet);
    let deny = Rule::deny(packet);
    let empty = Prefix::default();
    let allowed = empty.extend(grant, packet);
    assert!(compare(empty, grant, packet, now, now));
    assert!(!compare(allowed, deny, packet, now, now));
    assert!(!compare(
        empty.extend(deny, packet),
        grant,
        packet,
        now,
        now
    ));
    assert!(!compare(empty, grant, packet, now, now.next().unwrap()));
    assert!(!now.permits(now, &[], packet));
    assert!(!now.permits(now, &[grant, deny], packet));
    assert_eq!(Revision(u64::MAX).next(), None);

    for other in [
        Flow {
            local: at(0),
            ..packet
        },
        Flow {
            peer: at(3),
            ..packet
        },
        Flow {
            local: Location {
                zone: Zone(1),
                ..at(1)
            },
            ..packet
        },
        Flow {
            peer: Location {
                zone: Zone(2),
                ..at(2)
            },
            ..packet
        },
        Flow { port: 22, ..packet },
        Flow {
            direction: Direction::Receive,
            ..packet
        },
        Flow {
            local: at(2),
            peer: at(1),
            ..packet
        },
    ] {
        assert!(!compare(empty, grant, other, now, now));
        assert!(compare(allowed, Rule::deny(other), packet, now, now));
    }
}
