//! Drive a handover while keeping application traffic paused.

use super::{Shutdown, TURN};
use anyhow::Result;
use shellguard_client::continuity::Handover;
use shellguard_protocol::{
    Hash, Id, Link,
    handover::{HandoverKey, Point},
    keys::random,
    parse,
};
use std::{
    thread,
    time::{Duration, Instant},
};

pub(crate) fn handover(
    link: &mut Link,
    id: Id,
    from: Point,
    target: Hash,
    key: &HandoverKey,
    shutdown: &Shutdown,
) -> Result<Point> {
    let mut transfer = Handover::new(id, from, target, random()?, key, Duration::ZERO)?;
    let start = Instant::now();
    loop {
        shutdown.check()?;
        link.tick()?;
        let packet = link.recv()?;
        let incoming = packet
            .as_ref()
            .and_then(|(binding, bytes)| parse(bytes).map(|msg| (*binding, msg)));
        if let Some(confirmed) = transfer.step(
            start.elapsed(),
            link.sending_binding(),
            incoming,
            random,
            |binding, msg| msg.send_on(link, binding),
        )? {
            return Ok(confirmed);
        }
        thread::sleep(TURN);
    }
}
