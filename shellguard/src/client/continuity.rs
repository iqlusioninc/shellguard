//! Move a live attachment across a WireGuard rekey.
//!
//! A change of UDP address alone can leave the same handshake in use.
//! A new handshake, even at the old address, gives us a new *binding*
//! (its transcript hash). The login approved one binding, so application
//! traffic pauses until both endpoints agree to the move.
//!
//! Suppose the client last confirmed epoch 7 on A. It sent proof to
//! move to B but now sees C. Did the proof get lost or did the server
//! commit the move and lose the reply? [`Handover`] remembers enough
//! to allow either predecessor. A confirmation on C can report epoch 8
//! if the peer moved straight from A or 9 if it went through B.
//!
//! The caller retains the terminal's outstanding input or the command's
//! stream offsets throughout. Only a confirmed [`Point`] lets it resume.
//! After a fresh login, discard old input. Command recovery can request
//! output again at explicit byte offsets.

use super::{Shutdown, TURN};
use crate::transport::ClientLink;
use anyhow::Result;
use shellguard_client::continuity::Handover;
use shellguard_protocol::{
    Hash, Id,
    handover::{HandoverKey, Point},
    keys::random,
    parse,
};
use std::time::{Duration, Instant};

/// Drive one transfer, including any change of target, against one clock.
/// The key came from this attachment's welcome. No user signature or
/// terminal input is needed while this loop owns the link.
pub(crate) fn handover(
    link: &mut ClientLink,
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

        // Keep the receiving binding beside the parsed message. The
        // transport may already have selected newer keys for sending.
        let packet = link.recv()?;
        let incoming = packet
            .as_ref()
            .and_then(|(binding, bytes)| parse(bytes).map(|msg| (*binding, msg)));

        // Step even without a message so requests and proofs can be
        // retried. The send callback checks the actual batch at encryption.
        if let Some(confirmed) = transfer.step(
            start.elapsed(),
            link.sending_binding(),
            incoming,
            random,
            |binding, msg| link.send_on(&msg, binding),
        )? {
            return Ok(confirmed);
        }
        link.wait(TURN)?;
    }
}
