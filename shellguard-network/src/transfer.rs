//! One TCP stream, one local file, and one explicit publication result.
//! The adapter owns authorization and framing. The file layer has no
//! transport, keys, or authority to send a receipt.

mod driver;
pub(crate) mod select;
#[cfg(test)]
mod tests;

use self::driver::drive;
use super::{Run, State};
use anyhow::{Result, ensure};
use cap_async::Pool;
use std::{
    path::Path,
    time::{Duration, Instant},
};

const PUBLISHED: &[u8] = b"published\n";

// Recheck the private stream while disk I/O is pending too. The receiver
// may already have the rest of the file and a FIN in its TCP window.
#[derive(Clone, Copy)]
enum Body {
    Sending,
    Receiving(u64),
}

impl Body {
    fn check(self, run: &mut Run) -> Result<()> {
        let stream = run.stream();
        match self {
            Self::Sending => ensure!(
                !stream.can_recv() && stream.state() == State::Established,
                "premature file result"
            ),
            Self::Receiving(left) => {
                let queued = stream.recv_queue() as u64;
                ensure!(queued <= left, "extra file data");
                ensure!(
                    stream.state() == State::Established
                        || (stream.state() == State::CloseWait && queued == left),
                    "incomplete file stream"
                );
            }
        }
        Ok(())
    }
}

pub(super) async fn send(run: &mut Run, path: &Path, size: u64) -> Result<()> {
    {
        let pool = Pool::new(run.clock.check_on_start())?;
        let mut source = drive(run, Body::Sending, select::source(&pool, path, size)).await?;
        loop {
            source = drive(run, Body::Sending, source.read()).await?;
            let mut data = source.bytes();
            if data.is_empty() {
                break;
            }
            // The ordinary setup writer permits full duplex. A file sender
            // must stop on early receipt data even under backpressure.
            while !data.is_empty() {
                run.step().await?;
                Body::Sending.check(run)?;
                let n = run.stream().send_slice(data)?;
                if n == 0 {
                    run.wait(None).await?;
                }
                data = &data[n..];
            }
        }
    }
    run.step().await?;
    Body::Sending.check(run)?;
    run.stream().close();
    let mut receipt = [0; PUBLISHED.len()];
    run.read(&mut receipt).await?;
    ensure!(receipt == PUBLISHED, "invalid publication result");
    // A prefix followed by junk, RST or silence is never success. Only
    // TIME-WAIT attests to the peer FIN and acknowledgment of our FIN.
    loop {
        ensure!(!run.stream().can_recv(), "trailing publication data");
        match run.stream().state() {
            State::TimeWait => break,
            State::FinWait1 | State::FinWait2 | State::Closing => {
                run.wait(None).await?;
                run.step().await?;
            }
            _ => anyhow::bail!("missing publication FIN"),
        }
    }
    run.check()?;
    eprintln!("Publication confirmed");
    // A short linger lets us ACK a retransmission of the peer's FIN.
    let until = Instant::now() + Duration::from_secs(1);
    while Instant::now() < until && run.wait(Some(until)).await.is_ok() && run.step().await.is_ok()
    {
    }
    Ok(())
}

pub(super) async fn publish(run: &mut Run, path: &Path, size: u64) -> Result<()> {
    let publication = {
        let pool = Pool::new(run.clock.check_on_start())?;
        let target = drive(
            run,
            Body::Receiving(size),
            select::target(&pool, path, size),
        )
        .await?;
        let mut stage = drive(run, Body::Receiving(size), target.stage()).await?;
        while stage.remaining() != 0 {
            let left = stage.remaining();
            let block = stage.block();
            run.read(block).await?;
            let remaining = left - block.len() as u64;
            stage = drive(run, Body::Receiving(remaining), stage.write()).await?;
        }
        drive(run, Body::Receiving(0), stage.finish()).await?
    };

    // The final effect stays on the owner thread. Recheck the stream
    // after the last disk completion, including for a zero-byte copy.
    // Only a peer FIN gives CLOSE-WAIT. A reset can also make may_recv
    // false and must never authorize publication.
    loop {
        run.step().await?;
        Body::Receiving(0).check(run)?;
        if run.stream().state() == State::CloseWait {
            break;
        }
        run.wait(None).await?;
    }
    publication.commit(|| run.check())
}

pub(super) async fn receive(run: &mut Run, path: &Path, size: u64) -> Result<()> {
    publish(run, path, size).await?;
    eprintln!("Published locally");
    run.write(PUBLISHED).await?;
    run.stream().close();
    while run.stream().state() == State::LastAck {
        run.wait(None).await?;
        run.step().await?;
    }
    Ok(())
}
