//! A host runtime can drive either endpoint without the CLI or services.
#![cfg(feature = "tokio")]
#[path = "tokio/pipe.rs"]
mod pipe;
#[path = "tokio/session.rs"]
mod session;

use anyhow::{Result, ensure};
use shellguard::{
    protocol::{Delivery, Msg, Peer, Timestamp, keys, parse},
    tokio::Link,
};
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, time::timeout};

async fn pair() -> Result<(Link, Link)> {
    let root = tempfile::tempdir()?;
    let local = root.path().canonicalize()?;
    let a = local.join("a");
    let b = local.join("b");
    keys::init(&a)?;
    keys::init(&b)?;
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = udp.local_addr()?;
    let peer = |dir: &Path, other: &Path, remote| {
        fs::copy(other.join("public.key"), dir.join("peer.pub"))?;
        Peer::new(
            remote,
            keys::secret(dir)?,
            keys::peer(dir)?,
            keys::random::<32>()?.into(),
            Timestamp::now(),
        )
    };
    let listener = Link::new(udp, peer(&b, &a, None)?).await?;
    let client = Link::new(
        UdpSocket::bind("127.0.0.1:0").await?,
        peer(&a, &b, Some(addr))?,
    )
    .await?;
    Ok((client, listener))
}

#[tokio::test]
async fn only_fresh_requests_can_skip_the_binding() -> Result<()> {
    let (mut a, mut b) = pair().await?;
    let id = keys::random()?;
    assert!(a.begin(&Msg::Proof(id, &[1])).is_err());
    assert!(b.begin(&Msg::Pong(id)).is_err());
    a.connect()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let client = async {
        let mut sent = None;
        loop {
            a.tick()?;
            if let Some((binding, bytes)) = a.try_recv()? {
                ensure!(Some(binding) == sent);
                ensure!(matches!(parse(&bytes), Some(Msg::Pong(echo)) if echo == id));
                return Ok::<_, anyhow::Error>(());
            }
            if sent.is_none()
                && let Delivery::Sent(binding) = a.begin(&Msg::Ping(id))?
            {
                sent = Some(binding);
            }
            a.wait(deadline).await?;
        }
    };
    let responder = async {
        loop {
            b.tick()?;
            if let Some((binding, bytes)) = b.try_recv()? {
                ensure!(matches!(parse(&bytes), Some(Msg::Ping(probe)) if probe == id));
                let mut wrong = binding;
                wrong[0] ^= 1;
                ensure!(!b.can_reply_on(wrong));
                ensure!(matches!(
                    b.send_on(wrong, &Msg::Pong(id))?,
                    Delivery::BindingChanged
                ));
                ensure!(matches!(
                    b.send_on(binding, &Msg::Pong(id))?,
                    Delivery::Sent(_)
                ));
                return Ok::<_, anyhow::Error>(());
            }
            b.wait(deadline).await?;
        }
    };
    timeout(Duration::from_secs(6), async {
        tokio::try_join!(client, responder)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn cancelling_a_wait_preserves_the_next_input_and_the_absolute_deadline() -> Result<()> {
    let (mut a, mut b) = pair().await?;
    let until = Instant::now() + Duration::from_secs(2);
    tokio::select! {
        biased;
        _ = b.wait(until) => panic!("idle listener unexpectedly woke"),
        () = std::future::ready(()) => {}
    }
    a.connect()?;
    timeout(Duration::from_secs(1), b.wait(until)).await??;
    b.tick()?;
    assert!(b.try_recv()?.is_none());
    timeout(Duration::from_secs(1), b.wait(Instant::now())).await??;
    Ok(())
}
