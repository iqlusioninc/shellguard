use std::{
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::mpsc as sync,
    thread,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use shellguard_protocol::{DatagramSocket, MAX_DATAGRAM, keys};
use tailscale::{AuthState, Config, Device};
use tokio::{runtime::Builder, sync::mpsc, time::timeout};
use ts_netstack_smoltcp::netsock::UdpSocket;

use crate::{Host, Target, key};

const STARTUP: Duration = Duration::from_secs(30);
const STOP: Duration = Duration::from_secs(1);
const QUEUE: usize = 64;

impl Target {
    /// Register one ephemeral device with the key in `dir/tailscale.authkey`.
    /// Return a socket restricted to this peer and its resolved IP and port.
    /// Dropping the socket stops the worker. No node keys are saved.
    pub fn connect(self, dir: &Path) -> Result<(impl DatagramSocket + use<>, SocketAddr)> {
        let mut auth = key::load(dir)?;
        let socket = Socket::start(STARTUP, async move {
            // Keep the SDK's default control URL. In particular, don't send
            // credentials to a server selected by the environment.
            let config = Config {
                client_name: Some("shellguard".into()),
                requested_hostname: Some("sg".into()),
                ephemeral: true,
                ..Config::default()
            };
            let device = Device::new(&config, Some(std::mem::take(&mut *auth)))
                .await
                .map_err(|_| anyhow!("could not start Tailscale"))?;
            ensure!(
                matches!(device.is_authorized().await, Ok(AuthState::Authorized)),
                "Tailscale authorization failed"
            );
            let remote = self.resolve(&device).await?;
            let ip = if remote.is_ipv4() {
                device.ipv4_addr().await.map(IpAddr::V4)
            } else {
                device.ipv6_addr().await.map(IpAddr::V6)
            }
            .map_err(|_| anyhow!("missing local Tailscale address"))?;
            // The SDK requires a nonzero port. This node owns one socket.
            let port = 49152 + (u16::from_be_bytes(keys::random()?) % 16384);
            let udp = device
                .udp_bind(SocketAddr::new(ip, port))
                .await
                .map_err(|_| anyhow!("Tailscale UDP bind failed"))?;
            Ok((remote, udp, Some(device)))
        })?;
        let remote = socket.remote;
        Ok((socket, remote))
    }

    async fn resolve(&self, device: &Device) -> Result<SocketAddr> {
        let node = match &self.host {
            Host::Address(ip) => device.peer_by_tailnet_ip(*ip).await,
            Host::Name(name) => device.peer_by_name(name).await,
        }
        .map_err(|_| anyhow!("Tailscale peer lookup failed"))?
        .context("peer missing from the Tailscale network map")?;
        let addr = node.tailnet_address;
        let ip = match self.host {
            Host::Address(ip) => ip,
            Host::Name(_) => IpAddr::V4(addr.ipv4.addr()),
        };
        ensure!(
            ip == addr.ipv4.addr() || ip == addr.ipv6.addr(),
            "expected a Tailscale peer address"
        );
        Ok(SocketAddr::new(ip, self.port))
    }
}

// Keep Tokio and the device on a worker. The synchronous terminal loop
// must still service signals, local I/O and protocol clocks during a stall.
struct Socket {
    remote: SocketAddr,
    outbound: Option<mpsc::Sender<Vec<u8>>>,
    inbound: mpsc::Receiver<Vec<u8>>,
    stopped: sync::Receiver<()>,
}

impl Socket {
    fn start(
        limit: Duration,
        init: impl Future<Output = Result<(SocketAddr, UdpSocket, Option<Device>)>> + Send + 'static,
    ) -> Result<Self> {
        use Signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

        let (outbound, outgoing) = mpsc::channel(QUEUE);
        let (incoming, inbound) = mpsc::channel(QUEUE);
        let (ready, startup) = sync::sync_channel(1);
        let (done, stopped) = sync::sync_channel(1);

        // sg's sigwait thread must be the one to catch termination while
        // the terminal is raw. All SDK threads inherit this blocked mask.
        let mask = SigSet::from_iter([SIGHUP, SIGINT, SIGQUIT, SIGTERM]);
        let previous = mask.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
        let worker = thread::Builder::new()
            .name("sg-tailscale".into())
            .spawn(move || {
                // The SDK can trace registration data. Never enable those traces
                // or forward control-plane errors or authorization URLs to sg.
                let _silent =
                    tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::default());
                let rt = match Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready.send(Err(e.into()));
                        return;
                    }
                };
                rt.block_on(async move {
                    let result = timeout(limit, init)
                        .await
                        .context("Tailscale startup timed out")
                        .and_then(|r| r);
                    let (remote, udp, device) = match result {
                        Ok(result) => result,
                        Err(e) => {
                            let _ = ready.send(Err(e));
                            return;
                        }
                    };
                    if ready.send(Ok(remote)).is_ok() {
                        pump(udp, remote, outgoing, incoming).await;
                    }
                    if let Some(device) = device {
                        device.shutdown(Some(STOP / 2)).await;
                    }
                });
                rt.shutdown_timeout(STOP / 4);
                let _ = done.send(());
            });
        previous.thread_set_mask()?;
        worker?;
        let remote = startup
            .recv_timeout(limit + STOP)
            .context("Tailscale worker failed to start")??;
        Ok(Self {
            remote,
            outbound: Some(outbound),
            inbound,
            stopped,
        })
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        // Give the sender a bounded chance to flush the last queued ACK.
        self.outbound.take();
        self.inbound.close();
        let _ = self.stopped.recv_timeout(STOP);
    }
}

impl DatagramSocket for Socket {
    fn send_to(&self, bytes: &[u8], endpoint: SocketAddr) -> io::Result<usize> {
        if endpoint != self.remote || bytes.len() > MAX_DATAGRAM {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.outbound
            .as_ref()
            .expect("live socket")
            .try_send(bytes.to_vec())
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => ErrorKind::WouldBlock,
                mpsc::error::TrySendError::Closed(_) => ErrorKind::BrokenPipe,
            })?;
        Ok(bytes.len())
    }

    fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let bytes = self.inbound.try_recv().map_err(|error| match error {
            mpsc::error::TryRecvError::Empty => ErrorKind::WouldBlock,
            mpsc::error::TryRecvError::Disconnected => ErrorKind::BrokenPipe,
        })?;
        let len = bytes.len().min(buf.len());
        buf[..len].copy_from_slice(&bytes[..len]);
        Ok((len, self.remote))
    }
}

async fn pump(
    udp: UdpSocket,
    remote: SocketAddr,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    incoming: mpsc::Sender<Vec<u8>>,
) {
    // Keep a single receive outstanding across sends. Cancelling an SDK
    // receive on each send could consume and lose its pending datagram.
    let send = async {
        while let Some(packet) = outgoing.recv().await {
            if udp.send_to(remote, &packet).await.is_err() {
                break;
            }
        }
    };
    let receive = async {
        while let Ok((src, packet)) = udp.recv_from_bytes().await {
            if src == remote && packet.len() <= MAX_DATAGRAM {
                // A full queue is packet loss. Never stall the sender behind it.
                let _ = incoming.try_send(packet.to_vec());
            }
        }
    };
    tokio::pin!(send);
    tokio::select! {
        () = &mut send => {},
        () = receive => {},
        () = incoming.closed() => {
            let _ = timeout(STOP / 4, send).await;
        }
    }
}

#[cfg(test)]
mod tests;
