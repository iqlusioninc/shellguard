use std::{
    collections::VecDeque,
    future::poll_fn,
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    task::{Poll, Waker},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use shellguard_protocol::{MAX_DATAGRAM, keys};
use tailscale::{AuthState, Config, Device, netstack::UdpSocket};
use tokio::{
    runtime::Builder,
    sync::{mpsc, oneshot},
    time::timeout,
};

use super::{Host, Target, key};
use crate::tokio::{Datagram, Network};

const STARTUP: Duration = Duration::from_secs(30);
const STOP: Duration = Duration::from_secs(1);
const QUEUE: usize = 64;

impl Target {
    /// Register an ephemeral device using the owner-only `dir/tailscale.authkey`.
    /// The SDK takes ownership of the plaintext auth key. No node keys are saved.
    ///
    /// Returns a datagram transport restricted to the resolved IP and port.
    /// Pair it with the independently pinned ShellGuard peer. A tailnet map
    /// update can change the node at that address.
    ///
    /// Run inside a Tokio runtime with time enabled. Dropping the pending
    /// future cancels setup, but registration might already have reached the
    /// control plane. Dropping the transport requests asynchronous shutdown.
    pub async fn connect(self, dir: &Path) -> Result<(impl Datagram + use<>, SocketAddr)> {
        let network = Network::single_service(self.port);
        self.connect_on(network, dir).await
    }

    /// Like [Self::connect], with the caller's firewall. Both directions
    /// must be allowed for this service before enrollment. The host and
    /// the worker check their respective queue boundaries independently.
    pub async fn connect_on(
        self,
        network: Network,
        dir: &Path,
    ) -> Result<(impl Datagram + use<>, SocketAddr)> {
        let port = self.port;
        let policy = network.clone();
        let authorize = move || {
            policy.check_send(port)?;
            policy.check_receive(port)
        };
        authorize()?;
        let dir = dir.to_owned();
        let socket = Socket::start(STARTUP, network.clone(), async move {
            let mut auth = tokio::task::spawn_blocking(move || key::load(&dir))
                .await
                .context("Tailscale key reader stopped")??;
            // Keep the SDK's default control URL. In particular, don't send
            // credentials to a server selected by the environment.
            let config = Config {
                client_name: Some("shellguard".into()),
                requested_hostname: Some("sg".into()),
                ephemeral: true,
                ..Config::default()
            };
            // A read from a mounted key directory can outlive the policy.
            authorize()?;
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
        })
        .await?;
        let remote = socket.remote;
        // Revocation can race a slow registration or map lookup.
        network.check_send(remote.port())?;
        network.check_receive(remote.port())?;
        Ok((network.bind(socket, remote), remote))
    }

    async fn resolve(&self, device: &Device) -> Result<SocketAddr> {
        // A unique name need not imply a unique IP address. Ask the SDK
        // for the address owner even when the caller supplied a name.
        let (ip, named) = match &self.host {
            Host::Address(ip) => (*ip, None),
            Host::Name(name) => {
                let node = device
                    .peer_by_name(name)
                    .await
                    .map_err(|_| anyhow!("Tailscale peer lookup failed"))?
                    .context("missing or ambiguous Tailscale peer name")?;
                (IpAddr::V4(node.tailnet_address.ipv4.addr()), Some(node))
            }
        };
        let owner = device
            .peer_by_tailnet_ip(ip)
            .await
            .map_err(|_| anyhow!("Tailscale peer lookup failed"))?
            .context("missing or ambiguous Tailscale peer address")?;
        if let Some(node) = named {
            ensure!(
                node.id == owner.id
                    && node.stable_id == owner.stable_id
                    && node.node_key == owner.node_key,
                "Tailscale peer changed during lookup"
            );
        }
        // The SDK routes an individual tailnet host only when it occurs
        // in both Addresses and AllowedIPs. This is a setup check. The
        // inner device pin still authenticates the peer across map changes.
        ensure!(
            owner.tailnet_address.contains(ip) && owner.accepted_routes.contains(&ip.into()),
            "missing direct Tailscale peer route"
        );
        Ok(SocketAddr::new(ip, self.port))
    }
}

// The host task owns the ShellGuard endpoint. A dedicated current-thread
// runtime keeps the SDK's actors under a silent tracing subscriber and out
// of sg's signal handling, even when the caller has a multithread runtime.
struct Socket {
    remote: SocketAddr,
    outbound: mpsc::Sender<Vec<u8>>,
    inbound: Arc<Mutex<Inbox>>,
    _stop: oneshot::Sender<()>,
}

struct Worker {
    outgoing: mpsc::Receiver<Vec<u8>>,
    incoming: Arc<Mutex<Inbox>>,
    stop: oneshot::Receiver<()>,
}

// Readiness and packet admission share the same lock. A cancelled wait
// cannot take a packet or lose the next notification. Only the endpoint
// ever removes a packet.
#[derive(Default)]
struct Inbox {
    packets: VecDeque<Vec<u8>>,
    waiter: Option<Waker>,
    closed: bool,
}

impl Inbox {
    fn push(queue: &Mutex<Self>, packet: &[u8]) {
        let waiter = {
            let mut inbox = queue.lock().expect("receive queue");
            // A full queue is UDP packet loss. Never stall sends.
            if inbox.packets.len() == QUEUE {
                return;
            }
            inbox.packets.push_back(packet.to_vec());
            inbox.waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

impl Socket {
    fn pair(remote: SocketAddr) -> (Self, Worker) {
        let (outbound, outgoing) = mpsc::channel(QUEUE);
        let (cancel, stop) = oneshot::channel();
        let incoming = Arc::new(Mutex::new(Inbox::default()));
        let socket = Self {
            remote,
            outbound,
            inbound: incoming.clone(),
            _stop: cancel,
        };
        (
            socket,
            Worker {
                outgoing,
                incoming,
                stop,
            },
        )
    }

    async fn start(
        limit: Duration,
        network: Network,
        init: impl Future<Output = Result<(SocketAddr, UdpSocket, Option<Device>)>> + Send + 'static,
    ) -> Result<Self> {
        use Signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
        let (mut ready, startup) = oneshot::channel();

        // Block before spawning so the worker and its children inherit
        // the mask. Restore the host thread before the first await.
        let mask = SigSet::from_iter([SIGHUP, SIGINT, SIGQUIT, SIGTERM]);
        let previous = mask.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
        let worker = thread::Builder::new()
            .name("sg-tailscale".into())
            .spawn(move || {
                // SDK diagnostics can contain registration data. Keep the
                // control plane's errors and authorization URLs private.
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
                    let result = tokio::select! {
                        biased;
                        () = ready.closed() => return,
                        result = timeout(limit, init) => result.context("Tailscale startup timed out").and_then(|r| r),
                    };
                    let (remote, udp, device) = match result {
                        Ok(result) => result,
                        Err(e) => {
                            let _ = ready.send(Err(e));
                            return;
                        }
                    };
                    let (socket, worker) = Self::pair(remote);
                    if ready.send(Ok(socket)).is_ok() {
                        worker.pump(udp, remote, network).await;
                    }
                    if let Some(device) = device {
                        device.shutdown(Some(STOP / 2)).await;
                    }
                });
                rt.shutdown_timeout(STOP / 4);
            });
        previous.thread_set_mask()?;
        worker?;

        // Bound the wait independently of the worker's runtime and timer.
        // Cancellation drops the receiver, interrupting startup there.
        timeout(limit + STOP, startup)
            .await
            .context("Tailscale worker startup timed out")?
            .context("Tailscale worker stopped during startup")?
    }
}

impl Datagram for Socket {
    fn try_send_to(&self, packet: &[u8], dst: SocketAddr) -> io::Result<usize> {
        if dst != self.remote || packet.len() > MAX_DATAGRAM {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.outbound
            .try_reserve()
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => ErrorKind::WouldBlock,
                mpsc::error::TrySendError::Closed(_) => ErrorKind::BrokenPipe,
            })?
            .send(packet.to_vec());
        Ok(packet.len())
    }

    fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut inbox = self.inbound.lock().expect("receive queue");
        let Some(packet) = inbox.packets.pop_front() else {
            return Err(if inbox.closed {
                ErrorKind::BrokenPipe
            } else {
                ErrorKind::WouldBlock
            }
            .into());
        };
        let n = packet.len().min(buf.len());
        buf[..n].copy_from_slice(&packet[..n]);
        Ok((n, self.remote))
    }

    fn poll_recv_ready(&self, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        // Cloning or dropping a host waker can run arbitrary code.
        let next = cx.waker().clone();
        let mut inbox = self.inbound.lock().expect("receive queue");
        if !inbox.packets.is_empty() {
            Poll::Ready(Ok(()))
        } else if inbox.closed {
            Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
        } else {
            let previous = inbox.waiter.replace(next);
            drop(inbox);
            drop(previous);
            Poll::Pending
        }
    }
}

impl Worker {
    async fn pump(mut self, udp: UdpSocket, remote: SocketAddr, network: Network) {
        // Keep one SDK receive outstanding across sends. Cancelling the
        // receive on each send could lose an already delivered packet.
        let send = async {
            while let Some(packet) = self.outgoing.recv().await {
                // Authorization at enqueue does not survive revocation.
                // Serialize each SDK poll, including the final drain,
                // with policy replacement. Never hold the lock across
                // suspension. After submission the SDK owns the packet.
                let mut request = std::pin::pin!(udp.send_to(remote, &packet));
                let sent = poll_fn(|cx| {
                    network
                        .with_send(remote.port(), || {
                            request.as_mut().poll(cx).map(|r| r.is_ok())
                        })
                        .unwrap_or(Poll::Ready(false))
                })
                .await;
                if !sent {
                    break;
                }
            }
        };
        let receive = async {
            while let Ok((src, packet)) = udp.recv_from_bytes().await {
                if src == remote && packet.len() <= MAX_DATAGRAM {
                    if network.check_receive(remote.port()).is_err() {
                        break;
                    }
                    Inbox::push(&self.incoming, &packet);
                }
            }
        };
        tokio::pin!(send);
        tokio::select! {
            () = &mut send => {},
            () = receive => {},
            _ = &mut self.stop => {
                // Give the last ACK a bounded chance to leave. The host
                // never waits for the SDK or joins a thread in Drop.
                let _ = timeout(STOP / 4, send).await;
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.outgoing.close();
        let waiter = {
            let mut inbox = self.incoming.lock().expect("receive queue");
            inbox.closed = true;
            inbox.waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

#[cfg(test)]
mod tests;
