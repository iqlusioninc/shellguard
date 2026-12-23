//! Concurrent port-forwarding tunnel attachments and default-deny policy.

use super::{CloseReceipt, Sessions};
use crate::{
    handover::Active,
    handshake::{Admission, TunnelRequest, Validity},
    reply::{ReplyPath, ServerLink},
    tunnel_worker::{FromWorker, ToWorker, TunnelWorkerHandle},
};
use anyhow::Result;
use shellguard_protocol::{
    Delivery, Id, LoginReply, Msg, Scope,
    auth::Owner,
    handover::HandoverKey,
    keys::random,
    tunnel::{
        DEFAULT_STREAM_WINDOW, Event, ForwardKind, ForwardRequest, MAX_TUNNELS, Message,
        SocketPath, TUNNEL_SLOT_BASE,
    },
};
use shellguard_server::tunnel::ServerTunnel;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    os::fd::BorrowedFd,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

const TUNNEL_QUIET: Duration = Duration::from_secs(60);

/// Explicit local server policy for port and socket forwarding. Default denies everything.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ForwardPolicy {
    pub allow_local: Vec<SocketAddr>,
    pub allow_loopback_local: bool,
    pub allow_remote: Vec<SocketAddr>,
    pub allow_loopback_remote: bool,
    pub allow_local_unix: Vec<SocketPath>,
    pub allow_remote_unix: Vec<SocketPath>,
    pub allow_agent: Option<SocketPath>,
}

impl ForwardPolicy {
    pub fn enabled(&self) -> bool {
        self.allow_loopback_local
            || self.allow_loopback_remote
            || !self.allow_local.is_empty()
            || !self.allow_remote.is_empty()
            || !self.allow_local_unix.is_empty()
            || !self.allow_remote_unix.is_empty()
            || self.allow_agent.is_some()
    }

    pub fn permits(&self, req: ForwardRequest) -> bool {
        if !req.valid() {
            return false;
        }
        match req.kind {
            ForwardKind::Local { target } => {
                let addr = SocketAddr::from(target);
                (self.allow_loopback_local && addr.ip().is_loopback())
                    || self.allow_local.contains(&addr)
            }
            ForwardKind::Remote { bind } => {
                let addr = SocketAddr::from(bind);
                (self.allow_loopback_remote && addr.ip().is_loopback())
                    || self.allow_remote.contains(&addr)
            }
            ForwardKind::LocalUnix { path } => self.allow_local_unix.contains(&path),
            ForwardKind::RemoteUnix { path } => self.allow_remote_unix.contains(&path),
            ForwardKind::Agent => self.allow_agent.is_some(),
        }
    }
}

pub(super) struct TunnelAttachment {
    pub slot: u8,
    pub owner: Owner,
    pub scope: Scope,
    pub binding: ReplyPath,
    pub key: Arc<HandoverKey>,
    pub validity: Validity,
    pub confirmed: bool,
    pub tunnel: ServerTunnel,
    pub worker: TunnelWorkerHandle,
    pub worker_in_flight_tx: BTreeMap<u32, u32>,
    pub worker_rx_budget: BTreeMap<u32, u32>,
    pub contact: Instant,
    pub origin: Instant,
}

/// One-shot caretaker restricting tunnel verification results to admission
/// under the configured forwarding policy.
pub(crate) struct TunnelSlot<'a> {
    sessions: &'a mut Sessions,
}

impl TunnelSlot<'_> {
    pub(crate) fn admit(self, req: TunnelRequest) -> Result<Admission> {
        let now = SystemTime::now();
        self.sessions.expire(now);
        if !req.validity().contains(now) {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        if !self.sessions.forward_policy.permits(req.request()) {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        if self
            .sessions
            .subject
            .is_some_and(|key| key != req.subject())
            || self
                .sessions
                .shells
                .iter()
                .any(|s| s.owner != req.subject())
            || self
                .sessions
                .job
                .as_ref()
                .is_some_and(|j| j.owner != req.subject())
            || self
                .sessions
                .tunnels
                .iter()
                .any(|t| t.owner != req.subject())
        {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        let Some(slot) = (0..MAX_TUNNELS as u8)
            .map(|i| TUNNEL_SLOT_BASE + i)
            .find(|slot| !self.sessions.tunnels.iter().any(|t| t.slot == *slot))
        else {
            return Ok(Admission::Reply(LoginReply::Full));
        };
        let agent_bind = if matches!(req.request().kind, ForwardKind::Agent) {
            self.sessions.forward_policy.allow_agent
        } else {
            None
        };
        let worker = match TunnelWorkerHandle::start(
            &self.sessions.reaper,
            req.request(),
            req.validity(),
            agent_bind,
        )? {
            Some(worker) => worker,
            None => return Ok(Admission::Reply(LoginReply::Unavailable)),
        };
        let id = random()?;
        let key = Arc::new(HandoverKey::generate()?);
        let now_mono = Instant::now();
        self.sessions.tunnels.push(TunnelAttachment {
            slot,
            owner: req.subject(),
            scope: Scope { id, epoch: 0 },
            binding: req.binding(),
            key,
            validity: req.validity().clone(),
            confirmed: false,
            tunnel: ServerTunnel::new(req.request()),
            worker,
            worker_in_flight_tx: BTreeMap::new(),
            worker_rx_budget: BTreeMap::new(),
            contact: now_mono,
            origin: now_mono,
        });
        Ok(Admission::TunnelWelcome(id, slot))
    }
}

impl Sessions {
    pub(crate) fn forward_enabled(&self) -> bool {
        self.forward_policy.enabled()
    }

    pub(crate) fn tunnel_slot(&mut self) -> Option<TunnelSlot<'_>> {
        self.forward_policy
            .enabled()
            .then_some(TunnelSlot { sessions: self })
    }

    pub(super) fn tunnel_fds(&self) -> Vec<BorrowedFd<'_>> {
        self.tunnels.iter().map(|t| t.worker.control_fd()).collect()
    }

    pub(super) fn tunnel_handover_states(&self) -> Vec<Active<'_>> {
        self.tunnels
            .iter()
            .filter(|t| t.validity.live())
            .map(|t| Active {
                id: t.scope.id,
                binding: t.binding,
                epoch: t.scope.epoch,
                key: &t.key,
            })
            .collect()
    }

    pub(super) fn commit_tunnel_handover(
        &mut self,
        id: Id,
        from: ReplyPath,
        epoch: u64,
        to: ReplyPath,
    ) -> bool {
        let Some(t) = self.tunnels.iter_mut().find(|t| t.scope.id == id) else {
            return false;
        };
        let Some(next) = epoch.checked_add(1) else {
            return false;
        };
        if from == to || t.binding != from || t.scope.epoch != epoch || !t.validity.live() {
            return false;
        }
        t.scope.epoch = next;
        t.binding = to;
        t.confirmed = true;
        t.tunnel.resend();
        true
    }

    pub(super) fn unconfirmed_tunnel(&self, id: Id) -> bool {
        self.tunnels
            .iter()
            .any(|t| !t.confirmed && t.scope.id == id)
    }

    pub(super) fn tunnel_welcome_message(
        &self,
        binding: ReplyPath,
        attempt: Id,
        id: Id,
        slot: u8,
    ) -> Option<Msg<'_>> {
        let t = self.tunnels.iter().find(|t| t.scope.id == id)?;
        if t.confirmed
            || t.binding != binding
            || t.scope != (Scope { id, epoch: 0 })
            || t.slot != slot
            || !t.validity.live()
        {
            return None;
        }
        Some(Msg::Welcome(attempt, id, slot, t.key.welcome_bytes()))
    }

    pub(super) fn expire_tunnels(&mut self, now: SystemTime) {
        let mono = Instant::now();
        let mut i = 0;
        while i < self.tunnels.len() {
            let expired = !self.tunnels[i].validity.contains(now)
                || mono.duration_since(self.tunnels[i].contact) >= TUNNEL_QUIET;
            if expired {
                self.tunnels.remove(i);
            } else {
                i += 1;
            }
        }
        self.tunnel_closed.retain(|r| {
            r.validity.contains(now) && mono.duration_since(r.at) < super::CLOSE_WINDOW
        });
    }

    pub(super) fn tunnel_receive(
        &mut self,
        link: &mut ServerLink,
        binding: ReplyPath,
        scope: Scope,
        msg: Message<'_>,
    ) -> Result<()> {
        let Some(pos) = self
            .tunnels
            .iter()
            .position(|t| t.scope == scope && t.binding == binding)
        else {
            let reply = self
                .tunnel_closed
                .iter()
                .find_map(|r| r.ack(scope, binding, Instant::now()))
                .map_or(Msg::Unavailable(scope), |accepted| {
                    Msg::Closed(scope, accepted)
                });
            binding.send(link, reply)?;
            return Ok(());
        };

        let mut close_now = false;
        {
            let t = &mut self.tunnels[pos];
            if !t.validity.live() {
                close_now = true;
            } else {
                t.confirmed = true;
                t.contact = Instant::now();
                if matches!(msg, Message::Ping) {
                    let _ = t.binding.send(link, Msg::Tunnel(t.scope, Message::Ping));
                }
                let elapsed = t.origin.elapsed();
                let events = t.tunnel.receive(elapsed, msg);
                for ev in events {
                    match ev {
                        Event::OpenRequested { id } => {
                            let _ = t.worker.send(&ToWorker::Open(id));
                        }
                        Event::Opened { id } | Event::Readable { id } => {
                            let inflight = t.worker_in_flight_tx.entry(id).or_default();
                            let _ = t.tunnel.drain_recv(id, |bytes| {
                                if *inflight >= DEFAULT_STREAM_WINDOW {
                                    return Ok(false);
                                }
                                if t.worker.send(&ToWorker::Data(id, bytes.to_vec())).is_ok() {
                                    *inflight = inflight.saturating_add(bytes.len() as u32);
                                    Ok(true)
                                } else {
                                    Ok(false)
                                }
                            });
                            if t.tunnel.remote_fin_drained(id) {
                                let _ = t.worker.send(&ToWorker::Fin(id));
                            }
                        }
                        Event::RemoteFin { id } => {
                            let inflight = t.worker_in_flight_tx.entry(id).or_default();
                            let _ = t.tunnel.drain_recv(id, |bytes| {
                                if *inflight >= DEFAULT_STREAM_WINDOW {
                                    return Ok(false);
                                }
                                if t.worker.send(&ToWorker::Data(id, bytes.to_vec())).is_ok() {
                                    *inflight = inflight.saturating_add(bytes.len() as u32);
                                    Ok(true)
                                } else {
                                    Ok(false)
                                }
                            });
                            let _ = t.worker.send(&ToWorker::Fin(id));
                        }
                        Event::OpenFailed { id, .. } | Event::Reset { id } => {
                            t.worker_in_flight_tx.remove(&id);
                            t.worker_rx_budget.remove(&id);
                            let _ = t.worker.send(&ToWorker::Reset(id));
                        }
                        Event::CloseRequested => {
                            close_now = true;
                        }
                    }
                }
            }
        }
        if close_now {
            let t = self.tunnels.remove(pos);
            if t.validity.live() {
                self.tunnel_closed.push(CloseReceipt {
                    scope: t.scope,
                    binding: t.binding,
                    validity: t.validity,
                    accepted: 0,
                    at: Instant::now(),
                });
                t.binding.send(link, Msg::Closed(t.scope, 0))?;
            }
        }
        Ok(())
    }

    pub(super) fn poll_tunnels(&mut self, link: &mut ServerLink) -> Result<()> {
        let mut i = 0;
        while i < self.tunnels.len() {
            let mut failed = false;
            {
                let t = &mut self.tunnels[i];
                if !t.validity.live() {
                    failed = true;
                } else {
                    let _ = t.worker.flush();
                    match t.worker.recv_all() {
                        Ok(Some(msgs)) => {
                            for msg in msgs {
                                match msg {
                                    FromWorker::Opened(id) => {
                                        t.worker_in_flight_tx.insert(id, 0);
                                        t.worker_rx_budget.insert(id, DEFAULT_STREAM_WINDOW);
                                        t.tunnel.accept_open(id, Ok(()));
                                    }
                                    FromWorker::OpenFailed(id, reason) => {
                                        t.worker_in_flight_tx.remove(&id);
                                        t.worker_rx_budget.remove(&id);
                                        t.tunnel.accept_open(id, Err(reason));
                                    }
                                    FromWorker::Accepted(id) => {
                                        if t.tunnel.open_stream_with_id(id).is_ok() {
                                            t.worker_in_flight_tx.insert(id, 0);
                                            t.worker_rx_budget.insert(id, DEFAULT_STREAM_WINDOW);
                                        } else {
                                            let _ = t.worker.send(&ToWorker::Reset(id));
                                        }
                                    }
                                    FromWorker::Data(id, data) => {
                                        if let Some(budget) = t.worker_rx_budget.get_mut(&id) {
                                            *budget = budget.saturating_sub(data.len() as u32);
                                        }
                                        if t.tunnel.push_send(id, &data).is_err() {
                                            t.worker_in_flight_tx.remove(&id);
                                            t.worker_rx_budget.remove(&id);
                                            t.tunnel.reset_stream(id);
                                        }
                                    }
                                    FromWorker::Written(id, n) => {
                                        if let Some(inflight) = t.worker_in_flight_tx.get_mut(&id) {
                                            *inflight = inflight.saturating_sub(n);
                                        }
                                        t.tunnel.written_recv(id, n as usize);
                                    }
                                    FromWorker::Fin(id) => t.tunnel.close_send(id),
                                    FromWorker::Reset(id) => {
                                        t.worker_in_flight_tx.remove(&id);
                                        t.worker_rx_budget.remove(&id);
                                        t.tunnel.reset_stream(id);
                                    }
                                }
                            }
                        }
                        Ok(None) | Err(_) => failed = true,
                    }

                    // Drain any buffered inbound bytes to the worker and replenish
                    // worker read credit as the tunnel send buffer frees up.
                    if !failed {
                        let ids = t.tunnel.stream_ids();
                        t.worker_in_flight_tx.retain(|id, _| ids.contains(id));
                        t.worker_rx_budget.retain(|id, _| ids.contains(id));
                        for id in ids {
                            let inflight = t.worker_in_flight_tx.entry(id).or_default();
                            let _ = t.tunnel.drain_recv(id, |bytes| {
                                if *inflight >= DEFAULT_STREAM_WINDOW {
                                    return Ok(false);
                                }
                                if t.worker.send(&ToWorker::Data(id, bytes.to_vec())).is_ok() {
                                    *inflight = inflight.saturating_add(bytes.len() as u32);
                                    Ok(true)
                                } else {
                                    Ok(false)
                                }
                            });
                            if t.tunnel.remote_fin_drained(id) {
                                let _ = t.worker.send(&ToWorker::Fin(id));
                            }
                            let target = t.tunnel.tx_send_available(id);
                            let budget = t
                                .worker_rx_budget
                                .entry(id)
                                .or_insert(DEFAULT_STREAM_WINDOW);
                            if target > *budget
                                && (target - *budget >= DEFAULT_STREAM_WINDOW / 4 || *budget == 0)
                            {
                                let add = target - *budget;
                                if t.worker.send(&ToWorker::Credit(id, add)).is_ok() {
                                    *budget = target;
                                }
                            }
                        }
                    }

                    // Pump outbound frames only while grant and binding stay live.
                    if !failed && t.confirmed && t.validity.live() {
                        let elapsed = t.origin.elapsed();
                        let scope = t.scope;
                        let binding = t.binding;
                        let validity = &t.validity;
                        let _ = t.tunnel.pump(elapsed, |message| {
                            if !validity.live() {
                                return Ok(false);
                            }
                            Ok(matches!(
                                binding.send(link, Msg::Tunnel(scope, message))?,
                                Delivery::Sent(_)
                            ))
                        });
                    }
                }
            }
            if failed {
                let t = self.tunnels.remove(i);
                if t.validity.live() {
                    let _ = t.binding.send(link, Msg::Closed(t.scope, 0));
                }
            } else {
                i += 1;
            }
        }
        Ok(())
    }
}
