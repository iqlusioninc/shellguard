//! The trusted bridge between credential evidence and one local effect.
//! Only this module can combine a live run, an approved endpoint, and
//! the local file chosen before the signed exchange.
use super::{
    Credential, Operation, Run, Service, ServiceSelection, State, forward, keys, transfer,
    unix_forward::{self, UnixEndpoint},
};
use anyhow::{Context, Result, ensure};
use shellguard_protocol::{
    Hash, Id,
    auth::service::{ServiceChallenge, UnixOperation, UnixServiceChallenge},
    network::{Connections, Effect, Endpoint, RexLimits},
    proof::MAX_PROOF,
};
use std::path::{Path, PathBuf};

enum Authenticated<'a> {
    Tcp(ServiceChallenge<'a>),
    Unix(UnixServiceChallenge<'a>),
}

impl Authenticated<'_> {
    fn binding(&self) -> Hash {
        match self {
            Self::Tcp(c) => c.binding,
            Self::Unix(c) => c.binding,
        }
    }

    fn ids(&self) -> (Id, Id) {
        match self {
            Self::Tcp(c) => (c.client, c.server),
            Self::Unix(c) => (c.client, c.server),
        }
    }
}

impl Run {
    async fn authenticate<'a>(
        &mut self,
        request: ServiceSelection<'a>,
        credential: Credential,
    ) -> Result<Authenticated<'a>> {
        self.check()?;
        let binding = self.stack.binding;
        let issued = keys::random()?;
        // A SYN may already be queued behind the ping that completed
        // setup. Drain that edge before waiting for a fresh notification.
        loop {
            self.step().await?;
            if self.stream().may_send() {
                break;
            }
            ensure!(self.stream().state() != State::Closed, "setup refused");
            self.wait(None).await?;
        }

        // The responder's device pin authenticates the challenge. Both
        // hosts independently select the account and operation. A single
        // subject signature covers the two IDs in fixed client/server order.
        match credential {
            Credential::Client(identity) => {
                ensure!(self.stack.client(), "wrong service role");
                let mut nonce = [0; 32];
                let mut server = [0; 16];
                self.read(&mut nonce).await?;
                self.read(&mut server).await?;
                let expected = request.operation_bytes();
                let (proof, validity, approved) = match request {
                    ServiceSelection::Tcp(req) => {
                        let ctx = ServiceChallenge {
                            binding,
                            nonce,
                            client: issued,
                            server,
                            request: req,
                        };
                        let (proof, validity) = identity.sign_service(&ctx)?;
                        (proof, validity, Authenticated::Tcp(ctx))
                    }
                    ServiceSelection::Unix(req) => {
                        let ctx = UnixServiceChallenge {
                            binding,
                            nonce,
                            client: issued,
                            server,
                            request: req,
                        };
                        let (proof, validity) = identity.sign_unix_service(&ctx)?;
                        (proof, validity, Authenticated::Unix(ctx))
                    }
                };
                drop(identity);
                self.clock.restrict(validity)?;
                self.write(&issued).await?;
                self.write(&u32::try_from(proof.len())?.to_be_bytes())
                    .await?;
                self.write(&proof).await?;
                // The server returns its own selection only after verifying
                // the proof. An early Welcome cannot bypass this decision.
                let mut accepted = vec![0; expected.len()];
                self.read(&mut accepted).await?;
                ensure!(accepted == expected, "service confirmation mismatch");
                Ok(approved)
            }
            Credential::Server(authority) => {
                ensure!(!self.stack.client(), "wrong service role");
                let nonce = keys::random()?;
                self.write(&nonce).await?;
                self.write(&issued).await?;
                let mut client = [0; 16];
                self.read(&mut client).await?;
                let mut len = [0; 4];
                self.read(&mut len).await?;
                let len = usize::try_from(u32::from_be_bytes(len))?;
                ensure!(
                    (1..=MAX_PROOF).contains(&len),
                    "invalid certificate proof size"
                );
                let mut proof = vec![0; len];
                self.read(&mut proof).await?;
                let (approved, validity, confirmation) = match request {
                    ServiceSelection::Tcp(req) => {
                        let ctx = ServiceChallenge {
                            binding,
                            nonce,
                            client,
                            server: issued,
                            request: req,
                        };
                        let (approved, validity) = match req.operation {
                            Operation::Local(..) | Operation::Remote(..) => {
                                authority.verify_forward(ctx, &proof)?.into_parts()
                            }
                            Operation::Upload(_) => {
                                authority.verify_upload(ctx, &proof)?.into_parts()
                            }
                            Operation::Download(_) => {
                                authority.verify_download(ctx, &proof)?.into_parts()
                            }
                        };
                        let confirmation = approved.request.operation_bytes();
                        (Authenticated::Tcp(approved), validity, confirmation)
                    }
                    ServiceSelection::Unix(req) => {
                        let ctx = UnixServiceChallenge {
                            binding,
                            nonce,
                            client,
                            server: issued,
                            request: req,
                        };
                        let (approved, validity) = match req.operation {
                            UnixOperation::Local | UnixOperation::Remote => {
                                authority.verify_unix_forward(ctx, &proof)?.into_parts()
                            }
                            UnixOperation::TcpToUnix { .. } | UnixOperation::UnixToTcp { .. } => {
                                authority.verify_mixed_forward(ctx, &proof)?.into_parts()
                            }
                            UnixOperation::Agent(_) => {
                                authority.verify_agent(ctx, &proof)?.into_parts()
                            }
                            UnixOperation::Rex(_) => {
                                authority.verify_rex(ctx, &proof)?.into_parts()
                            }
                        };
                        let confirmation = approved.request.operation_bytes();
                        (Authenticated::Unix(approved), validity, confirmation)
                    }
                };
                self.clock.restrict(validity)?;
                self.check()?;
                self.write(&confirmation).await?;
                Ok(approved)
            }
        }
    }

    pub(super) async fn authorize(
        mut self,
        args: Service,
        credential: Credential,
    ) -> Result<Grant> {
        // Extract plain copyable fields so the borrow of `args` ends before
        // moving its local path fields into the single-use `Grant`.
        enum ApprovedOp {
            Tcp(Effect),
            Unix(UnixOperation),
        }
        let (approved_binding, (client_id, server_id), approved_op) = {
            let approved = match self
                .authenticate(args.request(self.stack.client())?, credential)
                .await
            {
                Ok(approved) => approved,
                Err(error) => {
                    // End setup without sending verifier diagnostics to the peer.
                    self.stream().abort();
                    let _ = self.step().await;
                    return Err(error);
                }
            };
            let op = match &approved {
                Authenticated::Tcp(a) => {
                    ApprovedOp::Tcp(a.request.operation.effect(self.stack.client()))
                }
                Authenticated::Unix(a) => {
                    match a.request.operation.tcp_endpoint(self.stack.client()) {
                        Some(endpoint) => ApprovedOp::Tcp(Effect::Forward(endpoint)),
                        None => ApprovedOp::Unix(a.request.operation),
                    }
                }
            };
            (approved.binding(), approved.ids(), op)
        };
        self.check()?;
        ensure!(
            approved_binding == self.stack.binding,
            "stale service proof"
        );
        let client = self.stack.client();
        let (issued, received) = if client {
            (client_id, server_id)
        } else {
            (server_id, client_id)
        };
        self.enroll(issued, received).await?;
        self.check()?;

        // Use the verified selection. Only the local path is intentionally
        // absent from the signed transcript. No CLI selector reaches dispatch.
        let action = match (
            approved_op,
            args.upload.or(args.download),
            args.unix_local
                .or(args.unix_remote)
                .or(args.agent)
                .or(args.rex)
                .or(args.unix_path),
        ) {
            (ApprovedOp::Tcp(effect), file, None) => match (effect, file) {
                (Effect::Forward(endpoint), None) => Action::Forward(endpoint),
                (Effect::Send(n), Some(path)) => Action::Send(path, n),
                (Effect::Publish(n), Some(path)) => Action::Publish(path, n),
                _ => anyhow::bail!("local selection differs from approved service"),
            },
            (ApprovedOp::Unix(op), None, Some(path)) => {
                let private = matches!(op, UnixOperation::Agent(_) | UnixOperation::Rex(_));
                let endpoint = if op.is_listener(client) {
                    UnixEndpoint::Listen {
                        path,
                        owner_only_dir: private,
                    }
                } else {
                    UnixEndpoint::Connect {
                        path,
                        require_same_uid: private,
                    }
                };
                match op {
                    UnixOperation::Agent(connections) => Action::Agent(endpoint, connections),
                    UnixOperation::Rex(limits) => Action::Rex(endpoint, limits),
                    UnixOperation::Local
                    | UnixOperation::Remote
                    | UnixOperation::TcpToUnix { .. }
                    | UnixOperation::UnixToTcp { .. } => Action::UnixForward(endpoint),
                }
            }
            _ => anyhow::bail!("local selection differs from approved service"),
        };
        Ok(Grant { run: self, action })
    }
}

// The parsed options never carry open files. Freeze the exact local
// role, path and byte count together before starting any file future.
pub(super) enum Action {
    Forward(Endpoint),
    UnixForward(UnixEndpoint),
    Agent(UnixEndpoint, Connections),
    Rex(UnixEndpoint, RexLimits),
    Send(PathBuf, u64),
    Publish(PathBuf, u64),
}

pub(super) struct Grant {
    run: Run,
    action: Action,
}

impl Grant {
    #[cfg(test)]
    pub(super) fn into_run(self) -> Run {
        self.run
    }

    pub(super) async fn execute(self) -> Result<()> {
        let Self { mut run, action } = self;
        run.check()?;
        let listening = |path: &Path| eprintln!("Listening on unix:{}", path.display());
        match action {
            Action::Forward(endpoint) => {
                forward::serve(&mut run, endpoint, |addr| eprintln!("Listening on {addr}")).await
            }
            Action::UnixForward(endpoint) => {
                unix_forward::serve(&mut run, endpoint, Connections::default().into(), listening)
                    .await
            }
            Action::Agent(endpoint, connections) => {
                unix_forward::serve(&mut run, endpoint, connections.into(), listening).await
            }
            Action::Rex(endpoint, limits) => {
                let result =
                    unix_forward::serve(&mut run, endpoint, limits.into(), listening).await;
                eprintln!("Rex access ended. Programs started in Rex keep running on the server.");
                result
            }
            Action::Send(src, size) => transfer::send(&mut run, &src, size)
                .await
                .context("publication unconfirmed. Check destination before retrying"),
            Action::Publish(dst, size) => transfer::receive(&mut run, &dst, size).await,
        }
    }
}
