//! The trusted bridge between credential evidence and one local effect.
//! Only this module can combine a live run, an approved endpoint, and
//! the local file chosen before the signed exchange.
use super::{Credential, Operation, Run, Service, ServiceRequest, State, forward, keys, transfer};
use anyhow::{Context, Result, ensure};
use shellguard_protocol::{auth::service::ServiceChallenge, network::Effect, proof::MAX_PROOF};
use std::path::PathBuf;

impl Run {
    fn authenticate<'a>(
        &mut self,
        request: ServiceRequest<'a>,
        credential: Credential,
    ) -> Result<ServiceChallenge<'a>> {
        self.check()?;
        let binding = self.stack.binding;
        let issued = keys::random()?;
        // A SYN may already be queued behind the ping that completed
        // setup. Drain that edge before waiting for a fresh notification.
        loop {
            self.step()?;
            if self.stream().may_send() {
                break;
            }
            ensure!(self.stream().state() != State::Closed, "setup refused");
            self.wait(None)?;
        }

        // The responder's device pin authenticates the challenge. Both
        // hosts independently select the account and operation. A single
        // subject signature covers the two IDs in fixed client/server order.
        match credential {
            Credential::Client(identity) => {
                ensure!(self.stack.client(), "wrong service role");
                let mut nonce = [0; 32];
                let mut server = [0; 16];
                self.read(&mut nonce)?;
                self.read(&mut server)?;
                let ctx = ServiceChallenge {
                    binding,
                    nonce,
                    client: issued,
                    server,
                    request,
                };
                let (proof, validity) = identity.sign_service(&ctx)?;
                drop(identity);
                self.clock.restrict(validity)?;
                self.write(&issued)?;
                self.write(&u32::try_from(proof.len())?.to_be_bytes())?;
                self.write(&proof)?;
                // The server returns its own selection only after verifying
                // the proof. An early Welcome cannot bypass this decision.
                let expected = request.operation_bytes();
                let mut accepted = vec![0; expected.len()];
                self.read(&mut accepted)?;
                ensure!(accepted == expected, "service confirmation mismatch");
                Ok(ctx)
            }
            Credential::Server(authority) => {
                ensure!(!self.stack.client(), "wrong service role");
                let nonce = keys::random()?;
                self.write(&nonce)?;
                self.write(&issued)?;
                let mut client = [0; 16];
                self.read(&mut client)?;
                let mut len = [0; 4];
                self.read(&mut len)?;
                let len = usize::try_from(u32::from_be_bytes(len))?;
                ensure!(
                    (1..=MAX_PROOF).contains(&len),
                    "invalid certificate proof size"
                );
                let mut proof = vec![0; len];
                self.read(&mut proof)?;
                let ctx = ServiceChallenge {
                    binding,
                    nonce,
                    client,
                    server: issued,
                    request,
                };
                let (approved, validity) = match request.operation {
                    Operation::Local(..) | Operation::Remote(..) => {
                        authority.verify_forward(ctx, &proof)?.into_parts()
                    }
                    Operation::Upload(_) => authority.verify_upload(ctx, &proof)?.into_parts(),
                    Operation::Download(_) => authority.verify_download(ctx, &proof)?.into_parts(),
                };
                self.clock.restrict(validity)?;
                self.check()?;
                self.write(&approved.request.operation_bytes())?;
                Ok(approved)
            }
        }
    }

    pub(super) fn authorize(mut self, args: Service, credential: Credential) -> Result<Grant> {
        let approved = match self.authenticate(args.request()?, credential) {
            Ok(approved) => approved,
            Err(error) => {
                // End setup without sending verifier diagnostics to the peer.
                self.stream().abort();
                let _ = self.step();
                return Err(error);
            }
        };
        self.check()?;
        ensure!(
            approved.binding == self.stack.binding,
            "stale service proof"
        );
        let client = self.stack.client();
        let (issued, received) = if client {
            (approved.client, approved.server)
        } else {
            (approved.server, approved.client)
        };
        self.enroll(issued, received)?;
        self.check()?;

        // Use the verified selection. Only the local path is intentionally
        // absent from the signed transcript. No CLI selector reaches dispatch.
        let effect = approved.request.operation.effect(client);
        let path = args.upload.or(args.download);
        Ok(Grant {
            run: self,
            effect,
            path,
        })
    }
}

pub(super) struct Grant {
    run: Run,
    effect: Effect,
    path: Option<PathBuf>,
}

impl Grant {
    #[cfg(test)]
    pub(super) fn into_run(self) -> Run {
        self.run
    }

    pub(super) fn execute(self) -> Result<()> {
        let Self {
            mut run,
            effect,
            path,
        } = self;
        run.check()?;
        match effect {
            Effect::Forward(endpoint) => {
                forward::serve(&mut run, endpoint, |addr| eprintln!("Listening on {addr}"))
            }
            Effect::Send(size) => {
                let src = path.context("missing source")?;
                transfer::send(&mut run, &src, size)
                    .context("publication unconfirmed. Check destination before retrying")
            }
            Effect::Publish(size) => {
                let dst = path.context("missing destination")?;
                transfer::receive(&mut run, &dst, size)
            }
        }
    }
}
