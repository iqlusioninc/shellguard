//! Authorize a single private TCP service with an existing SSH identity.
//!
//! Both hosts construct the request from local policy. Only the client
//! signs it. The server pins the user CA, while the client authenticates
//! the responder by its WireGuard device pin. Neither a port nor an SSH
//! certificate on its own suffices to open a host socket.

use super::{Authority, CertType, Certificate, CertificateFlags, Encode, Identity, Owner};
use crate::{
    Hash, Id, keys,
    network::{Connections, Endpoint, Permission, Permissions, RexLimits},
};
use anyhow::{Result, ensure};
use std::{
    marker::PhantomData,
    ops::Range,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const NAMESPACE: &str = "shellguard-network@iqlusion.io";

pub use crate::network::Operation;

/// Operator-selected account, service label, and operation. The local
/// path stays with the adapter and never comes from the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceRequest<'a> {
    /// Expected certificate principal or account suffix.
    pub user: &'a str,
    /// Locally agreed service or file label.
    pub name: &'a str,
    /// Locally approved direction, ports, or length.
    pub operation: Operation,
}

impl ServiceRequest<'_> {
    /// Canonical service selection. The tag fixes the parameter width.
    /// The name occupies the rest of the enclosing SSH string.
    pub fn operation_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        match self.operation {
            Operation::Local(listen, target) | Operation::Remote(listen, target) => {
                bytes.push(if matches!(self.operation, Operation::Local(..)) {
                    b'L'
                } else {
                    b'R'
                });
                bytes.extend(listen.to_be_bytes());
                bytes.extend(target.to_be_bytes());
            }
            Operation::Upload(size) | Operation::Download(size) => {
                bytes.push(if matches!(self.operation, Operation::Upload(_)) {
                    b'U'
                } else {
                    b'D'
                });
                bytes.extend(size.to_be_bytes());
            }
        }
        bytes.extend(self.name.as_bytes());
        bytes
    }

    fn check(&self, cert: &Certificate) -> Result<()> {
        ensure!(
            super::valid_account(self.user) && self.user.len() <= 255,
            "invalid network account"
        );
        ensure!(
            !self.name.is_empty() && self.name.len() <= 128,
            "invalid service name"
        );
        ensure!(
            !matches!(
                self.operation,
                Operation::Local(_, 0) | Operation::Remote(_, 0)
            ),
            "missing backend port"
        );
        ensure!(
            cert.cert_type() == CertType::User && cert.critical_options().is_empty(),
            "expected an SSH user certificate without critical options"
        );
        let grants = permissions(cert, self.user)?;
        ensure!(
            grants.allows(self.operation.permission()),
            "certificate does not authorize this service"
        );
        Ok(())
    }
}

fn permissions(cert: &Certificate, user: &str) -> Result<Permissions> {
    let flags = CertificateFlags::read(cert)?;
    let (account, pty) = flags.account_facts(user);
    Ok(Permissions {
        account,
        dedicated: cert.valid_principals() == [format!("shellguard-network:{user}")],
        pty,
        forward: flags.empty.contains("permit-port-forwarding"),
        upload: flags.empty.contains("permit-upload@shellguard.sh"),
        download: flags.empty.contains("permit-download@shellguard.sh"),
    })
}

/// Context for a single proof. Always supply the locally observed
/// binding and construct the request from the approving endpoint.
#[derive(Clone, Copy)]
pub struct ServiceChallenge<'a> {
    /// Initial authenticated WireGuard handshake.
    pub binding: Hash,
    /// Fresh server challenge.
    pub nonce: Hash,
    /// The client's independently generated attachment ID.
    pub client: Id,
    /// The server's independently generated attachment ID.
    pub server: Id,
    /// Exact operation approved on this endpoint.
    pub request: ServiceRequest<'a>,
}

impl ServiceChallenge<'_> {
    fn transcript(&self, certificate: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            self.client != self.server,
            "duplicate service attachment ID"
        );
        // Fixed roles and widths bind both handover directions. RFC 4251
        // strings keep the three variable-length fields unambiguous.
        let mut data = Vec::new();
        data.extend(self.binding);
        data.extend(self.nonce);
        data.extend(self.client);
        data.extend(self.server);
        self.request.user.encode(&mut data)?;
        certificate.encode(&mut data)?;
        self.request.operation_bytes().encode(&mut data)?;
        Ok(data)
    }
}

impl Identity {
    /// Use the usual SSH key and certificate with the network adapter's
    /// bounded, nonblocking descriptor walk for both files.
    pub fn load_network(private_key: &Path, certificate: &Path) -> Result<Self> {
        let key = keys::service_identity(private_key)?;
        Self::with_certificate(key, || {
            Ok(Certificate::from_openssh(
                keys::read_pin(certificate)?.trim(),
            )?)
        })
    }

    /// Return the proof and the interval the client must continue enforcing.
    /// The listener independently checks the issuer and signature.
    pub fn sign_service(&self, ctx: &ServiceChallenge<'_>) -> Result<(Vec<u8>, Range<u64>)> {
        let cert = Certificate::from_bytes(&self.certificate)?;
        ctx.request.check(&cert)?;
        let validity = cert.valid_after()..cert.valid_before();
        ensure!(
            validity.contains(&SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()),
            "certificate outside validity interval"
        );
        Ok((
            self.sign_transcript(NAMESPACE, &ctx.transcript(&self.certificate)?)?,
            validity,
        ))
    }
}

/// Evidence about an exact request. The adapter consumes it when it
/// installs the verified operation and lifetime. It is not a live grant
/// on a socket. Rechecking the same proof can produce fresh evidence.
///
/// ```compile_fail,E0308
/// use shellguard_protocol::auth::service::{DownloadGrant, UploadGrant};
/// fn substitute(grant: UploadGrant<'_>) -> DownloadGrant<'_> { grant }
/// ```
///
/// ```compile_fail,E0382
/// use shellguard_protocol::auth::service::ForwardGrant;
/// fn twice(grant: ForwardGrant<'_>) {
///     let _ = grant.into_parts();
///     let _ = grant.into_parts();
/// }
/// ```
pub struct ServiceGrant<'a, T> {
    context: ServiceChallenge<'a>,
    owner: Owner,
    validity: Range<u64>,
    kind: PhantomData<T>,
}
impl<'a, T> ServiceGrant<'a, T> {
    /// Original request, binding, and attachment IDs.
    pub fn context(&self) -> &ServiceChallenge<'a> {
        &self.context
    }
    /// Fingerprint of the certified user key.
    pub fn subject(&self) -> Owner {
        self.owner
    }
    /// Consume the evidence and keep the authenticated selection with its
    /// deadline. Only the trusted adapter can install the local effect.
    pub fn into_parts(self) -> (ServiceChallenge<'a>, Range<u64>) {
        (self.context, self.validity)
    }
}

/// Marker for a fixed forward.
pub enum Forward {}
/// Marker for a client-to-server copy.
pub enum Upload {}
/// Marker for a server-to-client copy.
pub enum Download {}
/// Authorization for the exact local or reverse forward.
pub type ForwardGrant<'a> = ServiceGrant<'a, Forward>;
/// Authorization for one upload.
pub type UploadGrant<'a> = ServiceGrant<'a, Upload>;
/// Authorization for one download.
pub type DownloadGrant<'a> = ServiceGrant<'a, Download>;

// The return type selects the permission. A verifier cannot silently
// produce an UploadGrant while requesting the forwarding check.
trait Kind {
    const PERMISSION: Permission;
}
impl Kind for Forward {
    const PERMISSION: Permission = Permission::Forward;
}
impl Kind for Upload {
    const PERMISSION: Permission = Permission::Upload;
}
impl Kind for Download {
    const PERMISSION: Permission = Permission::Download;
}

impl Authority {
    /// Verify a forward against the listener's locally approved endpoints.
    pub fn verify_forward<'a>(
        &self,
        ctx: ServiceChallenge<'a>,
        proof: &[u8],
    ) -> Result<ForwardGrant<'a>> {
        self.verify_service(ctx, proof)
    }
    /// Verify a client upload against the agreed name and exact length.
    pub fn verify_upload<'a>(
        &self,
        ctx: ServiceChallenge<'a>,
        proof: &[u8],
    ) -> Result<UploadGrant<'a>> {
        self.verify_service(ctx, proof)
    }
    /// Verify a client download against the agreed name and exact length.
    pub fn verify_download<'a>(
        &self,
        ctx: ServiceChallenge<'a>,
        proof: &[u8],
    ) -> Result<DownloadGrant<'a>> {
        self.verify_service(ctx, proof)
    }
    fn verify_service<'a, T: Kind>(
        &self,
        context: ServiceChallenge<'a>,
        proof: &[u8],
    ) -> Result<ServiceGrant<'a, T>> {
        ensure!(
            context.request.operation.permission() == T::PERMISSION,
            "wrong service verifier"
        );
        let (owner, validity) = self
            .verify_signed(
                proof,
                NAMESPACE,
                |cert| context.request.check(cert),
                |bytes| context.transcript(bytes),
            )
            // Decoder errors may contain attacker-controlled algorithm labels.
            // The one-shot daemon prints the whole error chain to a terminal.
            .map_err(|_| anyhow::anyhow!("invalid network service proof"))?;
        Ok(ServiceGrant {
            context,
            owner,
            validity,
            kind: PhantomData,
        })
    }

    /// Verify a Unix domain socket forward against the listener's local policy.
    pub fn verify_unix_forward<'a>(
        &self,
        ctx: UnixServiceChallenge<'a>,
        proof: &[u8],
    ) -> Result<UnixForwardGrant<'a>> {
        self.verify_unix_service(ctx, proof)
    }

    /// Verify the mixed forward, including both endpoint kinds and the TCP port.
    pub fn verify_mixed_forward<'a>(
        &self,
        ctx: UnixServiceChallenge<'a>,
        proof: &[u8],
    ) -> Result<MixedForwardGrant<'a>> {
        self.verify_unix_service(ctx, proof)
    }

    /// Verify a gated SSH agent forward against the listener's local policy.
    pub fn verify_agent<'a>(
        &self,
        ctx: UnixServiceChallenge<'a>,
        proof: &[u8],
    ) -> Result<AgentGrant<'a>> {
        self.verify_unix_service(ctx, proof)
    }

    /// Verify access to the listener's Rex server, which can start programs.
    pub fn verify_rex<'a>(
        &self,
        ctx: UnixServiceChallenge<'a>,
        proof: &[u8],
    ) -> Result<RexGrant<'a>> {
        self.verify_unix_service(ctx, proof)
    }

    fn verify_unix_service<'a, T: UnixKind>(
        &self,
        context: UnixServiceChallenge<'a>,
        proof: &[u8],
    ) -> Result<UnixServiceGrant<'a, T>> {
        ensure!(
            T::accepts(context.request.operation),
            "wrong unix service verifier"
        );
        let (owner, validity) = self
            .verify_signed(
                proof,
                NAMESPACE,
                |cert| context.request.check(cert),
                |bytes| context.transcript(bytes),
            )
            .map_err(|_| anyhow::anyhow!("invalid unix service proof"))?;
        Ok(UnixServiceGrant {
            context,
            owner,
            validity,
            kind: PhantomData,
        })
    }
}

/// Direction of a Unix domain socket or gated SSH agent forward.
/// Host socket paths are strictly local and never appear on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnixOperation {
    /// Client listens on a local Unix socket; server connects to its own socket.
    Local,
    /// Server listens on a local Unix socket; client connects to its own socket.
    Remote,
    /// One endpoint listens on IPv4 loopback and the other dials a Unix socket.
    TcpToUnix {
        /// Whether the WireGuard initiator is the listener.
        client_listens: bool,
        /// Loopback listener port. Zero selects an ephemeral port.
        port: u16,
    },
    /// One endpoint listens on a Unix socket and the other dials IPv4 loopback.
    UnixToTcp {
        /// Whether the WireGuard initiator is the listener.
        client_listens: bool,
        /// Fixed nonzero loopback backend port.
        port: u16,
    },
    /// Gated SSH agent forward with an agreed lifetime connection limit.
    /// The server listens on an owner-only socket and the client connects
    /// to its locally selected agent socket.
    Agent(Connections),
    /// The client listens on an owner-only socket and the server connects to
    /// its locally selected Rex server. This is equivalent to a shell login.
    Rex(RexLimits),
}

impl UnixOperation {
    /// Return whether `client` (the WireGuard initiator) listens for this operation.
    pub fn is_listener(self, client: bool) -> bool {
        match self {
            Self::Local | Self::Rex(_) => client,
            Self::Remote | Self::Agent(_) => !client,
            Self::TcpToUnix { client_listens, .. } | Self::UnixToTcp { client_listens, .. } => {
                client == client_listens
            }
        }
    }

    /// Narrow the approved forward to its loopback endpoint on this host.
    /// A Unix endpoint takes its path from local policy instead.
    pub fn tcp_endpoint(self, client: bool) -> Option<Endpoint> {
        match self {
            Self::TcpToUnix { port, .. } if self.is_listener(client) => {
                Some(Endpoint::Listen(port))
            }
            Self::UnixToTcp { port, .. } if !self.is_listener(client) => {
                Some(Endpoint::Connect(port))
            }
            _ => None,
        }
    }
}

/// Operator-selected account, label, and Unix/agent operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnixServiceRequest<'a> {
    /// Expected certificate principal or account suffix.
    pub user: &'a str,
    /// Locally agreed service label.
    pub name: &'a str,
    /// Locally approved direction and kind.
    pub operation: UnixOperation,
}

impl UnixServiceRequest<'_> {
    /// Canonical selection bytes with tags disjoint from [`Operation`] (`b'L'`, `b'R'`, `b'U'`, `b'D'`).
    pub fn operation_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(4 + self.name.len());
        match self.operation {
            UnixOperation::Local => bytes.push(b'X'),
            UnixOperation::Remote => bytes.push(b'Y'),
            UnixOperation::TcpToUnix {
                client_listens,
                port,
            } => {
                bytes.push(if client_listens { b'T' } else { b't' });
                bytes.extend(port.to_be_bytes());
            }
            UnixOperation::UnixToTcp {
                client_listens,
                port,
            } => {
                bytes.push(if client_listens { b'S' } else { b's' });
                bytes.extend(port.to_be_bytes());
            }
            // A already dedicates every remaining byte to the service name.
            // Give a nondefault limit its own tag and fixed-width field.
            UnixOperation::Agent(n) if n == Connections::default() => bytes.push(b'A'),
            UnixOperation::Agent(n) => {
                bytes.push(b'B');
                bytes.extend(n.get().to_be_bytes());
            }
            UnixOperation::Rex(limits) => {
                bytes.push(b'M');
                bytes.extend(limits.total().get().to_be_bytes());
                bytes.push(limits.active());
            }
        }
        bytes.extend(self.name.as_bytes());
        bytes
    }

    fn check(&self, cert: &Certificate) -> Result<()> {
        ensure!(
            super::valid_account(self.user) && self.user.len() <= 255,
            "invalid network account"
        );
        ensure!(
            !self.name.is_empty() && self.name.len() <= 128,
            "invalid service name"
        );
        ensure!(
            cert.cert_type() == CertType::User && cert.critical_options().is_empty(),
            "expected an SSH user certificate without critical options"
        );
        let flags = CertificateFlags::read(cert)?;
        let (account, pty) = flags.account_facts(self.user);
        let dedicated = cert.valid_principals() == [format!("shellguard-network:{}", self.user)];
        let unix = flags.empty.contains("permit-unix-forwarding@shellguard.sh");
        let permitted = match self.operation {
            UnixOperation::Local | UnixOperation::Remote => unix,
            UnixOperation::Agent(_) => flags.empty.contains("permit-agent-forwarding"),
            // Rex starts programs as this account. A service-only principal
            // must never reach it, whatever extensions the issuer added.
            UnixOperation::Rex(_) => {
                crate::proof::permits_shell(account, pty)
                    && flags.empty.contains("permit-rex@shellguard.sh")
            }
            UnixOperation::UnixToTcp { port: 0, .. } => false,
            UnixOperation::TcpToUnix { .. } | UnixOperation::UnixToTcp { .. } => {
                unix && flags.empty.contains("permit-port-forwarding")
            }
        };
        ensure!(
            (account || dedicated) && permitted,
            "certificate does not authorize this unix service"
        );
        Ok(())
    }
}

/// Context for one signed Unix domain socket or SSH agent forward proof.
#[derive(Clone, Copy)]
pub struct UnixServiceChallenge<'a> {
    /// Initial authenticated WireGuard handshake.
    pub binding: Hash,
    /// Fresh server challenge.
    pub nonce: Hash,
    /// The client's independently generated attachment ID.
    pub client: Id,
    /// The server's independently generated attachment ID.
    pub server: Id,
    /// Exact operation approved on this endpoint.
    pub request: UnixServiceRequest<'a>,
}

impl UnixServiceChallenge<'_> {
    fn transcript(&self, certificate: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            self.client != self.server,
            "duplicate service attachment ID"
        );
        let mut data = Vec::new();
        data.extend(self.binding);
        data.extend(self.nonce);
        data.extend(self.client);
        data.extend(self.server);
        self.request.user.encode(&mut data)?;
        certificate.encode(&mut data)?;
        self.request.operation_bytes().encode(&mut data)?;
        Ok(data)
    }
}

impl Identity {
    /// Sign a Unix domain socket or gated SSH agent forward request.
    pub fn sign_unix_service(
        &self,
        ctx: &UnixServiceChallenge<'_>,
    ) -> Result<(Vec<u8>, Range<u64>)> {
        let cert = Certificate::from_bytes(&self.certificate)?;
        ctx.request.check(&cert)?;
        let validity = cert.valid_after()..cert.valid_before();
        ensure!(
            validity.contains(&SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()),
            "certificate outside validity interval"
        );
        Ok((
            self.sign_transcript(NAMESPACE, &ctx.transcript(&self.certificate)?)?,
            validity,
        ))
    }
}

/// Typed evidence for an exact Unix, mixed, or gated SSH agent forward.
///
/// ```compile_fail,E0308
/// use shellguard_protocol::auth::service::{MixedForwardGrant, UnixForwardGrant};
/// fn substitute(grant: UnixForwardGrant<'_>) -> MixedForwardGrant<'_> { grant }
/// ```
///
/// ```compile_fail,E0308
/// use shellguard_protocol::auth::service::{AgentGrant, UnixForwardGrant};
/// fn substitute(grant: UnixForwardGrant<'_>) -> AgentGrant<'_> { grant }
/// ```
///
/// ```compile_fail,E0308
/// use shellguard_protocol::auth::service::{RexGrant, UnixForwardGrant};
/// fn substitute(grant: UnixForwardGrant<'_>) -> RexGrant<'_> { grant }
/// ```
///
/// ```compile_fail,E0308
/// use shellguard_protocol::auth::service::{ForwardGrant, UnixForwardGrant};
/// fn substitute(grant: UnixForwardGrant<'_>) -> ForwardGrant<'_> { grant }
/// ```
///
/// ```compile_fail,E0382
/// use shellguard_protocol::auth::service::AgentGrant;
/// fn twice(grant: AgentGrant<'_>) {
///     let _ = grant.into_parts();
///     let _ = grant.into_parts();
/// }
/// ```
pub struct UnixServiceGrant<'a, T> {
    context: UnixServiceChallenge<'a>,
    owner: Owner,
    validity: Range<u64>,
    kind: PhantomData<T>,
}

impl<'a, T> UnixServiceGrant<'a, T> {
    /// Original request, binding, and attachment IDs.
    pub fn context(&self) -> &UnixServiceChallenge<'a> {
        &self.context
    }

    /// Fingerprint of the certified user key.
    pub fn subject(&self) -> Owner {
        self.owner
    }

    /// Consume the evidence and keep the authenticated selection and validity bounds.
    pub fn into_parts(self) -> (UnixServiceChallenge<'a>, Range<u64>) {
        (self.context, self.validity)
    }
}

/// Marker for a Unix domain socket forward.
pub enum UnixForward {}
/// Marker for a forward with one TCP endpoint and one Unix endpoint.
pub enum MixedForward {}
/// Marker for a gated SSH agent forward.
pub enum AgentForward {}
/// Marker for access to a Rex server.
pub enum RexForward {}
/// Evidence for one local or remote Unix domain socket forward.
pub type UnixForwardGrant<'a> = UnixServiceGrant<'a, UnixForward>;
/// Evidence for one mixed forward requiring both forwarding extensions.
pub type MixedForwardGrant<'a> = UnixServiceGrant<'a, MixedForward>;
/// Evidence for one gated SSH agent forward.
pub type AgentGrant<'a> = UnixServiceGrant<'a, AgentForward>;
/// Evidence for one Rex forward.
pub type RexGrant<'a> = UnixServiceGrant<'a, RexForward>;

trait UnixKind {
    fn accepts(operation: UnixOperation) -> bool;
}

impl UnixKind for UnixForward {
    fn accepts(operation: UnixOperation) -> bool {
        matches!(operation, UnixOperation::Local | UnixOperation::Remote)
    }
}

impl UnixKind for MixedForward {
    fn accepts(operation: UnixOperation) -> bool {
        matches!(
            operation,
            UnixOperation::TcpToUnix { .. } | UnixOperation::UnixToTcp { .. }
        )
    }
}

impl UnixKind for AgentForward {
    fn accepts(operation: UnixOperation) -> bool {
        matches!(operation, UnixOperation::Agent(_))
    }
}

impl UnixKind for RexForward {
    fn accepts(operation: UnixOperation) -> bool {
        matches!(operation, UnixOperation::Rex(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        SessionRequest,
        auth::{Algorithm, tests::nest_empty_flag},
    };
    use ssh_key::{HashAlg, PrivateKey, certificate::Builder, private::Ed25519Keypair};

    fn challenge(operation: Operation) -> ServiceChallenge<'static> {
        ServiceChallenge {
            binding: [1; 32],
            nonce: [2; 32],
            client: [3; 16],
            server: [4; 16],
            request: ServiceRequest {
                user: "alice",
                name: "sample",
                operation,
            },
        }
    }

    fn issuer() -> PrivateKey {
        Ed25519Keypair::from_seed(&[5; 32]).into()
    }

    fn issue(name: &str, extensions: &[(&str, &str)]) -> Result<(Identity, Authority)> {
        let ca = issuer();
        let user: PrivateKey = Ed25519Keypair::from_seed(&[6; 32]).into();
        let mut cert = Builder::new([9; 32], user.public_key(), 0, u64::MAX)?;
        cert.valid_principal(name)?;
        for &(extension, value) in extensions {
            cert.extension(extension, value)?;
        }
        Ok((
            Identity::with_certificate(user, || Ok(cert.sign(&ca)?))?,
            Authority(ca.public_key().fingerprint(HashAlg::Sha256)),
        ))
    }

    #[test]
    fn service_proof_errors_do_not_render_untrusted_terminal_controls() -> Result<()> {
        let (id, ca) = issue("alice", &[("permit-upload@shellguard.sh", "")])?;
        let ctx = challenge(Operation::Upload(1));
        let (mut proof, _) = id.sign_service(&ctx)?;
        // Two SSH string lengths precede the certificate algorithm name.
        proof[8] = 0x1b;
        let error = ca
            .verify_upload(ctx, &proof)
            .err()
            .expect("invalid algorithm");
        let report = format!("{error:?}");
        assert!(!report.contains('\x1b'), "unescaped diagnostic {report:?}");
        Ok(())
    }

    #[test]
    fn service_transcript_vector() -> Result<()> {
        let bytes = challenge(Operation::Remote(8080, 3000)).transcript(b"cert")?;
        let mut expected = vec![1; 32];
        expected.extend([2; 32]);
        expected.extend([3; 16]);
        expected.extend([4; 16]);
        expected.extend(b"\0\0\0\x05alice\0\0\0\x04cert\0\0\0\x0bR\x1f\x90\x0b\xb8sample");
        assert_eq!(bytes, expected);
        Ok(())
    }

    #[test]
    fn service_only_cannot_login_or_change_operation() -> Result<()> {
        let (id, ca) = issue(
            "shellguard-network:alice",
            &[("permit-port-forwarding", ""), ("permit-pty", "")],
        )?;
        let ctx = challenge(Operation::Local(0, 3000));
        let (proof, _) = id.sign_service(&ctx)?;
        let grant = ca.verify_forward(ctx, &proof)?;
        assert_eq!(grant.context().request, ctx.request);
        assert_eq!(
            grant.subject(),
            id.key.public_key().fingerprint(HashAlg::Sha256)
        );
        let login = SessionRequest::New(None);
        let shell = id.sign(&ctx.binding, &ctx.nonce, "alice", login)?;
        assert!(
            ca.verify(&ctx.binding, &ctx.nonce, "alice", &shell, login)
                .is_err()
        );
        assert!(ca.verify_upload(ctx, &proof).is_err());
        assert!(ca.verify_download(ctx, &proof).is_err());
        for changed in [
            Operation::Remote(0, 3000),
            Operation::Local(1, 3000),
            Operation::Local(0, 3001),
        ] {
            assert!(ca.verify_forward(challenge(changed), &proof).is_err());
        }
        for index in 0..6 {
            let mut changed = ctx;
            match index {
                0 => changed.client[0] ^= 1,
                1 => changed.server[0] ^= 1,
                2 => changed.nonce[31] ^= 1,
                3 => changed.binding[31] ^= 1,
                4 => changed.request.name = "other",
                _ => changed.request.user = "bob",
            }
            assert!(ca.verify_forward(changed, &proof).is_err());
        }
        Ok(())
    }

    #[test]
    fn an_upload_certificate_does_not_imply_command_access() -> Result<()> {
        let ctx = challenge(Operation::Upload(4));
        let name = "build".parse().unwrap();
        let (command, _) = crate::pipe::Command::encode(name, &["true".into()], 60)?;
        let request = SessionRequest::Exec(command);

        // Keep the signer and upload permission fixed. Even a command
        // without a terminal needs both an account match and permit-pty
        // in ShellGuard. OpenSSH has its own policy for this case.
        for (principal, pty, exec) in [
            ("shellguard-network:alice", false, false),
            ("shellguard-network:alice", true, false),
            ("alice", false, false),
            ("alice", true, true),
        ] {
            let mut extensions = vec![("permit-upload@shellguard.sh", "")];
            if pty {
                extensions.push(("permit-pty", ""));
            }
            let (id, ca) = issue(principal, &extensions)?;
            let (proof, _) = id.sign_service(&ctx)?;
            ca.verify_upload(ctx, &proof)?;
            let proof = id.sign(&ctx.binding, &ctx.nonce, "alice", request)?;
            assert_eq!(
                ca.verify(&ctx.binding, &ctx.nonce, "alice", &proof, request)
                    .is_ok(),
                exec,
                "{principal}, permit-pty={pty}"
            );
        }
        Ok(())
    }

    #[test]
    fn same_identity_independent_grants_and_namespaces() -> Result<()> {
        let (id, ca) = issue(
            "alice",
            &[("permit-pty", ""), ("permit-upload@shellguard.sh", "")],
        )?;
        let ctx = challenge(Operation::Upload(4));
        let (proof, _) = id.sign_service(&ctx)?;
        let login = SessionRequest::New(None);
        let shell = id.sign(&ctx.binding, &ctx.nonce, "alice", login)?;
        let owner = ca.verify(&ctx.binding, &ctx.nonce, "alice", &shell, login)?;
        assert_eq!(ca.verify_upload(ctx, &proof)?.subject(), owner);
        assert!(ca.verify_upload(ctx, &shell).is_err());
        assert!(
            ca.verify_upload(challenge(Operation::Upload(5)), &proof)
                .is_err()
        );
        assert!(
            ca.verify(&ctx.binding, &ctx.nonce, "alice", &proof, login)
                .is_err()
        );
        for op in [Operation::Download(4), Operation::Local(0, 3000)] {
            let ctx = challenge(op);
            assert!(id.sign_service(&ctx).is_err());
            // Exercise the server independently of the client-side policy.
            let signed = id.sign_transcript(NAMESPACE, &ctx.transcript(&id.certificate)?)?;
            assert!(ca.verify_download(ctx, &signed).is_err());
            assert!(ca.verify_forward(ctx, &signed).is_err());
        }
        Ok(())
    }

    #[test]
    fn each_verifier_accepts_only_its_own_signed_operation() -> Result<()> {
        let (id, ca) = issue(
            "alice",
            &[
                ("permit-port-forwarding", ""),
                ("permit-upload@shellguard.sh", ""),
                ("permit-download@shellguard.sh", ""),
            ],
        )?;
        // The credential permits all three. Only the chosen operation
        // distinguishes these proofs, including copies of the same size.
        for op in [
            Operation::Local(80, 81),
            Operation::Remote(80, 81),
            Operation::Upload(80),
            Operation::Download(80),
        ] {
            let ctx = challenge(op);
            let (proof, _) = id.sign_service(&ctx)?;
            assert_eq!(
                ca.verify_forward(ctx, &proof).is_ok(),
                matches!(op, Operation::Local(..) | Operation::Remote(..))
            );
            assert_eq!(
                ca.verify_upload(ctx, &proof).is_ok(),
                matches!(op, Operation::Upload(_))
            );
            assert_eq!(
                ca.verify_download(ctx, &proof).is_ok(),
                matches!(op, Operation::Download(_))
            );
            if matches!(op, Operation::Upload(_)) {
                assert!(
                    ca.verify_download(challenge(Operation::Download(80)), &proof)
                        .is_err()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn require_matching_empty_extension_and_pinned_issuer() -> Result<()> {
        let ctx = challenge(Operation::Download(4));
        for (principal, ext, value) in [
            ("alice", "permit-pty", ""),
            ("alice", "permit-port-forwarding", ""),
            ("alice", "permit-download@shellguard.sh", "yes"),
            (
                "shellguard-status:alice",
                "permit-download@shellguard.sh",
                "",
            ),
            (
                "shellguard-observe:alice",
                "permit-download@shellguard.sh",
                "",
            ),
        ] {
            let (id, ca) = issue(principal, &[(ext, value)])?;
            let proof = id.sign_transcript(NAMESPACE, &ctx.transcript(&id.certificate)?)?;
            assert!(ca.verify_download(ctx, &proof).is_err());
        }
        let (id, ca) = issue("alice", &[("permit-download@shellguard.sh", "")])?;
        let (mut proof, _) = id.sign_service(&ctx)?;
        ca.verify_download(ctx, &proof)?;
        let untrusted = Authority(id.key.public_key().fingerprint(HashAlg::Sha256));
        assert!(untrusted.verify_download(ctx, &proof).is_err());
        proof.push(0);
        assert!(ca.verify_download(ctx, &proof).is_err());
        Ok(())
    }

    #[test]
    fn large_composite_service_proof_uses_existing_identity_files() -> Result<()> {
        use ssh_key::LineEnding;
        let tmp = crate::keys::tests::Scratch::new()?;
        let mut rng = rand::rng();
        let key = PrivateKey::random(&mut rng, Algorithm::MlDsa87P384)?;
        let ca = PrivateKey::random(&mut rng, Algorithm::MlDsa87P384)?;
        let mut cert = Builder::new_with_random_nonce(&mut rng, key.public_key(), 0, u64::MAX)?;
        cert.valid_principal("alice")?
            .extension("permit-download@shellguard.sh", "")?;
        let private = tmp.0.join("id");
        let public = tmp.0.join("id-cert.pub");
        key.write_openssh_file(&private, LineEnding::LF)?;
        cert.sign(&ca)?.write_file(&public)?;
        let id = Identity::load_network(&private, &public)?;
        let ctx = challenge(Operation::Download(1));
        let (proof, _) = id.sign_service(&ctx)?;
        assert!(proof.len() > crate::MAX_PAYLOAD);
        Authority(ca.public_key().fingerprint(HashAlg::Sha256)).verify_download(ctx, &proof)?;
        Ok(())
    }

    fn unix_challenge(operation: UnixOperation) -> UnixServiceChallenge<'static> {
        UnixServiceChallenge {
            binding: [1; 32],
            nonce: [2; 32],
            client: [3; 16],
            server: [4; 16],
            request: UnixServiceRequest {
                user: "alice",
                name: "sock",
                operation,
            },
        }
    }

    fn agent(count: u16) -> UnixOperation {
        UnixOperation::Agent(Connections::new(count).unwrap())
    }

    #[test]
    fn nested_empty_strings_cannot_grant_service_permissions() -> Result<()> {
        let tcp = "permit-port-forwarding";
        let unix = "permit-unix-forwarding@shellguard.sh";
        let ssh_agent = "permit-agent-forwarding";
        let upload = "permit-upload@shellguard.sh";
        let download = "permit-download@shellguard.sh";
        let flags = [tcp, unix, ssh_agent, upload, download];
        for nested in flags {
            let (mut id, ca) = issue("shellguard-network:alice", &flags.map(|flag| (flag, "")))?;
            nest_empty_flag(&mut id, &issuer(), nested)?;
            // Bypass the client's policy when producing each proof so the
            // server must check the signed payload independently.
            for (op, required) in [
                (Operation::Local(0, 3000), tcp),
                (Operation::Upload(4), upload),
                (Operation::Download(4), download),
            ] {
                let ctx = challenge(op);
                assert_eq!(id.sign_service(&ctx).is_ok(), nested != required);
                let proof = id.sign_transcript(NAMESPACE, &ctx.transcript(&id.certificate)?)?;
                let accepted = match op {
                    Operation::Local(..) | Operation::Remote(..) => {
                        ca.verify_forward(ctx, &proof).is_ok()
                    }
                    Operation::Upload(_) => ca.verify_upload(ctx, &proof).is_ok(),
                    Operation::Download(_) => ca.verify_download(ctx, &proof).is_ok(),
                };
                assert_eq!(accepted, nested != required, "{nested}, {op:?}");
            }
            let mixed = UnixOperation::TcpToUnix {
                client_listens: true,
                port: 0,
            };
            for (op, expected) in [
                (UnixOperation::Local, nested != unix),
                (agent(8), nested != ssh_agent),
                (mixed, nested != tcp && nested != unix),
            ] {
                let ctx = unix_challenge(op);
                assert_eq!(id.sign_unix_service(&ctx).is_ok(), expected);
                let proof = id.sign_transcript(NAMESPACE, &ctx.transcript(&id.certificate)?)?;
                let accepted = match op {
                    UnixOperation::Local | UnixOperation::Remote => {
                        ca.verify_unix_forward(ctx, &proof).is_ok()
                    }
                    UnixOperation::Agent(_) => ca.verify_agent(ctx, &proof).is_ok(),
                    UnixOperation::TcpToUnix { .. } | UnixOperation::UnixToTcp { .. } => {
                        ca.verify_mixed_forward(ctx, &proof).is_ok()
                    }
                    UnixOperation::Rex(_) => ca.verify_rex(ctx, &proof).is_ok(),
                };
                assert_eq!(accepted, expected, "{nested}, {op:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn unix_and_agent_transcript_vectors_and_roles() -> Result<()> {
        for (op, selection) in [
            (UnixOperation::Local, &b"\0\0\0\x05Xsock"[..]),
            (UnixOperation::Remote, b"\0\0\0\x05Ysock"),
            (agent(8), b"\0\0\0\x05Asock"),
            (agent(1), b"\0\0\0\x07B\0\x01sock"),
            (agent(16), b"\0\0\0\x07B\0\x10sock"),
            (agent(256), b"\0\0\0\x07B\x01\0sock"),
            (rex(1, 1), b"\0\0\0\x08M\0\x01\x01sock"),
            (rex(256, 16), b"\0\0\0\x08M\x01\0\x10sock"),
            (rex(1024, 32), b"\0\0\0\x08M\x04\0\x20sock"),
            (rex(1024, 64), b"\0\0\0\x08M\x04\0\x40sock"),
        ] {
            let bytes = unix_challenge(op).transcript(b"cert")?;
            let mut expected = vec![1; 32];
            expected.extend([2; 32]);
            expected.extend([3; 16]);
            expected.extend([4; 16]);
            expected.extend(b"\0\0\0\x05alice\0\0\0\x04cert");
            expected.extend(selection);
            assert_eq!(bytes, expected);
            let client = matches!(op, UnixOperation::Local | UnixOperation::Rex(_));
            assert_eq!(op.is_listener(true), client);
            assert_eq!(op.is_listener(false), !client);
        }
        Ok(())
    }

    #[test]
    fn mixed_transcript_binds_roles_port_and_service() -> Result<()> {
        use crate::network::Endpoint::{Connect, Listen};
        use UnixOperation::{TcpToUnix, UnixToTcp};

        let (id, ca) = issue(
            "shellguard-network:alice",
            &[
                ("permit-port-forwarding", ""),
                ("permit-unix-forwarding@shellguard.sh", ""),
            ],
        )?;
        let variants = [
            (
                TcpToUnix {
                    client_listens: true,
                    port: 8080,
                },
                b'T',
                true,
                Some(Listen(8080)),
                None,
            ),
            (
                TcpToUnix {
                    client_listens: false,
                    port: 8080,
                },
                b't',
                false,
                None,
                Some(Listen(8080)),
            ),
            (
                UnixToTcp {
                    client_listens: true,
                    port: 8080,
                },
                b'S',
                true,
                None,
                Some(Connect(8080)),
            ),
            (
                UnixToTcp {
                    client_listens: false,
                    port: 8080,
                },
                b's',
                false,
                Some(Connect(8080)),
                None,
            ),
        ];
        for (op, tag, local, client, server) in variants {
            assert_eq!(op.is_listener(true), local);
            assert_eq!(op.is_listener(false), !local);
            assert_eq!(op.tcp_endpoint(true), client);
            assert_eq!(op.tcp_endpoint(false), server);
            let ctx = unix_challenge(op);
            let mut expected = vec![1; 32];
            expected.extend([2; 32]);
            expected.extend([3; 16]);
            expected.extend([4; 16]);
            expected.extend(b"\0\0\0\x05alice\0\0\0\x04cert\0\0\0\x07");
            expected.push(tag);
            expected.extend(b"\x1f\x90sock");
            assert_eq!(ctx.transcript(b"cert")?, expected);
            let (proof, _) = id.sign_unix_service(&ctx)?;
            let grant = ca.verify_mixed_forward(ctx, &proof)?;
            assert_eq!(grant.context().request, ctx.request);
            assert!(ca.verify_unix_forward(ctx, &proof).is_err());
            assert!(ca.verify_agent(ctx, &proof).is_err());
            for (other, ..) in variants {
                if op != other {
                    assert!(
                        ca.verify_mixed_forward(unix_challenge(other), &proof)
                            .is_err()
                    );
                }
            }
            let mut changed = ctx;
            changed.request.name = "other";
            assert!(ca.verify_mixed_forward(changed, &proof).is_err());
            let mut changed = ctx;
            match &mut changed.request.operation {
                TcpToUnix { port, .. } | UnixToTcp { port, .. } => *port += 1,
                _ => unreachable!(),
            }
            assert!(ca.verify_mixed_forward(changed, &proof).is_err());
        }
        let local = unix_challenge(UnixOperation::Local);
        let (proof, _) = id.sign_unix_service(&local)?;
        assert!(ca.verify_mixed_forward(local, &proof).is_err());
        assert!(id.sign_unix_service(&unix_challenge(agent(8))).is_err());
        Ok(())
    }

    #[test]
    fn mixed_requires_both_empty_extensions_on_signer_and_verifier() -> Result<()> {
        use UnixOperation::{TcpToUnix, UnixToTcp};
        let tcp = "permit-port-forwarding";
        let unix = "permit-unix-forwarding@shellguard.sh";
        for extensions in [
            &[(tcp, "")][..],
            &[(unix, "")],
            &[(tcp, "invalid"), (unix, "")],
            &[(tcp, ""), (unix, "invalid")],
            &[("permit-agent-forwarding", ""), ("permit-pty", "")],
            &[(tcp, ""), (unix, "")],
        ] {
            let (id, ca) = issue("alice", extensions)?;
            for op in [
                TcpToUnix {
                    client_listens: true,
                    port: 0,
                },
                UnixToTcp {
                    client_listens: false,
                    port: 3000,
                },
                UnixToTcp {
                    client_listens: true,
                    port: 0,
                },
            ] {
                let expected = extensions == [(tcp, ""), (unix, "")]
                    && !matches!(op, UnixToTcp { port: 0, .. });
                let ctx = unix_challenge(op);
                assert_eq!(id.sign_unix_service(&ctx).is_ok(), expected);
                // Bypass client policy and test the CA check independently.
                let signed = id.sign_transcript(NAMESPACE, &ctx.transcript(&id.certificate)?)?;
                assert_eq!(ca.verify_mixed_forward(ctx, &signed).is_ok(), expected);
            }
        }
        Ok(())
    }

    #[test]
    fn agent_proof_binds_the_lifetime_connection_limit() -> Result<()> {
        let (id, ca) = issue(
            "shellguard-network:alice",
            &[("permit-agent-forwarding", "")],
        )?;
        for signed in [8, 16] {
            let (proof, _) = id.sign_unix_service(&unix_challenge(agent(signed)))?;
            for selected in [8, 16, 17] {
                let result = ca.verify_agent(unix_challenge(agent(selected)), &proof);
                assert_eq!(result.is_ok(), selected == signed);
            }
            // A legacy name can start with the same bytes as a limit.
            let mut legacy = unix_challenge(agent(8));
            legacy.request.name = "\0\x10sock";
            assert!(ca.verify_agent(legacy, &proof).is_err());
        }
        Ok(())
    }

    fn rex(total: u16, active: u8) -> UnixOperation {
        UnixOperation::Rex(RexLimits::new(total, active).unwrap())
    }

    #[test]
    fn rex_needs_a_login_certificate_and_its_own_extension() -> Result<()> {
        const REX: (&str, &str) = ("permit-rex@shellguard.sh", "");
        const PTY: (&str, &str) = ("permit-pty", "");
        let others = [
            ("permit-unix-forwarding@shellguard.sh", ""),
            ("permit-agent-forwarding", ""),
            ("permit-port-forwarding", ""),
            ("permit-upload@shellguard.sh", ""),
            ("permit-download@shellguard.sh", ""),
        ];
        let ctx = unix_challenge(rex(1024, 32));
        for principal in ["alice", "shellguard-network:alice", "bob"] {
            for mask in 0..8 {
                let mut extensions = Vec::new();
                if mask & 1 != 0 {
                    extensions.push(REX);
                }
                if mask & 2 != 0 {
                    extensions.push(PTY);
                }
                if mask & 4 != 0 {
                    extensions.extend(others);
                }
                let allowed = principal == "alice" && mask & 3 == 3;
                let (id, ca) = issue(principal, &extensions)?;
                assert_eq!(id.sign_unix_service(&ctx).is_ok(), allowed);
                // The server must refuse even if the client skips its check.
                let raw = id.sign_transcript(NAMESPACE, &ctx.transcript(&id.certificate)?)?;
                assert_eq!(
                    ca.verify_rex(ctx, &raw).is_ok(),
                    allowed,
                    "{principal} {mask}"
                );
            }
        }
        let (id, ca) = issue("alice", &[("permit-rex@shellguard.sh", "x"), PTY])?;
        let raw = id.sign_transcript(NAMESPACE, &ctx.transcript(&id.certificate)?)?;
        assert!(ca.verify_rex(ctx, &raw).is_err(), "nonempty extension");
        Ok(())
    }

    #[test]
    fn rex_proof_binds_both_limits_and_no_other_service() -> Result<()> {
        let (id, ca) = issue(
            "alice",
            &[("permit-rex@shellguard.sh", ""), ("permit-pty", "")],
        )?;
        let ctx = unix_challenge(rex(1024, 32));
        let (proof, _) = id.sign_unix_service(&ctx)?;
        assert_eq!(
            ca.verify_rex(ctx, &proof)?.context().request.operation,
            rex(1024, 32)
        );
        for other in [rex(1023, 32), rex(1024, 31), rex(1024, 64)] {
            assert!(ca.verify_rex(unix_challenge(other), &proof).is_err());
        }
        assert!(ca.verify_agent(ctx, &proof).is_err());
        assert!(ca.verify_unix_forward(ctx, &proof).is_err());
        assert!(ca.verify_mixed_forward(ctx, &proof).is_err());
        // Rex permission opens no ordinary forward.
        for op in [UnixOperation::Local, UnixOperation::Remote, agent(8)] {
            assert!(id.sign_unix_service(&unix_challenge(op)).is_err());
        }
        Ok(())
    }

    #[test]
    fn unix_and_agent_grants_are_strictly_isolated() -> Result<()> {
        // TCP forwarding, upload, download, and PTY never authorize Unix or agent forwarding.
        let (tcp_only, tcp_ca) = issue(
            "shellguard-network:alice",
            &[
                ("permit-port-forwarding", ""),
                ("permit-upload@shellguard.sh", ""),
                ("permit-download@shellguard.sh", ""),
                ("permit-pty", ""),
            ],
        )?;
        for op in [
            UnixOperation::Local,
            UnixOperation::Remote,
            agent(8),
            agent(16),
        ] {
            let ctx = unix_challenge(op);
            assert!(tcp_only.sign_unix_service(&ctx).is_err());
            let raw =
                tcp_only.sign_transcript(NAMESPACE, &ctx.transcript(&tcp_only.certificate)?)?;
            assert!(tcp_ca.verify_unix_forward(ctx, &raw).is_err());
            assert!(tcp_ca.verify_agent(ctx, &raw).is_err());
        }

        // Unix forwarding authorizes Local/Remote only — never Agent.
        let (unix_id, unix_ca) = issue(
            "shellguard-network:alice",
            &[("permit-unix-forwarding@shellguard.sh", "")],
        )?;
        let (local_proof, _) = unix_id.sign_unix_service(&unix_challenge(UnixOperation::Local))?;
        assert!(
            unix_ca
                .verify_unix_forward(unix_challenge(UnixOperation::Local), &local_proof)
                .is_ok()
        );
        assert!(
            unix_ca
                .verify_unix_forward(unix_challenge(UnixOperation::Remote), &local_proof)
                .is_err()
        );
        assert!(
            unix_ca
                .verify_agent(unix_challenge(UnixOperation::Local), &local_proof)
                .is_err()
        );

        // Agent forwarding authorizes Agent only — never Unix Local/Remote or login.
        let (agent_id, agent_ca) = issue(
            "shellguard-network:alice",
            &[("permit-agent-forwarding", "")],
        )?;
        for count in [8, 16] {
            let ctx = unix_challenge(agent(count));
            assert!(unix_id.sign_unix_service(&ctx).is_err());
            let (agent_proof, _) = agent_id.sign_unix_service(&ctx)?;
            let grant = agent_ca.verify_agent(ctx, &agent_proof)?;
            assert_eq!(grant.context().request.operation, agent(count));
            assert!(agent_ca.verify_unix_forward(ctx, &agent_proof).is_err());
        }
        assert!(
            agent_id
                .sign_unix_service(&unix_challenge(UnixOperation::Local))
                .is_err()
        );
        let login = SessionRequest::New(None);
        let shell = agent_id.sign(&[1; 32], &[2; 32], "alice", login)?;
        assert!(
            agent_ca
                .verify(&[1; 32], &[2; 32], "alice", &shell, login)
                .is_err()
        );
        Ok(())
    }
}
