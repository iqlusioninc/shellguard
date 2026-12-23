//! Authorize a single private TCP service with an existing SSH identity.
//!
//! Both hosts construct the request from local policy. Only the client
//! signs it. The server pins the user CA, while the client authenticates
//! the responder by its WireGuard device pin. Neither a port nor an SSH
//! certificate on its own suffices to open a host socket.

use super::{Authority, CertType, Certificate, Encode, Identity, Owner};
use crate::{
    Hash, Id, keys,
    network::{Permission, Permissions},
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
        let grants = permissions(cert, self.user);
        ensure!(
            grants.allows(self.operation.permission()),
            "certificate does not authorize this service"
        );
        Ok(())
    }
}

fn permissions(cert: &Certificate, user: &str) -> Permissions {
    let empty = |key: &str| cert.extensions().get(key).is_some_and(String::is_empty);
    let (account, pty) = super::account_facts(cert, user);
    Permissions {
        account,
        dedicated: cert.valid_principals() == [format!("shellguard-network:{user}")],
        pty,
        forward: empty("permit-port-forwarding"),
        upload: empty("permit-upload@shellguard.sh"),
        download: empty("permit-download@shellguard.sh"),
    }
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SessionRequest, auth::Algorithm};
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

    fn issue(name: &str, extensions: &[(&str, &str)]) -> Result<(Identity, Authority)> {
        let ca: PrivateKey = Ed25519Keypair::from_seed(&[5; 32]).into();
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
}
