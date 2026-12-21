//! Authenticate an interactive login inside an already paired WireGuard tunnel.
//!
//! Both peers take the final Noise hash from the batch carrying the challenge
//! (Noise Protocol Framework, section 11.2). An attempt, its proof, and its
//! reply stay on that binding. A rekey during login requires a fresh attempt.
//! A certificate authorizes the subject key. An SSHSIG proves possession of it.
//! After verifying an interactive login, the server supplies a fresh handover
//! secret in the Welcome on that same binding.

use crate::{
    SessionRequest,
    jobs::{JobRef, Request},
    proof::{MAX_PROOF, NAMESPACE, message},
};

use std::{
    fs::File,
    ops::Range,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
pub use ssh_key::Algorithm;
use ssh_key::{
    Certificate, EcdsaCurve, Fingerprint, HashAlg, PrivateKey, PublicKey, SshSig,
    certificate::CertType,
    encoding::{Decode, Decoder, Encode},
};

/// Reissued certificates for the same subject key can resume its shells.
pub type Owner = Fingerprint;

/// Check whether ShellGuard accepts the algorithm for a login key or its issuer.
pub fn supported(algorithm: &Algorithm) -> Result<()> {
    // The CA and subject can be migrated independently. Never extract a classical
    // component from a composite or use it to retry a failed verification.
    match algorithm {
        Algorithm::Ed25519
        | Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        }
        | Algorithm::MlDsa44
        | Algorithm::MlDsa65
        | Algorithm::MlDsa87
        | Algorithm::MlDsa44Ed25519
        | Algorithm::MlDsa87P384 => Ok(()),
        _ => anyhow::bail!("unsupported SSH key algorithm: {algorithm}"),
    }
}

fn warn_classical(role: &str, algorithm: &Algorithm) {
    if matches!(algorithm, Algorithm::Ed25519 | Algorithm::Ecdsa { .. }) {
        eprintln!("sg: warning: {role} ({algorithm}) is not post-quantum secure");
    }
}

/// The client's OpenSSH signing key and binary user certificate.
pub struct Identity {
    key: PrivateKey,
    certificate: Vec<u8>,
}

impl Identity {
    /// Load a file-based identity without prompting inside the terminal session.
    pub fn load(private_key: &Path, certificate: &Path) -> Result<Self> {
        let mut file = File::open(private_key).context("open SSH private key")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                file.metadata()?.permissions().mode() & 0o077 == 0,
                "SSH private key must have owner-only permissions"
            );
        }
        let key = PrivateKey::read_openssh(&mut file).context("read OpenSSH private key")?;
        ensure!(
            !key.is_encrypted(),
            "expected an unencrypted SSH private key"
        );
        supported(&key.algorithm())?;
        let cert = Certificate::read_file(certificate).context("read OpenSSH user certificate")?;
        supported(&cert.signature_key().algorithm())?;
        ensure!(
            cert.public_key() == key.public_key().key_data(),
            "SSH certificate does not match identity key"
        );
        warn_classical("user key", &key.algorithm());
        warn_classical("certificate issuer", &cert.signature_key().algorithm());
        Ok(Self {
            key,
            certificate: cert.to_bytes()?,
        })
    }

    /// Encode one SSH string containing the certificate followed by binary SSHSIG.
    pub fn sign(
        &self,
        binding: &[u8; 32],
        challenge: &[u8; 32],
        user: &str,
        request: SessionRequest,
    ) -> Result<Vec<u8>> {
        let data = message(binding, challenge, user, &self.certificate, request)?;
        let signature = self.key.sign(NAMESPACE, HashAlg::Sha512, &data)?;
        let mut proof = self.certificate.encode_vec()?;
        signature.encode(&mut proof)?;
        ensure!(
            proof.len() <= MAX_PROOF,
            "certificate proof exceeds {MAX_PROOF} bytes"
        );
        Ok(proof)
    }
}

/// The server's pinned OpenSSH user CA.
#[derive(Clone)]
pub struct Authority(Fingerprint);

impl Authority {
    pub fn load(ca_pubkey: &Path) -> Result<Self> {
        let ca = PublicKey::from_openssh(&crate::keys::read_pin(ca_pubkey)?)
            .context("read SSH user CA public key")?;
        supported(&ca.algorithm())?;
        warn_classical("trusted user CA", &ca.algorithm());
        Ok(Self(ca.fingerprint(HashAlg::Sha256)))
    }

    /// Authorize the locally selected account and verify the signed challenge.
    pub fn verify(
        &self,
        binding: &[u8; 32],
        challenge: &[u8; 32],
        user: &str,
        proof: &[u8],
        request: SessionRequest,
    ) -> Result<Owner> {
        self.verify_with_validity(binding, challenge, user, proof, request)
            .map(|(owner, _)| owner)
    }

    /// Verify the full proof and retain the certificate's half-open interval
    /// in Unix seconds. A deferred caller must recheck it at admission.
    pub fn verify_with_validity(
        &self,
        binding: &[u8; 32],
        challenge: &[u8; 32],
        user: &str,
        proof: &[u8],
        request: SessionRequest,
    ) -> Result<(Owner, Range<u64>)> {
        ensure!(
            !matches!(request, SessionRequest::Jobs(Request::Status(_))),
            "status requires a separate reader grant"
        );
        self.verify_proof(binding, challenge, user, proof, request)
    }

    /// Verify only a signed Status request. The returned subject still needs
    /// an independent, live reader grant on this exact job. Never admit it
    /// as an account login or use it to select an owner.
    pub fn verify_status(
        &self,
        binding: &[u8; 32],
        challenge: &[u8; 32],
        user: &str,
        proof: &[u8],
        job: JobRef,
    ) -> Result<(Fingerprint, Range<u64>)> {
        self.verify_proof(
            binding,
            challenge,
            user,
            proof,
            SessionRequest::Jobs(Request::Status(job)),
        )
    }

    fn verify_proof(
        &self,
        binding: &[u8; 32],
        challenge: &[u8; 32],
        user: &str,
        proof: &[u8],
        request: SessionRequest,
    ) -> Result<(Fingerprint, Range<u64>)> {
        ensure!(proof.len() <= MAX_PROOF, "oversized login proof");
        let mut reader = Decoder::from_bytes(proof)?;
        let certificate = Vec::<u8>::decode(&mut reader)?;

        // ssh-key 0.7.1 checks the certificate signature before the CA pin.
        // Reject ineligible issuers and grants before doing either signature
        // verification. These fields are still untrusted and may only deny.
        let cert = Certificate::from_bytes(&certificate)?;
        supported(&cert.algorithm())?;
        supported(&cert.signature_key().algorithm())?;
        ensure!(
            cert.signature_key().fingerprint(HashAlg::Sha256) == self.0,
            "untrusted SSH certificate issuer"
        );
        ensure!(
            cert.cert_type() == CertType::User,
            "expected a user certificate"
        );
        ensure!(
            cert.critical_options().is_empty(),
            "unsupported critical option"
        );
        ensure!(!user.is_empty(), "missing account");
        if matches!(request, SessionRequest::Jobs(Request::Status(_))) {
            ensure!(
                cert.valid_principals() == [format!("shellguard-status:{user}")]
                    && cert.extensions().is_empty(),
                "expected a dedicated status certificate"
            );
        } else {
            ensure!(
                cert.valid_principals().iter().any(|name| name == user),
                "certificate does not name the requested account"
            );
            ensure!(
                cert.extensions()
                    .get("permit-pty")
                    .is_some_and(String::is_empty),
                "certificate does not permit a PTY"
            );
        }
        let validity = cert.valid_after()..cert.valid_before();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        ensure!(
            validity.contains(&now),
            "SSH certificate outside its validity interval"
        );

        let signature = SshSig::decode(&mut reader)?;
        reader.finish(())?;
        ensure!(
            signature.namespace() == NAMESPACE
                && signature.hash_alg() == HashAlg::Sha512
                && signature.version() == SshSig::VERSION,
            "unexpected login signature parameters"
        );
        ensure!(
            cert.signature().algorithm() == cert.signature_key().algorithm()
                && signature.algorithm() == cert.algorithm()
                && signature.public_key() == cert.public_key(),
            "SSH signature and key algorithms must match"
        );
        // Keep full library validation, including its own check of the
        // pinned issuer and the same half-open validity interval.
        cert.validate_at(now, [&self.0])
            .context("invalid SSH certificate")?;

        // Verify with the certified key so the SSHSIG wrapper cannot select a signer.
        let data = message(binding, challenge, user, &certificate, request)?;
        let subject = PublicKey::new(cert.public_key().clone(), "");
        subject
            .verify(NAMESPACE, &data, &signature)
            .context("invalid ShellGuard login signature")?;
        warn_classical("authenticated user key", &cert.algorithm());
        Ok((subject.fingerprint(HashAlg::Sha256), validity))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::{certificate::Builder, private::Ed25519Keypair};

    fn key(seed: u8) -> PrivateKey {
        Ed25519Keypair::from_seed(&[seed; 32]).into()
    }

    fn authority(seed: u8) -> Authority {
        Authority(key(seed).public_key().fingerprint(HashAlg::Sha256))
    }

    #[test]
    fn openssh_login_proof() -> Result<()> {
        use base64ct::{Base64, Encoding};

        // OpenSSH 10.0p2 issued the Ed25519 user certificate for alice and
        // signed an independently assembled V0.1 transcript with ssh-keygen
        // -Y sign -n shellguard-auth@iqlusion.io -O hashalg=sha512. The two
        // 32-byte fields are raw. The final SSH string holds the nine bytes
        // 01 01 00 05 followed by "build" (resume by name). The fixture is
        // the exact binary proof, including the OpenSSH SSHSIG, in base64.
        let issuer = PublicKey::from_openssh(include_str!("../tests/data/openssh-login-ca.pub"))?;
        let ca = Authority(issuer.fingerprint(HashAlg::Sha256));
        let proof =
            Base64::decode_vec(include_str!("../tests/data/openssh-login-proof.b64").trim())?;
        let request = SessionRequest::Resume(Some("build".parse().unwrap()));
        let owner = ca.verify(&[4; 32], &[5; 32], "alice", &proof, request)?;
        assert_eq!(
            owner.to_string(),
            "SHA256:w+Hlx2rCfxIa8zRz2hrnPke3VBR/r8doZbH1YkYWbIY"
        );
        assert!(
            ca.verify(&[7; 32], &[5; 32], "alice", &proof, request)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn openssh_proofs_for_other_login_transcripts_are_rejected() -> Result<()> {
        use base64ct::{Base64, Encoding};

        // Both fixtures bind this request under their own CAs. One signs
        // the same fields with a different protocol marker. The other
        // includes a delegated public key. Neither authorizes a V0.1 login.
        let request = SessionRequest::Resume(Some("build".parse().unwrap()));
        for (issuer, proof) in [
            (
                include_str!("../tests/data/openssh-other-domain-ca.pub"),
                include_str!("../tests/data/openssh-other-domain-proof.b64"),
            ),
            (
                include_str!("../tests/data/openssh-delegated-ca.pub"),
                include_str!("../tests/data/openssh-delegated-proof.b64"),
            ),
        ] {
            let issuer = PublicKey::from_openssh(issuer)?;
            let ca = Authority(issuer.fingerprint(HashAlg::Sha256));
            let proof = Base64::decode_vec(proof.trim())?;
            assert!(
                ca.verify(&[4; 32], &[5; 32], "alice", &proof, request)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn reject_unsupported_algorithms() {
        assert!(
            supported(&Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256
            })
            .is_err()
        );
        assert!(
            supported(&Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521
            })
            .is_err()
        );
        assert!(supported(&Algorithm::Rsa { hash: None }).is_err());
    }

    #[test]
    fn user_and_ca_can_migrate_independently() -> Result<()> {
        use crate::keys::tests::Scratch;
        use ssh_key::LineEnding;
        use std::{fs, os::unix::fs::PermissionsExt};

        let algorithms = [
            Algorithm::Ed25519,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
            Algorithm::MlDsa44,
            Algorithm::MlDsa65,
            Algorithm::MlDsa87,
            Algorithm::MlDsa44Ed25519,
            Algorithm::MlDsa87P384,
        ];
        let tmp = Scratch::new()?;
        let pin = tmp.0.join("user_ca.pub");
        let private = tmp.0.join("id");
        let certificate = tmp.0.join("id-cert.pub");
        let mut rng = rand::rng();
        for issuer in &algorithms {
            let ca = PrivateKey::random(&mut rng, issuer.clone())?;
            ca.public_key().write_openssh_file(&pin)?;
            fs::set_permissions(&pin, fs::Permissions::from_mode(0o644))?;
            for subject in &algorithms {
                let key = PrivateKey::random(&mut rng, subject.clone())?;
                let mut grant =
                    Builder::new_with_random_nonce(&mut rng, key.public_key(), 0, u64::MAX)?;
                grant
                    .valid_principal("alice")?
                    .extension("permit-pty", "")?;

                // Exercise the same OpenSSH file formats and trust checks as
                // sg and sgd for every issuer and subject combination.
                grant.sign(&ca)?.write_file(&certificate)?;
                key.write_openssh_file(&private, LineEnding::LF)?;
                let authority = Authority::load(&pin)?;
                let client = Identity::load(&private, &certificate)
                    .with_context(|| format!("load CA {issuer}, user {subject}"))?;

                let proof = client.sign(&[4; 32], &[5; 32], "alice", SessionRequest::New(None))?;
                eprintln!("CA {issuer}, user {subject}, proof {} bytes", proof.len());
                let (owner, validity) = authority.verify_with_validity(
                    &[4; 32],
                    &[5; 32],
                    "alice",
                    &proof,
                    SessionRequest::New(None),
                )?;
                assert_eq!(owner, key.public_key().fingerprint(HashAlg::Sha256));
                assert_eq!(validity, 0..u64::MAX);
                assert!(
                    authority
                        .verify(
                            &[4; 32],
                            &[6; 32],
                            "alice",
                            &proof,
                            SessionRequest::New(None)
                        )
                        .is_err()
                );
            }
        }
        Ok(())
    }

    fn builder() -> Result<Builder> {
        Ok(Builder::new([1; 16], key(2).public_key(), 0, u64::MAX)?)
    }

    fn identity(builder: Builder) -> Result<Identity> {
        Ok(Identity {
            key: key(2),
            certificate: builder.sign(&key(3))?.to_bytes()?,
        })
    }

    #[test]
    fn login_requires_its_own_namespace_and_sha512() -> Result<()> {
        let mut grant = builder()?;
        grant
            .valid_principal("alice")?
            .extension("permit-pty", "")?;
        let client = identity(grant)?;
        let request = SessionRequest::New(None);
        let data = message(&[4; 32], &[5; 32], "alice", &client.certificate, request)?;
        for (namespace, hash) in [("file", HashAlg::Sha512), (NAMESPACE, HashAlg::Sha256)] {
            let signature = client.key.sign(namespace, hash, &data)?;
            let mut proof = client.certificate.encode_vec()?;
            signature.encode(&mut proof)?;
            assert!(
                authority(3)
                    .verify(&[4; 32], &[5; 32], "alice", &proof, request)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn deferred_verification_preserves_certificate_bounds() -> Result<()> {
        let mut grant = Builder::new([1; 16], key(2).public_key(), 42, u64::MAX - 1)?;
        grant
            .valid_principal("alice")?
            .extension("permit-pty", "")?;
        let client = identity(grant)?;
        let request = SessionRequest::List;
        let proof = client.sign(&[4; 32], &[5; 32], "alice", request)?;
        let (owner, validity) =
            authority(3).verify_with_validity(&[4; 32], &[5; 32], "alice", &proof, request)?;
        assert_eq!(owner, key(2).public_key().fingerprint(HashAlg::Sha256));
        assert_eq!(validity, 42..u64::MAX - 1);
        Ok(())
    }

    #[test]
    fn status_requires_a_distinct_certificate_and_exact_selection() -> Result<()> {
        let ca = authority(3);
        let job = JobRef([9; 16]);
        let status = SessionRequest::Jobs(Request::Status(job));
        let mut cert = builder()?;
        cert.valid_principal("shellguard-status:alice")?;
        let reader = identity(cert)?;
        let sign = |request| reader.sign(&[4; 32], &[5; 32], "alice", request);
        let proof = sign(status)?;
        let verify = |bytes: &[u8], job| ca.verify_status(&[4; 32], &[5; 32], "alice", bytes, job);
        let (subject, validity) = verify(&proof, job)?;
        assert_eq!(subject, key(2).public_key().fingerprint(HashAlg::Sha256));
        assert_eq!(validity, 0..u64::MAX);
        assert!(verify(&proof, JobRef([8; 16])).is_err());
        assert!(
            ca.verify_status(&[7; 32], &[5; 32], "alice", &proof, job)
                .is_err()
        );
        assert!(
            ca.verify_status(&[4; 32], &[6; 32], "alice", &proof, job)
                .is_err()
        );
        assert!(
            authority(8)
                .verify_status(&[4; 32], &[5; 32], "alice", &proof, job)
                .is_err()
        );
        for request in [
            status,
            SessionRequest::Jobs(Request::Inspect(job)),
            SessionRequest::Jobs(Request::Window),
            SessionRequest::New(None),
        ] {
            let bytes = sign(request)?;
            assert!(
                ca.verify(&[4; 32], &[5; 32], "alice", &bytes, request)
                    .is_err()
            );
            if request != status {
                assert!(verify(&bytes, job).is_err());
            }
        }

        let mut normal = builder()?;
        normal
            .valid_principal("alice")?
            .extension("permit-pty", "")?;
        let mut mixed = builder()?;
        mixed
            .valid_principal("shellguard-status:alice")?
            .valid_principal("alice")?;
        let mut other = builder()?;
        other.valid_principal("shellguard-status:bob")?;
        let mut extra = builder()?;
        extra
            .valid_principal("shellguard-status:alice")?
            .extension("permit-pty", "")?;
        let mut forced = builder()?;
        forced
            .valid_principal("shellguard-status:alice")?
            .critical_option("force-command", "true")?;
        let mut expired = Builder::new([1; 16], key(2).public_key(), 0, 1)?;
        expired.valid_principal("shellguard-status:alice")?;
        for cert in [normal, mixed, other, extra, forced, expired] {
            let bytes = identity(cert)?.sign(&[4; 32], &[5; 32], "alice", status)?;
            assert!(verify(&bytes, job).is_err());
        }
        Ok(())
    }

    #[test]
    fn start_proof_binds_the_job_and_ready_nonce() -> Result<()> {
        let mut grant = builder()?;
        grant
            .valid_principal("alice")?
            .extension("permit-pty", "")?;
        let client = identity(grant)?;
        let job = JobRef([2; 16]);
        let nonce = [3; 16];
        let start = SessionRequest::Jobs(Request::Start(job, nonce));
        let proof = client.sign(&[4; 32], &[5; 32], "alice", start)?;
        let verify = |request| authority(3).verify(&[4; 32], &[5; 32], "alice", &proof, request);
        verify(start)?;
        for changed in [
            SessionRequest::Jobs(Request::Start(JobRef([6; 16]), nonce)),
            SessionRequest::Jobs(Request::Start(job, [7; 16])),
            SessionRequest::Jobs(Request::Stop(job)),
            SessionRequest::List,
        ] {
            assert!(verify(changed).is_err());
        }
        let stop = SessionRequest::Jobs(Request::Stop(job));
        let discard = SessionRequest::Jobs(Request::Discard(job));
        let proof = client.sign(&[4; 32], &[5; 32], "alice", stop)?;
        assert!(
            authority(3)
                .verify(&[4; 32], &[5; 32], "alice", &proof, discard)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn a_resume_signature_is_specific_to_the_requested_name() -> Result<()> {
        let mut grant = builder()?;
        grant
            .valid_principal("alice")?
            .extension("permit-pty", "")?;
        let client = identity(grant)?;
        let ca = authority(3);
        let request = SessionRequest::Resume(Some("build".parse().unwrap()));
        let proof = client.sign(&[4; 32], &[5; 32], "alice", request)?;
        ca.verify(&[4; 32], &[5; 32], "alice", &proof, request)?;
        for other in [
            SessionRequest::Resume(Some("Build".parse().unwrap())),
            SessionRequest::Resume(None),
            SessionRequest::New(Some("build".parse().unwrap())),
            SessionRequest::List,
        ] {
            assert!(
                ca.verify(&[4; 32], &[5; 32], "alice", &proof, other)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn recovery_binds_both_offsets_including_absence() -> Result<()> {
        let mut grant = builder()?;
        grant
            .valid_principal("alice")?
            .extension("permit-pty", "")?;
        let client = identity(grant)?;
        let ca = authority(3);
        let name = "export".parse().unwrap();
        let request = SessionRequest::Recover(name, [Some(23), None]);
        let proof = client.sign(&[4; 32], &[5; 32], "alice", request)?;
        let verify = |op| ca.verify(&[4; 32], &[5; 32], "alice", &proof, op);
        verify(request)?;
        for offsets in [
            [Some(24), None],
            [Some(23), Some(0)],
            [None, Some(23)],
            [None, None],
        ] {
            assert!(verify(SessionRequest::Recover(name, offsets)).is_err());
        }
        assert!(
            verify(SessionRequest::Recover(
                "other".parse().unwrap(),
                [Some(23), None]
            ))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn signature_binds_program_job_and_deadline() -> Result<()> {
        let mut grant = builder()?;
        grant
            .valid_principal("alice")?
            .extension("permit-pty", "")?;
        let client = identity(grant)?;
        let ca = authority(3);
        let name = "build".parse().unwrap();
        let (spec, _) = crate::pipe::Command::encode(name, &["true".into()], 60)?;
        let request = SessionRequest::Exec(spec);
        let proof = client.sign(&[4; 32], &[5; 32], "alice", request)?;
        ca.verify(&[4; 32], &[5; 32], "alice", &proof, request)?;
        for other in [
            SessionRequest::Exec(crate::pipe::Command {
                id: "test".parse().unwrap(),
                ..spec
            }),
            SessionRequest::Exec(crate::pipe::Command {
                digest: [0; 32],
                ..spec
            }),
            SessionRequest::Exec(crate::pipe::Command {
                seconds: 61,
                ..spec
            }),
            SessionRequest::Recover(name, [None; 2]),
            SessionRequest::New(Some(name)),
        ] {
            assert!(
                ca.verify(&[4; 32], &[5; 32], "alice", &proof, other)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn proof_binds_both_session_and_grant() -> Result<()> {
        let mut grant = builder()?;
        grant
            .valid_principal("alice")?
            .valid_principal("bob")?
            .extension("permit-pty", "")?;
        let client = identity(grant)?;
        let proof = client.sign(&[4; 32], &[5; 32], "alice", SessionRequest::New(None))?;
        let ca = authority(3);
        ca.verify(
            &[4; 32],
            &[5; 32],
            "alice",
            &proof,
            SessionRequest::New(None),
        )?;
        assert!(
            authority(6)
                .verify(
                    &[4; 32],
                    &[5; 32],
                    "alice",
                    &proof,
                    SessionRequest::New(None)
                )
                .is_err()
        );
        for other in [
            SessionRequest::New(Some("build".parse().unwrap())),
            SessionRequest::Resume(None),
            SessionRequest::Resume(Some("1".parse().unwrap())),
            SessionRequest::List,
        ] {
            assert!(
                ca.verify(&[4; 32], &[5; 32], "alice", &proof, other)
                    .is_err()
            );
        }
        assert!(
            ca.verify(
                &[7; 32],
                &[5; 32],
                "alice",
                &proof,
                SessionRequest::New(None)
            )
            .is_err()
        );
        assert!(
            ca.verify(
                &[4; 32],
                &[8; 32],
                "alice",
                &proof,
                SessionRequest::New(None)
            )
            .is_err()
        );
        assert!(
            ca.verify(&[4; 32], &[5; 32], "bob", &proof, SessionRequest::New(None))
                .is_err()
        );

        let mut other = builder()?;
        other
            .valid_principal("alice")?
            .extension("permit-pty", "")?
            .serial(99)?;
        let mut swapped = identity(other)?.certificate.encode_vec()?;
        swapped.extend_from_slice(&proof[client.certificate.encoded_len()?..]);
        assert!(
            ca.verify(
                &[4; 32],
                &[5; 32],
                "alice",
                &swapped,
                SessionRequest::New(None)
            )
            .is_err()
        );

        let mut malformed = proof;
        malformed.push(0);
        assert!(
            ca.verify(
                &[4; 32],
                &[5; 32],
                "alice",
                &malformed,
                SessionRequest::New(None)
            )
            .is_err()
        );

        let wrong_key = Identity {
            key: key(9),
            ..client
        };
        let proof = wrong_key.sign(&[4; 32], &[5; 32], "alice", SessionRequest::New(None))?;
        assert!(
            ca.verify(
                &[4; 32],
                &[5; 32],
                "alice",
                &proof,
                SessionRequest::New(None)
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn authorization_requires_explicit_unrestricted_pty_grant() -> Result<()> {
        let mut host = builder()?;
        host.cert_type(CertType::Host)?.valid_principal("alice")?;
        let mut all = builder()?;
        all.all_principals_valid()?;
        let mut restricted = builder()?;
        restricted
            .valid_principal("alice")?
            .critical_option("force-command", "true")?;
        let mut other = builder()?;
        other.valid_principal("bob")?;
        let mut expired = Builder::new([1; 16], key(2).public_key(), 0, 1)?;
        expired.valid_principal("alice")?;

        let ca = authority(3);
        for mut cert in [host, all, restricted, other, expired] {
            cert.extension("permit-pty", "")?;
            let proof =
                identity(cert)?.sign(&[4; 32], &[5; 32], "alice", SessionRequest::New(None))?;
            assert!(
                ca.verify(
                    &[4; 32],
                    &[5; 32],
                    "alice",
                    &proof,
                    SessionRequest::New(None)
                )
                .is_err()
            );
        }

        let mut no_pty = builder()?;
        no_pty.valid_principal("alice")?;
        let proof =
            identity(no_pty)?.sign(&[4; 32], &[5; 32], "alice", SessionRequest::New(None))?;
        assert!(
            ca.verify(
                &[4; 32],
                &[5; 32],
                "alice",
                &proof,
                SessionRequest::New(None)
            )
            .is_err()
        );
        Ok(())
    }
}
