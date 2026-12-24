//! Issue one short-lived user certificate for the loopback demo.

use std::{
    fs::DirBuilder,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use clap::Parser;
use shellguard_protocol::{account, auth};
use ssh_key::{Algorithm, LineEnding, PrivateKey, certificate::Builder};

/// Create disposable login files for the current user.
#[derive(Parser)]
struct Args {
    /// A new directory inside the private demo directory.
    dir: PathBuf,

    /// User signature algorithm (any supported SSH name from the README).
    #[arg(long, default_value = "ssh-mldsa-65", value_parser = parse_algorithm)]
    algorithm: Algorithm,

    /// One-time issuer algorithm. Defaults to the user's algorithm.
    #[arg(long, value_parser = parse_algorithm)]
    ca_algorithm: Option<Algorithm>,
}

fn parse_algorithm(name: &str) -> Result<Algorithm> {
    let algorithm = Algorithm::new(name)?;
    auth::supported(&algorithm)?;
    Ok(algorithm)
}

fn main() -> Result<()> {
    let args = Args::parse();
    let issuer = args.ca_algorithm.unwrap_or_else(|| args.algorithm.clone());
    let mut rng = rand::rng();
    let key = PrivateKey::random(&mut rng, args.algorithm)?;
    let ca = PrivateKey::random(&mut rng, issuer)?;

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut grant = Builder::new_with_random_nonce(&mut rng, key.public_key(), now, now + 600)?;
    grant
        .valid_principal(account()?)?
        .extension("permit-pty", "")?;
    let cert = grant.sign(&ca)?;

    // Require a fresh directory so a rerun cannot replace an identity or CA pin.
    // Only the CA's public key is needed after issuing the certificate.
    // On Windows the directory inherits the private demo directory's access list.
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut DirBuilder::new(), 0o700).create(&args.dir)?;
    #[cfg(not(unix))]
    DirBuilder::new().create(&args.dir)?;
    key.write_openssh_file(args.dir.join("id_mldsa"), LineEnding::LF)?;
    cert.write_file(&args.dir.join("id_mldsa-cert.pub"))?;
    ca.public_key()
        .write_openssh_file(args.dir.join("user_ca.pub"))?;
    Ok(())
}
