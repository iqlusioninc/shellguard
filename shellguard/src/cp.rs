//! Copy files and directories over ShellGuard's reliable command streams
//! using the canonical `shellguard_protocol::fs` archive codec and the
//! remote `sgd fs-send` / `sgd fs-recv` helpers (no implicit shell or `tar`).

use crate::{Transport, exec, resolve};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use shellguard_protocol::{
    SessionName, SessionRequest, account, auth::Identity, fs as archive, keys, pipe,
};
use std::{
    ffi::OsString,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    thread,
};

#[derive(Args)]
pub(crate) struct Cp {
    #[command(flatten)]
    transport: Transport,
    /// Copy directories recursively.
    #[arg(short = 'r', long)]
    recursive: bool,
    /// Server UDP port [default: 51821].
    #[arg(short, long, value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    /// Unencrypted OpenSSH key [default: DIR/id_ed25519].
    #[arg(short, long)]
    identity: Option<PathBuf>,
    /// OpenSSH user certificate [default: IDENTITY-cert.pub].
    #[arg(long)]
    certificate: Option<PathBuf>,
    /// Server runtime limit in seconds (default 86400).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=86400))]
    timeout: Option<u32>,
    /// Remote `sgd` executable path [default: sgd].
    #[arg(long, default_value = "sgd", value_name = "PATH")]
    remote_sgd: OsString,
    /// Connect through a local `sg mux` Unix socket.
    #[arg(long, env = "SHELLGUARD_MUX", value_name = "PATH")]
    mux: Option<PathBuf>,
    /// Source path(s) followed by destination path (`[USER@]HOST:PATH`).
    #[arg(required = true, num_args = 2.., value_name = "PATH")]
    paths: Vec<OsString>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Endpoint<'a> {
    Local(&'a str),
    Remote {
        user: Option<&'a str>,
        host: &'a str,
        path: &'a str,
    },
}

/// Parse a `cp`/`scp`/`rex cp` operand. Paths starting with `/`, `./`, `../`,
/// or containing `/` before `:` are always local.
pub(crate) fn parse_endpoint(raw: &str) -> Endpoint<'_> {
    if raw.starts_with('/') || raw.starts_with("./") || raw.starts_with("../") {
        return Endpoint::Local(raw);
    }
    // Bracketed IPv6: `[user@][::1]:path` or `[::1]:path`
    if let Some((prefix, rest)) = raw.split_once("]:") {
        let before = prefix.trim_end_matches(']');
        if let Some((user, host)) = before.rsplit_once('@')
            && let Some(stripped) = host.strip_prefix('[')
        {
            return Endpoint::Remote {
                user: Some(user),
                host: stripped,
                path: rest,
            };
        }
        if let Some(stripped) = before.strip_prefix('[') {
            return Endpoint::Remote {
                user: None,
                host: stripped,
                path: rest,
            };
        }
    }
    let Some((left, right)) = raw.split_once(':') else {
        return Endpoint::Local(raw);
    };
    if left.is_empty() || left.contains('/') {
        return Endpoint::Local(raw);
    }
    match left.rsplit_once('@') {
        Some((user, host)) if !user.is_empty() && !host.is_empty() => Endpoint::Remote {
            user: Some(user),
            host,
            path: right,
        },
        _ => Endpoint::Remote {
            user: None,
            host: left,
            path: right,
        },
    }
}

fn random_job_name() -> Result<SessionName> {
    let value = u128::from_be_bytes(keys::random()?) >> 8;
    format!("c{value:030x}").parse().map_err(anyhow::Error::msg)
}

impl Cp {
    pub(crate) fn run(self, dir: &Path) -> Result<()> {
        let (dest_raw, srcs_raw) = self
            .paths
            .split_last()
            .context("expected source and destination paths")?;
        let dest_str = dest_raw
            .to_str()
            .context("destination path must be valid UTF-8")?;
        let dest = parse_endpoint(dest_str);

        let mut src_eps = Vec::with_capacity(srcs_raw.len());
        for s in srcs_raw {
            let s_str = s.to_str().context("source path must be valid UTF-8")?;
            src_eps.push(parse_endpoint(s_str));
        }

        let load_identity = |user_opt: Option<&str>, host: &str| -> Result<_> {
            let user = match user_opt {
                Some(u) => u.to_owned(),
                None => account()?,
            };
            let addr = resolve(host, self.port)?;
            let key = self
                .identity
                .clone()
                .unwrap_or_else(|| dir.join("id_ed25519"));
            let cert = self.certificate.clone().unwrap_or_else(|| {
                let mut p = key.as_os_str().to_owned();
                p.push("-cert.pub");
                p.into()
            });
            let identity = Identity::load(&key, &cert)?;
            let link = match &self.mux {
                Some(mux_path) => {
                    crate::transport::ClientLink::from(crate::mux::MuxClient::connect(mux_path)?)
                }
                None => crate::transport::ClientLink::from(self.transport.connect(dir, addr)?),
            };
            Ok((link, user, identity))
        };

        let timeout = self.timeout.unwrap_or(pipe::MAX_SECONDS);

        match dest {
            Endpoint::Remote {
                user,
                host,
                path: remote_dest,
            } => {
                // Upload: all sources must be local.
                let mut local_srcs = Vec::with_capacity(src_eps.len());
                for ep in src_eps {
                    match ep {
                        Endpoint::Local(p) => local_srcs.push(PathBuf::from(p)),
                        Endpoint::Remote { .. } => {
                            bail!("remote-to-remote copy is not supported")
                        }
                    }
                }
                ensure!(!remote_dest.is_empty(), "empty remote destination path");
                let (link, user, identity) = load_identity(user, host)?;
                let mut argv = vec![self.remote_sgd, OsString::from("fs-recv")];
                if local_srcs.len() > 1 {
                    argv.push(OsString::from("--multi"));
                }
                argv.push(OsString::from("--"));
                argv.push(OsString::from(remote_dest));
                let (spec, header) = pipe::Command::encode(random_job_name()?, &argv, timeout)?;

                let (stdin_rx, mut stdin_tx) = std::io::pipe()?;
                let (stdout_rx, stdout_tx) = std::io::pipe()?;
                let (mut stderr_rx, stderr_tx) = std::io::pipe()?;

                let recursive = self.recursive;
                let sender = thread::spawn(move || {
                    archive::send_paths(&local_srcs, recursive, &mut stdin_tx)
                });
                let code = exec::run_pipes(
                    link,
                    &user,
                    identity,
                    SessionRequest::Exec(spec),
                    header,
                    Some(File::from(std::os::fd::OwnedFd::from(stdin_rx))),
                    File::from(std::os::fd::OwnedFd::from(stdout_tx)),
                    File::from(std::os::fd::OwnedFd::from(stderr_tx)),
                )?;
                let mut err_text = String::new();
                let _ = stderr_rx.read_to_string(&mut err_text);
                let _ = stdout_rx;
                sender
                    .join()
                    .map_err(|_| anyhow::anyhow!("file sender panicked"))??;
                ensure!(
                    code == 0,
                    "remote copy failed (exit {code}): {}",
                    err_text.trim()
                );
                Ok(())
            }
            Endpoint::Local(local_dest) => {
                // Download: all sources must be on the same remote host.
                let mut remote_user = None;
                let mut remote_host: Option<&str> = None;
                let mut remote_srcs = Vec::with_capacity(src_eps.len());
                for ep in src_eps {
                    match ep {
                        Endpoint::Remote { user, host, path } => {
                            if let Some(prev) = remote_host {
                                ensure!(
                                    prev == host && remote_user == user,
                                    "all remote sources must share the same user and host"
                                );
                            } else {
                                remote_host = Some(host);
                                remote_user = user;
                            }
                            ensure!(!path.is_empty(), "empty remote source path");
                            remote_srcs.push(OsString::from(path));
                        }
                        Endpoint::Local(_) => {
                            bail!("local-to-local copy is not supported (use cp)")
                        }
                    }
                }
                let host = remote_host.context("missing remote host")?;
                let (link, user, identity) = load_identity(remote_user, host)?;
                let mut argv = vec![self.remote_sgd, OsString::from("fs-send")];
                if self.recursive {
                    argv.push(OsString::from("-r"));
                }
                argv.push(OsString::from("--"));
                let multi = remote_srcs.len() > 1;
                argv.extend(remote_srcs);
                let (spec, header) = pipe::Command::encode(random_job_name()?, &argv, timeout)?;

                let (mut stdout_rx, stdout_tx) = std::io::pipe()?;
                let (mut stderr_rx, stderr_tx) = std::io::pipe()?;

                let dest_path = PathBuf::from(local_dest);
                let receiver =
                    thread::spawn(move || archive::recv_archive(&dest_path, multi, &mut stdout_rx));
                let code = exec::run_pipes(
                    link,
                    &user,
                    identity,
                    SessionRequest::Exec(spec),
                    header,
                    None,
                    File::from(std::os::fd::OwnedFd::from(stdout_tx)),
                    File::from(std::os::fd::OwnedFd::from(stderr_tx)),
                )?;
                let mut err_text = String::new();
                let _ = stderr_rx.read_to_string(&mut err_text);
                receiver
                    .join()
                    .map_err(|_| anyhow::anyhow!("file receiver panicked"))??;
                ensure!(
                    code == 0,
                    "remote copy failed (exit {code}): {}",
                    err_text.trim()
                );
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_parsing() {
        assert_eq!(parse_endpoint("/tmp/foo"), Endpoint::Local("/tmp/foo"));
        assert_eq!(parse_endpoint("./a:b"), Endpoint::Local("./a:b"));
        assert_eq!(parse_endpoint("dir/a:b"), Endpoint::Local("dir/a:b"));
        assert_eq!(
            parse_endpoint("alice@build:app/data.csv"),
            Endpoint::Remote {
                user: Some("alice"),
                host: "build",
                path: "app/data.csv",
            }
        );
        assert_eq!(
            parse_endpoint("host:/var/log/a.log"),
            Endpoint::Remote {
                user: None,
                host: "host",
                path: "/var/log/a.log",
            }
        );
        assert_eq!(
            parse_endpoint("alice@[::1]:file"),
            Endpoint::Remote {
                user: Some("alice"),
                host: "::1",
                path: "file",
            }
        );
    }
}
