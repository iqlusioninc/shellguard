//! Resolve a ShellGuard destination inside the tailnet. The optional
//! `embedded` feature supplies a nonblocking datagram socket for `sg`.
//! The SDK receives only encrypted ShellGuard datagrams.

use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result, ensure};
use shellguard_protocol::PORT;

#[cfg(feature = "embedded")]
mod embedded;
#[cfg(feature = "embedded")]
mod key;

/// A single tailnet peer, before enrollment or resolution.
#[derive(Debug, PartialEq)]
pub struct Target {
    host: Host,
    port: u16,
}

#[derive(Debug, PartialEq)]
enum Host {
    Name(String),
    Address(IpAddr),
}

impl Target {
    /// Parse a peer name, a bare IP, or a host with a port. No system DNS
    /// lookup is allowed here, even for a host missing from the tailnet.
    pub fn parse(host: &str, port: Option<u16>) -> Result<Self> {
        let (host, port) = if let Ok(ip) = host.parse::<IpAddr>() {
            (Host::Address(ip), port.unwrap_or(PORT))
        } else if let Ok(addr) = host.parse::<SocketAddr>() {
            ensure!(port.is_none(), "specify the port only once");
            ensure!(!host.contains('%'), "unexpected zone in tailnet address");
            (Host::Address(addr.ip()), addr.port())
        } else {
            let (name, port) = match host.split_once(':') {
                Some((name, inline)) => {
                    ensure!(port.is_none(), "specify the port only once");
                    (name, inline.parse().context("invalid tailnet port")?)
                }
                None => (host, port.unwrap_or(PORT)),
            };
            let name = name.strip_suffix('.').unwrap_or(name);
            ensure!(
                name.len() <= 253
                    && name.split('.').all(|label| {
                        (1..=63).contains(&label.len())
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    }),
                "expected a tailnet peer name or address"
            );
            (Host::Name(name.to_owned()), port)
        };
        ensure!(port != 0, "expected a nonzero port");
        if let Host::Address(ip) = host {
            ensure!(
                !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast(),
                "expected a tailnet peer address"
            );
        }
        Ok(Self { host, port })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailnet_endpoints() {
        let target = Target::parse("app01.example.ts.net.", None).unwrap();
        assert_eq!(target.host, Host::Name("app01.example.ts.net".into()));
        assert_eq!(target.port, PORT);
        for (inline, bare) in [
            ("app01:42", "app01"),
            ("100.64.1.1:42", "100.64.1.1"),
            ("[fd7a:115c:a1e0::1]:42", "fd7a:115c:a1e0::1"),
        ] {
            let target = Target::parse(inline, None).unwrap();
            assert_eq!(target, Target::parse(bare, Some(42)).unwrap());
            assert!(Target::parse(inline, Some(42)).is_err());
        }
        for bad in [
            "",
            ":42",
            ".",
            "host:0",
            "a:b:c",
            "a b",
            "a@b",
            "[::1%1]:2",
            "0.0.0.0",
            "[::]:42",
            "127.0.0.1:42",
            "a..",
            "a.-b",
            "a-.b",
        ] {
            assert!(Target::parse(bad, None).is_err(), "{bad}");
        }
    }
}
