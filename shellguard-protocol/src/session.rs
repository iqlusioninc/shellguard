//! User-visible labels for authenticated session selection. Only a fresh
//! random attachment ID addresses input and display traffic.

use core::{fmt, num::NonZeroU8, str::FromStr};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// All four entries, even with maximum-length names, fit in one packet.
pub const MAX_SHELLS: usize = 4;
const NAME_BYTES: usize = 32;

/// Keep labels terminal-safe and distinct from decimal slot numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionName {
    bytes: [u8; NAME_BYTES],
    len: u8,
}

impl SessionName {
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..usize::from(self.len)]).expect("validated ASCII")
    }
}

impl FromStr for SessionName {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > NAME_BYTES
            || !s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || s.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(
                "use 1-32 ASCII letters, digits, '.', '_' or '-', start with a letter or digit, and avoid purely numeric names",
            );
        }
        let mut bytes = [0; NAME_BYTES];
        bytes[..s.len()].copy_from_slice(s.as_bytes());
        Ok(Self {
            bytes,
            len: s.len() as u8,
        })
    }
}

impl fmt::Display for SessionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for SessionName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SessionName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // A wire label goes through exactly the same checks as a CLI argument.
        <&str>::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Selector {
    Name(SessionName),
    Number(NonZeroU8),
}

impl FromStr for Selector {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
            return s
                .parse()
                .map(Self::Number)
                .map_err(|_| "invalid session number");
        }
        s.parse().map(Self::Name)
    }
}

/// The operation and exact selector are covered by the SSH login signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SessionRequest {
    New(Option<SessionName>),
    Resume(Option<Selector>),
    List,
    /// Authorize exactly one program, argument vector, and runtime budget.
    Exec(crate::pipe::Command),
    /// Reattach to the original job. Missing offsets select the first unacknowledged bytes.
    Recover(SessionName, [Option<u64>; 2]),
    Jobs(crate::jobs::Request),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub number: u8,
    pub name: Option<SessionName>,
    pub attached: bool,
}

pub type SessionList = [Option<SessionInfo>; MAX_SHELLS];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum LoginReply {
    Sessions(SessionList),
    Denied,
    Full,
    Unavailable,
    Exists,
    Busy,
    Jobs(crate::jobs::Reply),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_PAYLOAD, Msg};

    #[test]
    fn labels_are_validated_at_both_boundaries() {
        let mut buf = [0; 128];
        for bad in [
            "",
            "1",
            "..",
            "-v",
            "two names",
            "a/b",
            "b\n",
            "foo\x1b[2J",
            &"a".repeat(33),
        ] {
            assert!(bad.parse::<SessionName>().is_err(), "{bad:?}");
            let encoded = postcard::to_slice(bad, &mut buf).unwrap();
            assert!(postcard::from_bytes::<SessionName>(encoded).is_err());
        }
        for name in ["build", "1.dev_2-3", &"a".repeat(32)] {
            assert_eq!(name.parse::<SessionName>().unwrap().as_str(), name);
        }
        assert!(matches!("1".parse(), Ok(Selector::Number(_))));
        assert!("0".parse::<Selector>().is_err());
    }

    #[test]
    fn a_full_listing_fits_in_one_datagram() {
        let mut buf = [0; MAX_PAYLOAD];
        let entries = core::array::from_fn(|i| {
            Some(SessionInfo {
                number: (i + 1) as u8,
                name: Some(format!("s{i:031}").parse().unwrap()),
                attached: i == 0,
            })
        });
        let reply = LoginReply::Sessions(entries);
        let bytes = postcard::to_slice(&Msg::Login([7; 16], reply), &mut buf[3..]).unwrap();
        assert!(
            matches!(postcard::from_bytes(bytes), Ok(Msg::Login(_, decoded)) if decoded == reply)
        );
    }
}
