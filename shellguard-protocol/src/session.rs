//! User-visible labels for authenticated session selection. Only a fresh
//! random attachment ID addresses input and display traffic.

use core::{fmt, num::NonZeroU8, str::FromStr};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// All four entries, even with maximum-length names, fit in one packet.
pub const MAX_SHELLS: usize = 4;
/// First welcome slot reserved for shared read-only PTY viewers (`132..=135`).
/// Disjoint from commands (`0`), primary shell slots (`1..=4`), and observers (`255`).
pub const VIEWER_SLOT_BASE: u8 = 132;
/// Maximum concurrent shared read-only PTY viewers on one listener.
pub const MAX_SHARED_VIEWERS: usize = 4;
const NAME_BYTES: usize = 32;

/// Return whether `slot` is a reserved shared read-only viewer slot (`132..=135`).
pub const fn is_viewer_slot(slot: u8) -> bool {
    slot >= VIEWER_SLOT_BASE && (slot - VIEWER_SLOT_BASE) < MAX_SHARED_VIEWERS as u8
}

/// Convert a shared read-only viewer welcome slot back to its 1-based shell slot.
pub const fn viewer_shell_number(slot: u8) -> Option<u8> {
    if is_viewer_slot(slot) {
        Some(slot - VIEWER_SLOT_BASE + 1)
    } else {
        None
    }
}

/// A case-sensitive label for a shell or command, such as `build-2`.
///
/// Use 1 to 32 ASCII letters, digits, dots, underscores, or hyphens.
/// Start with a letter or digit. A string of decimal digits is reserved
/// for a shell slot. The same checks apply to CLI and wire labels so a
/// name is safe to display in a terminal listing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionName {
    bytes: [u8; NAME_BYTES],
    len: u8,
}

impl SessionName {
    /// Borrow just the validated name, without the unused storage.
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

        // Keep a bounded copy for deferred decisions and receipts. The
        // 32-byte limit above also makes the length fit in a single byte.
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

/// How `sg -r -S` identifies an existing shell in the authenticated list.
///
/// ```
/// use shellguard_protocol::{Selector, SessionName};
///
/// let label: SessionName = "build-2".parse().unwrap();
/// assert_eq!("build-2".parse(), Ok(Selector::Name(label)));
/// assert!(matches!("2".parse(), Ok(Selector::Number(n)) if n.get() == 2));
/// assert!("2".parse::<SessionName>().is_err());
/// assert!("0".parse::<Selector>().is_err());
/// ```
///
/// Parsing a number only checks that it fits a nonzero byte. The server
/// still needs to find a matching, resumable shell.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Selector {
    /// Match a named shell exactly.
    Name(SessionName),
    /// Select a one-based slot, useful for an anonymous shell.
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

/// The operation covered by the SSH login signature.
///
/// A [`Hello`](crate::Msg::Hello) states what the client wants. The signed
/// proof repeats the selection in its transcript. This lets the server
/// distinguish opening a new shell, asking which shells survived an outage,
/// and authorizing input to one of them.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SessionRequest {
    /// Start a shell, optionally named. The name must be free.
    New(Option<SessionName>),
    /// Find one existing shell. An ambiguous selection returns a listing
    /// and a missing one fails. Neither creates a shell.
    Resume(Option<Selector>),
    /// Request the shell inventory without taking an attachment.
    List,
    /// Authorize exactly one program, argument vector, and runtime budget.
    Exec(crate::pipe::Command),
    /// Recover stdout and stderr, in that order. Missing offsets select
    /// the first unacknowledged bytes. Recovery closes stdin. Use a unique
    /// name per invocation because this request carries no command digest.
    Recover(SessionName, [Option<u64>; 2]),
    /// Use the separate [experimental jobs protocol](crate::jobs).
    Jobs(crate::jobs::Request),
    /// Attach a shared read-only viewer to an existing shell under `SGV`.
    View(Option<Selector>),
}

/// A shell as observed when the server made its listing decision. A later
/// login rechecks availability even if a recent list showed it as detached.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionInfo {
    /// One-based slot shown to the user.
    pub number: u8,
    /// Optional label supplied at creation.
    pub name: Option<SessionName>,
    /// Whether the shell counts as attached under the server's quiet timer.
    pub attached: bool,
}

/// Shell slots in number order. An empty slot is `None`. A shell without
/// a name still has a [`SessionInfo`] entry.
pub type SessionList = [Option<SessionInfo>; MAX_SHELLS];

/// Login decisions that carry no attachment key. An attachment instead
/// arrives in [`Msg::Welcome`](crate::Msg::Welcome). A retry can repeat a
/// cached decision, so use a fresh login for a new observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum LoginReply {
    /// An explicit inventory or the choices for an ambiguous resume.
    Sessions(SessionList),
    /// Authentication or authorization failed.
    Denied,
    /// All shell slots are occupied.
    Full,
    /// The job, launch, time budget, or requested stream offsets are unavailable.
    Unavailable,
    /// A shell already has the requested name.
    Exists,
    /// A conflicting attachment or job occupies the listener.
    Busy,
    /// Response to an experimental operation, including owner and reader queries.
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
