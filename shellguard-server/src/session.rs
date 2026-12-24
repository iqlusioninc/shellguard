//! Interactive shell selection, ordered input, idle expiry, and final screen delivery.
//!
//! Call [`select`] only after authorizing the user for the entire inventory.
//! Before reporting contact or applying a record, check the live grant,
//! attachment ID, epoch, and binding. A handover preserves [`Session`].
//! A fresh login or resume starts a new one.
//!
//! # Write a key sequence once
//!
//! A pseudo-terminal (PTY) makes a process think it has a local terminal.
//! Writing to its master end supplies keyboard input. Reading that end
//! gives the bytes a terminal emulator uses to paint a screen. The host
//! drains the PTY even while the viewer is away. A viewer can skip old
//! screen images with [`crate::protocol::display::Screens`]. Dropping a
//! single input byte, on the other hand, can change a command.
//!
//! Suppose the first PTY write accepts only two of the three bytes in
//! `pwd`. The viewer still sees sequence zero acknowledged. It retries
//! record 1, and the server uses its saved cursor to write just `d`.
//!
//! ```
//! use core::time::Duration;
//! use shellguard_server::session::Session;
//!
//! let now = Duration::ZERO;
//! let mut session = Session::new(now);
//! assert!(session.queue(1, b"pwd"));
//! session.written(2, now).unwrap();
//! assert_eq!(session.accepted(), 0);
//!
//! // A retransmission leaves the saved write position intact.
//! assert!(session.queue(1, b"pwd"));
//! assert_eq!(session.pending(), Some(&b"d"[..]));
//! session.written(1, now).unwrap();
//! assert_eq!(session.accepted(), 1);
//!
//! // Even if the ACK is lost, the PTY will receive no second copy.
//! assert!(!session.queue(1, b"pwd"));
//! assert_eq!(session.pending(), None);
//! ```
//!
//! Reply with [`Session::accepted`] even on duplicates. It tells the client
//! what the PTY accepted. It cannot say whether a shell read the input,
//! executed a command, or saved anything to disk.

pub mod authority;

use alloc::vec::Vec;
use anyhow::{Result, ensure};
use core::time::Duration;
use shellguard_protocol::{
    LoginReply, MAX_INPUT, Selector, SessionList, SessionName, SessionRequest, valid_size,
};
use zeroize::Zeroizing;

const IDLE: Duration = Duration::from_secs(24 * 60 * 60);
const ABANDONED: Duration = Duration::from_secs(48 * 60 * 60);
const FINAL_SCREEN: Duration = Duration::from_secs(5);

/// What the host can do with an authorized shell request.
#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    /// Start a new shell in the indicated slot.
    Start(u8, Option<SessionName>),
    /// Resume this slot if the shell is still running and has no pending write.
    Resume(u8),
    /// Return the result without changing any shell.
    Reply(LoginReply),
}

/// Selection is read-only. Check the complete set before touching a PTY.
/// The array is indexed by slot minus one, independent of attachment order.
///
/// The host supplies the current `attached` flags. In `sgd`, after 15
/// seconds of silence a shell appears detached and a fresh authorized
/// login may replace the viewer. Silence alone leaves its grant in place.
/// The host must also enforce exclusions outside this list, such as a
/// retained command.
pub fn select(list: SessionList, request: SessionRequest) -> Decision {
    use Decision::{Reply, Resume, Start};
    if matches!(request, SessionRequest::View(_)) {
        return Reply(LoginReply::Denied);
    }
    if request != SessionRequest::List && list.iter().flatten().any(|s| s.attached) {
        return Reply(LoginReply::Busy);
    }
    match request {
        SessionRequest::New(name) => {
            if name.is_some() && list.iter().flatten().any(|s| s.name == name) {
                return Reply(LoginReply::Exists);
            }
            match list.iter().position(Option::is_none) {
                Some(i) => Start((i + 1) as u8, name),
                None => Reply(LoginReply::Full),
            }
        }
        SessionRequest::Resume(selector) => {
            let mut matches = list.iter().flatten().filter(|s| match selector {
                None => true,
                Some(Selector::Name(name)) => s.name == Some(name),
                Some(Selector::Number(number)) => s.number == number.get(),
            });

            // Looking at the first two matches distinguishes none, one,
            // and many. On ambiguity let the user choose explicitly.
            match (matches.next(), matches.next()) {
                (None, _) => Reply(LoginReply::Unavailable),
                (Some(shell), None) => Resume(shell.number),
                (Some(_), Some(_)) => Reply(LoginReply::Sessions(list)),
            }
        }
        SessionRequest::List => Reply(LoginReply::Sessions(list)),
        SessionRequest::Exec(_)
        | SessionRequest::Recover(..)
        | SessionRequest::Jobs(_)
        | SessionRequest::View(_) => Reply(LoginReply::Denied),
    }
}

/// Select a running shell for a shared read-only viewer. An active primary
/// driver does not block viewing. Ambiguous matches return the listing.
#[allow(clippy::result_large_err)]
pub fn select_view(list: SessionList, selector: Option<Selector>) -> Result<u8, LoginReply> {
    let mut matches = list.iter().flatten().filter(|s| match selector {
        None => true,
        Some(Selector::Name(name)) => s.name == Some(name),
        Some(Selector::Number(number)) => s.number == number.get(),
    });
    match (matches.next(), matches.next()) {
        (None, _) => Err(LoginReply::Unavailable),
        (Some(shell), None) => Ok(shell.number),
        (Some(_), Some(_)) => Err(LoginReply::Sessions(list)),
    }
}

/// One shell's activity clocks and ordered input sequence.
///
/// Supply monotonic times from a common origin. Screen pulls count as contact.
/// Only a completed keyboard record resets the idle clock. Continue to check
/// expiry after detach, even though the shell no longer accepts input.
pub struct Session {
    input: Duration,
    contact: Duration,
    probe: Duration,
    ended: Option<Duration>,
    accepted: u64,
    writing: Option<Zeroizing<Vec<u8>>>,
    written: usize,
}

impl Session {
    /// Start both clocks and a fresh input sequence at attachment.
    pub fn new(now: Duration) -> Self {
        Self {
            input: now,
            contact: now,
            probe: now,
            ended: None,
            accepted: 0,
            writing: None,
            written: 0,
        }
    }

    /// Record an authorized shell request, including a duplicate.
    pub fn contact(&mut self, now: Duration) {
        self.contact = now;
    }

    /// Time of the most recent authorized request or initial attachment.
    pub fn last_contact(&self) -> Duration {
        self.contact
    }

    /// True after the shell has exited and the host has drained its output.
    pub fn ended(&self) -> bool {
        self.ended.is_some()
    }

    /// Call once the shell has exited and on each subsequent poll. Close
    /// immediately without a viewer. Otherwise, allow up to five seconds
    /// to confirm the final screen, closing sooner upon confirmation.
    /// Drain the terminal first. A `true` return ends the wait. The host
    /// can also end it on a pull that acknowledges the final image.
    pub fn poll_exit(&mut self, now: Duration, attached: bool) -> bool {
        self.discard_input();
        let end = *self.ended.get_or_insert(now);
        !attached || now.saturating_sub(end) >= FINAL_SCREEN
    }

    /// Next scheduled call to [Self::expired] or [Self::poll_exit] in
    /// this session's clock. A worker exit, loss of the viewer, or final
    /// screen acknowledgment can still end the session sooner.
    pub fn deadline(&self) -> Duration {
        if let Some(end) = self.ended {
            return end.saturating_add(FINAL_SCREEN);
        }

        // A foreground probe needs both the idle interval and its own
        // backoff to elapse. Abandonment overrides either one.
        self.input
            .saturating_add(IDLE)
            .max(self.probe)
            .min(self.contact.saturating_add(ABANDONED))
    }

    /// After 24 hours idle, poll at most once per second for a return to
    /// the shell prompt. A foreground job or unknown foreground group can
    /// defer expiry until 48 hours without contact.
    ///
    /// Supply `Some(true)` when the shell owns the foreground process
    /// group, `Some(false)` for a different group, and `None` if unknown.
    /// This is a hint about activity. A running program may be silent,
    /// and a prompt may redraw itself while nobody is typing.
    pub fn expired(&mut self, now: Duration, foreground: impl FnOnce() -> Option<bool>) -> bool {
        if now.saturating_sub(self.contact) >= ABANDONED {
            return true;
        }

        // A screen pull refreshes contact but leaves the input clock
        // untouched. Only query the host once that second clock is due.
        if now.saturating_sub(self.input) < IDLE || now < self.probe {
            return false;
        }
        self.probe = now.saturating_add(Duration::from_secs(1));
        foreground() == Some(true)
    }

    /// Highest fully written keyboard record or successfully applied resize.
    pub fn accepted(&self) -> u64 {
        self.accepted
    }

    fn next(&self, seq: u64) -> bool {
        !self.ended() && self.accepted.checked_add(1) == Some(seq)
    }

    /// Queue the next keyboard record. Return true if a write can be tried.
    /// A retry may advance the original write but cannot replace its bytes.
    /// Always take the write slice from [`Self::pending`]. Keep polling for
    /// writable space even if the client sends no further packets.
    pub fn queue(&mut self, seq: u64, data: &[u8]) -> bool {
        if !self.next(seq) || !(1..=MAX_INPUT).contains(&data.len()) {
            return false;
        }
        self.writing
            .get_or_insert_with(|| Zeroizing::new(data.to_vec()));
        true
    }

    /// Bytes still to write, in order. The host must still hold a live grant.
    pub fn pending(&self) -> Option<&[u8]> {
        self.writing.as_ref().map(|data| &data[self.written..])
    }

    /// Commit a prefix of [`Self::pending`]. Zero indicates backpressure.
    /// Only completing the record allows the next sequence to proceed.
    ///
    /// # Errors
    /// Returns an error without advancing if no record is pending or
    /// `count` exceeds the remaining bytes.
    pub fn written(&mut self, count: usize, now: Duration) -> Result<()> {
        let Some(bytes) = self.pending() else {
            anyhow::bail!("no pending terminal input");
        };
        ensure!(
            count <= bytes.len(),
            "terminal write exceeded pending input"
        );

        // `bytes` is already the suffix. A full write here completes the
        // record even if earlier calls committed most of its contents.
        if count == bytes.len() {
            self.discard_input();
            self.accepted += 1;
            self.input = now;
        } else {
            self.written += count;
        }
        Ok(())
    }

    /// A partial record may already have affected the foreground process.
    /// Check this before retiring a writer and discarding its suffix.
    pub fn partial_input(&self) -> bool {
        self.written != 0
    }

    /// On retirement, forget any unwritten suffix and its write cursor.
    pub fn discard_input(&mut self) {
        let record = self.writing.take();
        self.written = 0;
        Self::wipe_record(record);
    }

    // Keep the ownership transfer separate from the wipe. The full-length
    // proofs check removal and cursor reset, then stop at this destructor.
    fn wipe_record(record: Option<Zeroizing<Vec<u8>>>) {
        drop(record);
    }

    /// Apply a resize only if it is next in the shared input sequence.
    /// A pending keyboard write owns that sequence until it finishes.
    /// Read [`Self::accepted`] for the ACK, since ignored resizes also
    /// return `Ok(())`.
    ///
    /// # Errors
    /// Propagates an error from `apply` without advancing the sequence.
    pub fn resize(
        &mut self,
        seq: u64,
        cols: u16,
        rows: u16,
        apply: impl FnOnce(u16, u16) -> Result<()>,
    ) -> Result<()> {
        if self.next(seq) && self.writing.is_none() && valid_size(cols, rows) {
            apply(cols, rows)?;
            self.accepted = seq;
        }
        Ok(())
    }
}

#[cfg(kani)]
mod input_proofs;

#[cfg(kani)]
mod state_proofs;

#[cfg(test)]
mod tests {
    use super::*;
    use shellguard_protocol::{MAX_SHELLS, SessionInfo};

    #[test]
    fn final_screen_wait_is_bounded_and_ends_input() {
        let mut shell = Session::new(Duration::ZERO);
        assert!(shell.queue(1, b"pending"));
        assert!(!shell.poll_exit(IDLE, true));
        assert!(shell.ended());
        assert!(shell.pending().is_none());
        assert!(!shell.queue(1, b"late"));
        assert!(!shell.poll_exit(IDLE + Duration::from_secs(4), true));
        assert!(shell.poll_exit(IDLE + Duration::from_secs(5), true));
        assert!(Session::new(Duration::ZERO).poll_exit(IDLE, false));
    }

    #[test]
    fn deadline_tracks_input_probes_abandonment_and_final_drain() -> Result<()> {
        let start = Duration::from_secs(5);
        let mut shell = Session::new(start);
        let idle = start + IDLE;
        assert_eq!(shell.deadline(), idle);
        shell.contact(idle);
        assert!(shell.queue(1, b"ok"));
        shell.written(1, idle)?;
        assert_eq!(shell.deadline(), idle);
        assert!(!shell.expired(idle, || Some(false)));
        assert_eq!(shell.deadline(), idle + Duration::from_secs(1));
        shell.written(1, idle)?;
        assert_eq!(shell.deadline(), idle + IDLE);

        let end = idle + ABANDONED;
        let now = end - Duration::from_millis(20);
        assert!(!shell.expired(now, || None));
        assert_eq!(shell.deadline(), end);
        assert!(!shell.poll_exit(now, true));
        assert_eq!(shell.deadline(), now + FINAL_SCREEN);
        assert!(!shell.poll_exit(end, true));
        assert_eq!(shell.deadline(), now + FINAL_SCREEN);

        let mut late = Session::new(Duration::MAX);
        assert_eq!(late.deadline(), Duration::MAX);
        assert!(!late.poll_exit(Duration::MAX, true));
        assert_eq!(late.deadline(), Duration::MAX);
        Ok(())
    }

    #[test]
    fn retries_preserve_the_original_suffix_and_sequence() -> Result<()> {
        let mut shell = Session::new(Duration::ZERO);
        assert!(!shell.queue(0, b"zero"));
        assert!(!shell.queue(2, b"early"));
        assert!(!shell.queue(1, b""));
        assert!(!shell.queue(1, &[0; MAX_INPUT + 1]));
        assert!(shell.queue(1, b"record"));
        shell.written(2, Duration::ZERO)?;
        shell.written(0, Duration::ZERO)?;
        assert!(shell.queue(1, b"different"));
        assert_eq!(shell.pending(), Some(b"cord".as_slice()));
        shell.resize(1, 80, 24, |_, _| unreachable!())?;
        assert!(shell.written(5, Duration::ZERO).is_err());
        assert_eq!(shell.accepted(), 0);
        shell.written(4, Duration::ZERO)?;
        assert!(shell.pending().is_none());
        assert_eq!(shell.accepted(), 1);
        assert!(!shell.queue(1, b"late"));
        shell.resize(2, 0, 24, |_, _| unreachable!())?;
        assert!(
            shell
                .resize(2, 80, 24, |_, _| anyhow::bail!("resize"))
                .is_err()
        );
        assert_eq!(shell.accepted(), 1);
        shell.resize(2, 80, 24, |_, _| Ok(()))?;
        assert_eq!(shell.accepted(), 2);
        Ok(())
    }

    #[test]
    fn only_a_complete_keyboard_record_defers_idle_expiry() -> Result<()> {
        for count in [0, 1, 2] {
            let mut shell = Session::new(Duration::ZERO);
            shell.resize(1, 80, 24, |_, _| Ok(()))?;
            shell.contact(IDLE);
            assert!(shell.queue(2, b"ok"));
            shell.written(count, IDLE)?;
            assert_eq!(shell.expired(IDLE, || Some(true)), count != 2);
        }
        Ok(())
    }

    #[test]
    fn a_live_attachment_cannot_be_replaced() {
        let mut list = [None; MAX_SHELLS];
        list[0] = Some(SessionInfo {
            number: 1,
            name: Some("build".parse().unwrap()),
            attached: true,
        });
        for request in [
            SessionRequest::New(None),
            SessionRequest::Resume(None),
            SessionRequest::Resume(Some("build".parse().unwrap())),
        ] {
            assert_eq!(select(list, request), Decision::Reply(LoginReply::Busy));
        }
        assert_eq!(
            select(list, SessionRequest::List),
            Decision::Reply(LoginReply::Sessions(list))
        );
    }

    #[test]
    fn a_failed_resume_never_creates_a_shell() {
        let list = [None; MAX_SHELLS];
        for selector in [
            None,
            Some("build".parse().unwrap()),
            Some("2".parse().unwrap()),
        ] {
            assert_eq!(
                select(list, SessionRequest::Resume(selector)),
                Decision::Reply(LoginReply::Unavailable)
            );
        }
        assert_eq!(
            select(list, SessionRequest::New(None)),
            Decision::Start(1, None)
        );
    }

    #[test]
    fn pulls_do_not_keep_an_idle_prompt_alive() {
        let start = Duration::ZERO;
        let mut activity = Session::new(start);
        assert!(!activity.expired(start + IDLE - Duration::from_secs(1), || unreachable!()));
        activity.contact(start + IDLE);
        assert!(activity.expired(start + IDLE, || Some(true)));
    }

    #[test]
    fn a_silent_foreground_job_gets_a_bounded_extension() {
        let start = Duration::ZERO;
        for state in [Some(false), None] {
            let mut activity = Session::new(start);
            assert!(!activity.expired(start + IDLE, || state));
            assert!(!activity.expired(start + ABANDONED - Duration::from_secs(1), || state));
            assert!(activity.expired(start + ABANDONED, || unreachable!()));
        }
    }

    #[test]
    fn returning_to_the_prompt_after_the_deadline_expires_the_shell() {
        let start = Duration::ZERO;
        let mut activity = Session::new(start);
        assert!(!activity.expired(start + IDLE, || Some(false)));
        assert!(activity.expired(start + IDLE + Duration::from_secs(1), || Some(true)));
    }

    #[test]
    fn select_view_allows_attached_shells_and_reports_ambiguity() {
        let mut list = [None; MAX_SHELLS];
        assert_eq!(select_view(list, None), Err(LoginReply::Unavailable));
        list[0] = Some(SessionInfo {
            number: 1,
            name: Some("build".parse().unwrap()),
            attached: true,
        });
        assert_eq!(
            select(list, SessionRequest::View(None)),
            Decision::Reply(LoginReply::Denied)
        );
        assert_eq!(select_view(list, None), Ok(1));
        assert_eq!(select_view(list, Some("build".parse().unwrap())), Ok(1));
        assert_eq!(select_view(list, Some("1".parse().unwrap())), Ok(1));
        assert_eq!(
            select_view(list, Some("missing".parse().unwrap())),
            Err(LoginReply::Unavailable)
        );
        list[1] = Some(SessionInfo {
            number: 2,
            name: Some("logs".parse().unwrap()),
            attached: false,
        });
        assert_eq!(select_view(list, None), Err(LoginReply::Sessions(list)));
        assert_eq!(select_view(list, Some("logs".parse().unwrap())), Ok(2));
        assert_eq!(select_view(list, Some("1".parse().unwrap())), Ok(1));
    }
}
