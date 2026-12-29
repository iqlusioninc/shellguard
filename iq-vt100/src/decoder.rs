//! A streaming decoder for the seven-bit VT controls used by `ShellGuard`.
//!
//! The states follow [Paul Williams' DEC parser](https://vt100.net/emu/dec_ansi_parser).
//! Ground text is UTF-8. OSC accepts BEL or a complete ESC backslash.
//! Unsupported strings are skipped without storing their contents.
//!
//! Every step consumes one byte. The decoder owns the incomplete sequence,
//! and only a complete command borrows parameter slices for dispatch. The
//! grid and callbacks live on the other side of this boundary.

use crate::screen::WrappedScreen;

const ESC: u8 = 0x1b;
const BEL: u8 = 0x07;
const CAN: u8 = 0x18;
const SUB: u8 = 0x1a;

// Counts exclude semicolons. For CSI, colon-separated subparameters share
// one field and each occupies one of the 32 numeric slots.
type Osc = Fields<u8, 1024, 15>;
type Csi = Fields<u16, 32, 32>;

struct Fields<T, const N: usize, const F: usize> {
    data: [T; N],
    len: usize,
    ends: [usize; F],
    separators: usize,
}

impl<T: Default + Copy, const N: usize, const F: usize> Default for Fields<T, N, F> {
    fn default() -> Self {
        Self {
            data: [T::default(); N],
            len: 0,
            ends: [0; F],
            separators: 0,
        }
    }
}

impl<T, const N: usize, const F: usize> Fields<T, N, F> {
    fn clear(&mut self) {
        self.len = 0;
        self.separators = 0;
    }

    fn push(&mut self, value: T) -> bool {
        let Some(slot) = self.data.get_mut(self.len) else {
            return false;
        };
        *slot = value;
        self.len = self.len.saturating_add(1);
        true
    }

    fn separate(&mut self) -> bool {
        // Always leave space for the field after the final semicolon.
        if self.separators >= F.saturating_sub(1) {
            return false;
        }
        let Some(end) = self.ends.get_mut(self.separators) else {
            return false;
        };
        *end = self.len;
        self.separators = self.separators.saturating_add(1);
        true
    }

    // Each separator ends one field and starts the next one. The final
    // field ends at the current length, including an empty trailing field.
    fn field(&self, index: usize) -> Option<&[T]> {
        let ends = self.ends.get(..self.separators)?;
        let start = match index.checked_sub(1) {
            Some(previous) => *ends.get(previous)?,
            None => 0,
        };
        let end = ends.get(index).copied().unwrap_or(self.len);
        self.data.get(..self.len)?.get(start..end)
    }

    fn slices<'a>(&'a self, out: &'a mut [&'a [T]; F]) -> Option<&'a [&'a [T]]> {
        let fields = out.get_mut(..=self.separators)?;
        for (index, slot) in fields.iter_mut().enumerate() {
            *slot = self.field(index)?;
        }
        Some(fields)
    }
}

impl Csi {
    fn number(&mut self, byte: u8) -> bool {
        match byte {
            b';' => self.separate() && self.push(0),
            b':' => self.push(0),
            b'0'..=b'9' => {
                let Some(value) = self.data.get_mut(..self.len).and_then(<[_]>::last_mut) else {
                    return false;
                };
                let digit = u16::from(byte - b'0');
                *value = value.saturating_mul(10).saturating_add(digit);
                true
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
enum State {
    #[default]
    Ground,
    Escape,
    EscapeIntermediate,
    EscapeIgnore,
    CsiEntry,
    CsiParam,
    CsiIntermediate,
    CsiIgnore,
    Osc,
    OscEscape,
    OscIgnore,
    DcsEntry,
    DcsData,
    IgnoreString,
}

#[derive(Default)]
pub struct Decoder {
    state: State,
    utf8: Utf8,
    intermediate: [u8; 2],
    count: usize,
    csi: Csi,
    osc: Osc,
}

// The sequence that begins with a non-ASCII byte can require at most
// three more bytes. A bad continuation belongs to the next character or
// control, so report the broken prefix and process this byte once more.
#[derive(Default)]
struct Utf8 {
    bytes: [u8; 4],
    len: usize,
}

impl Utf8 {
    fn push(&mut self, byte: u8) -> Result<Option<char>, ()> {
        let Some(slot) = self.bytes.get_mut(self.len) else {
            self.len = 0;
            return Err(());
        };
        *slot = byte;
        let bytes = self.bytes.get(..=self.len).ok_or(())?;
        self.len = 0;
        match core::str::from_utf8(bytes) {
            Ok(text) => Ok(text.chars().next()),
            Err(e) if e.error_len().is_none() && e.valid_up_to() == 0 && bytes.len() < 4 => {
                self.len = bytes.len();
                Ok(None)
            }
            Err(_) => Err(()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    None,
    Control,
    Escape,
    Csi,
    Osc,
    Text,
}

impl Decoder {
    pub(crate) fn advance<CB: crate::Callbacks>(
        &mut self,
        screen: &mut WrappedScreen<CB>,
        byte: u8,
    ) {
        if self.utf8.len != 0 {
            match self.utf8.push(byte) {
                Ok(Some(c)) => return screen.print(c),
                Ok(None) => return,
                Err(()) => screen.print(char::REPLACEMENT_CHARACTER),
            }
        }

        // The command fields remain borrowed only until this dispatch ends.
        let action = self.step(byte);
        let intermediates = self.intermediate.get(..self.count).unwrap_or_default();
        match action {
            Action::None => {}
            Action::Control => screen.execute(byte),
            Action::Text if byte.is_ascii() => screen.print(char::from(byte)),
            Action::Text => {
                if self.utf8.push(byte).is_err() {
                    screen.print(char::REPLACEMENT_CHARACTER);
                }
            }
            Action::Escape => screen.esc_dispatch(intermediates, byte),
            Action::Csi => {
                let mut fields = [&[][..]; 32];
                if let Some(params) = self.csi.slices(&mut fields) {
                    screen.csi_dispatch(params, intermediates, char::from(byte));
                }
            }
            Action::Osc => {
                let mut fields = [&[][..]; 15];
                if let Some(params) = self.osc.slices(&mut fields) {
                    screen.osc_dispatch(params);
                }
            }
        }
    }

    fn collect(&mut self, byte: u8, next: State, overflow: State) {
        if let Some(slot) = self.intermediate.get_mut(self.count) {
            *slot = byte;
            self.count += 1;
            self.state = next;
        } else {
            self.state = overflow;
        }
    }

    fn finish(&mut self, action: Action) -> Action {
        self.state = State::Ground;
        action
    }

    // Handle cancellation before dispatch. ESC inside OSC starts a fresh
    // escape unless its very next byte completes the string terminator.
    fn step(&mut self, byte: u8) -> Action {
        use State::{
            CsiEntry, CsiIgnore, CsiIntermediate, CsiParam, DcsData, DcsEntry, Escape,
            EscapeIgnore, EscapeIntermediate, Ground, IgnoreString, OscEscape, OscIgnore,
        };

        if self.state == OscEscape {
            if byte == b'\\' {
                return self.finish(Action::Osc);
            }
            self.state = Escape;
        }
        match byte {
            CAN | SUB => return self.finish(Action::Control),
            ESC => {
                self.count = 0;
                self.state = if self.state == State::Osc {
                    OscEscape
                } else {
                    Escape
                };
                return Action::None;
            }
            _ => {}
        }

        // A raw 0x9c can be a UTF-8 continuation byte inside DCS data.
        // Only the seven-bit ST (ESC followed by backslash) ends a DCS
        // normally. ESC, CAN, and SUB are handled above.
        match (self.state, byte) {
            (Ground, 0..=0x1f | 0x80..=0x9f) => return Action::Control,
            (Ground, _) => return Action::Text,
            (State::Osc, BEL) => return self.finish(Action::Osc),
            (OscIgnore, BEL) | (EscapeIgnore, 0x30..=0x7e) | (CsiIgnore, 0x40..=0x7e) => {
                self.state = Ground;
            }
            (State::Osc, 0x20..=0xff) => {
                let stored = if byte == b';' {
                    self.osc.separate()
                } else {
                    self.osc.push(byte)
                };
                if !stored {
                    self.state = OscIgnore;
                }
            }
            (DcsEntry, 0x40..=0x7e) => self.state = DcsData,
            (State::Osc | OscIgnore | DcsEntry | DcsData | IgnoreString, _) => {}
            (_, 0..=0x1f) => return Action::Control,
            // Escape and CSI syntax is seven-bit. Ignoring high bytes
            // would splice the surrounding bytes into a different command.
            (Escape | EscapeIntermediate, 0x80..=0xff) => self.state = EscapeIgnore,
            (Escape, b'[') => {
                self.csi.clear();
                // Every CSI has a first number, defaulting to zero.
                self.state = if self.csi.push(0) {
                    CsiEntry
                } else {
                    CsiIgnore
                };
            }
            (Escape, b']') => {
                self.osc.clear();
                self.state = State::Osc;
            }
            (Escape, b'P') => self.state = DcsEntry,
            (Escape, b'X' | b'^' | b'_') => self.state = IgnoreString,
            (Escape | EscapeIntermediate, 0x20..=0x2f) => {
                self.collect(byte, EscapeIntermediate, EscapeIgnore);
            }
            (Escape | EscapeIntermediate, 0x30..=0x7e) => return self.finish(Action::Escape),
            (CsiEntry, 0x3c..=0x3f) => self.collect(byte, CsiParam, CsiIgnore),
            (CsiEntry | CsiParam, 0x30..=0x3b) => {
                self.state = if self.csi.number(byte) {
                    CsiParam
                } else {
                    CsiIgnore
                };
            }
            (CsiEntry | CsiParam | CsiIntermediate, 0x20..=0x2f) => {
                self.collect(byte, CsiIntermediate, CsiIgnore);
            }
            (CsiParam | CsiIntermediate, 0x30..=0x3f)
            | (CsiEntry | CsiParam | CsiIntermediate, 0x80..=0xff) => self.state = CsiIgnore,
            (CsiEntry | CsiParam | CsiIntermediate, 0x40..=0x7e) => {
                return self.finish(Action::Csi);
            }
            _ => {}
        }
        Action::None
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // Only the field boundaries influence slicing. Allow unordered or
    // stale ends, even those a successful decode could never produce.
    // For an arbitrary output field, check its length against the two
    // adjacent boundaries. The last field ends at the full payload length.
    fn check_field<T, const N: usize, const F: usize>(mut fields: Fields<T, N, F>) {
        fields.len = kani::any();
        fields.separators = kani::any();
        fields.ends = kani::any();
        kani::assume(fields.len <= N && fields.separators < F);
        let index: usize = kani::any();
        let result = fields.field(index);
        if index > fields.separators {
            assert!(result.is_none());
            return;
        }
        let start = if index == 0 {
            0
        } else {
            fields.ends[index - 1]
        };
        let end = if index == fields.separators {
            fields.len
        } else {
            fields.ends[index]
        };
        assert_eq!(result.is_some(), start <= end && end <= fields.len);
        if let Some(part) = result {
            assert_eq!(part.len(), end - start);
        }
        kani::cover!(result.is_some() && index == F - 1 && fields.len == N);
        kani::cover!(result.is_none() && start > end);
    }

    #[kani::proof]
    fn osc_field_matches_its_boundaries() {
        check_field(Osc::default());
    }

    #[kani::proof]
    fn csi_field_matches_its_boundaries() {
        check_field(Csi::default());
    }

    // Prove one transition from every state and legal buffer occupancy.
    // Only the previous numeric value can influence a write. The other
    // stored bytes are not read until a completed command is dispatched.
    #[kani::proof]
    fn each_byte_preserves_decoder_bounds() {
        let mut decoder = Decoder::default();
        let state: State = kani::any();
        decoder.state = state;
        decoder.count = kani::any();
        decoder.csi.len = kani::any();
        decoder.csi.separators = kani::any();
        decoder.csi.data = kani::any();
        decoder.osc.len = kani::any();
        decoder.osc.separators = kani::any();
        let bounded = |d: &Decoder| {
            d.count <= 2
                && d.csi.len <= 32
                && d.csi.separators < 32
                && d.osc.len <= 1024
                && d.osc.separators < 15
        };
        kani::assume(bounded(&decoder));
        let byte: u8 = kani::any();
        let action = decoder.step(byte);
        assert!(bounded(&decoder));
        let complete =
            (state == State::Osc && byte == BEL) || (state == State::OscEscape && byte == b'\\');
        assert!((action == Action::Osc) == complete);
        if matches!(state, State::CsiIgnore | State::OscIgnore) {
            assert!(!matches!(action, Action::Csi | Action::Osc));
        }
        if byte >= 0x80 {
            if matches!(
                state,
                State::CsiEntry | State::CsiParam | State::CsiIntermediate
            ) {
                assert!(action == Action::None && decoder.state == State::CsiIgnore);
            }
            if matches!(state, State::Escape | State::EscapeIntermediate) {
                assert!(action == Action::None && decoder.state == State::EscapeIgnore);
            }
        }
        if matches!(byte, CAN | SUB) {
            assert!(action == Action::Control && decoder.state == State::Ground);
        }
        kani::cover!(complete && decoder.osc.len == 1024);
        kani::cover!(state == State::Osc && decoder.state == State::OscIgnore && byte == b';');
        kani::cover!(state == State::CsiParam && decoder.state == State::CsiIgnore && byte == b':');
        if state == State::DcsData && byte >= 0x80 {
            assert!(action == Action::None && decoder.state == State::DcsData);
        }
        kani::cover!(state == State::DcsData && byte == 0x9c);
    }

    // Check the UTF-8 staging window with arbitrary bytes, including stored
    // prefixes a well-formed stream could never produce.
    #[kani::proof]
    #[kani::unwind(6)]
    fn utf8_retains_only_incomplete_scalars() {
        let mut prefix = Utf8 {
            bytes: kani::any(),
            len: kani::any(),
        };
        kani::assume(prefix.len < 4);
        let byte: u8 = kani::any();
        let outcome = prefix.push(byte);
        assert!(prefix.len < 4);
        assert_eq!(prefix.len != 0, outcome == Ok(None));
        kani::cover!(prefix.len == 3);
        kani::cover!(outcome == Ok(Some(char::MAX)));
        kani::cover!(outcome.is_err() && byte == ESC);
    }
}
