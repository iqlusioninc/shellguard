//! Terminal emulation for [ShellGuard](https://github.com/iqlusioninc/shellguard),
//! published as `iq-vt100` and imported as `vt100`.
//!
//! Keep one [`Parser`] per terminal and pass each chunk of output to
//! [`Parser::process`]. The parser keeps partial UTF-8 characters and escape
//! sequences across calls. Read [`Screen::cell`] for individual cells or
//! [`Screen::contents`] for the visible text without formatting.
//!
//! # Repaint a terminal
//!
//! [`Screen::contents_formatted`] draws a complete screen. When a viewer
//! already displays a previous snapshot at the same size, use
//! [`Screen::contents_diff`] to send just the changes.
//!
//! ```
//! let mut parser = vt100::Parser::default();
//! parser.process(b"this text is \x1b[3");
//! parser.process(b"1mRED\x1b[m");
//! assert_eq!(
//!     parser.screen().cell(0, 13).unwrap().fgcolor(),
//!     vt100::Color::Idx(1),
//! );
//!
//! let screen = parser.screen().clone();
//! parser.process(b"\x1b[3D\x1b[32mGREEN");
//! assert_eq!(
//!     parser.screen().contents_formatted(),
//!     "\x1b[?25h\x1b[m\x1b[H\x1b[Jthis text is \x1b[32mGREEN",
//! );
//! assert_eq!(
//!     parser.screen().contents_diff(&screen),
//!     "\x1b[1;14H\x1b[32mGREEN",
//! );
//! ```
//!
//! # Keep scrollback
//!
//! Pass a nonzero row limit to [`Parser::new`] to retain primary screen
//! history. [`Screen::history`] borrows the retained rows from oldest to
//! newest without changing the viewport. The alternate screen has no history.
//! Use [`Parser::new_with_callbacks`] to receive [`Callbacks::on_scroll`]
//! on eviction and [`Callbacks::history_cleared`] on an explicit scrollback
//! erase or terminal reset.

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(missing_docs)]
#![warn(clippy::cargo)]
#![warn(clippy::pedantic)]
#![warn(clippy::nursery)]
#![warn(clippy::as_conversions)]
#![warn(clippy::get_unwrap)]
#![allow(clippy::cognitive_complexity)]
#![allow(clippy::missing_const_for_fn)]
#![allow(clippy::similar_names)]
#![allow(clippy::struct_excessive_bools)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::type_complexity)]

#[macro_use]
extern crate alloc;

mod attrs;
mod callbacks;
pub mod capture;
mod cell;
mod decoder;
mod grid;
mod parser;
mod perform;
mod row;
mod screen;
mod term;
mod width;

pub use attrs::Color;
pub use callbacks::Callbacks;
pub use cell::Cell;
pub use grid::History;
pub use parser::Parser;
pub use screen::{CursorStyle, MouseProtocolEncoding, MouseProtocolMode, Screen};
