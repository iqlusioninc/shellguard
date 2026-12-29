# iq-vt100

[![Crates.io](https://img.shields.io/crates/v/iq-vt100.svg)](https://crates.io/crates/iq-vt100)
[![Documentation](https://docs.rs/iq-vt100/badge.svg)](https://docs.rs/iq-vt100)
[![CI](https://github.com/iqlusioninc/shellguard/actions/workflows/iq-vt100.yml/badge.svg?branch=main)](https://github.com/iqlusioninc/shellguard/actions/workflows/iq-vt100.yml)
[![MSRV](https://img.shields.io/crates/msrv/iq-vt100.svg)](https://github.com/iqlusioninc/shellguard/blob/main/iq-vt100/Cargo.toml)
[![License](https://img.shields.io/crates/l/iq-vt100.svg)](https://github.com/iqlusioninc/shellguard/blob/main/iq-vt100/LICENSE)

ShellGuard's terminal parser turns a stream of bytes into a screen of
styled cells, a cursor, and optional scrollback. The
[daemon](https://github.com/iqlusioninc/shellguard/blob/main/sgd/src/server/terminals/pty.rs)
uses the screen to repaint a terminal after reconnecting. It serves
[history](https://github.com/iqlusioninc/shellguard/blob/main/sgd/src/server/terminals/pty/history.rs)
separately so a reader can scroll back without moving the live viewport.

## Parse terminal output

The Cargo package is `iq-vt100`. Use `vt100` in Rust code.

```toml
[dependencies]
vt100 = { package = "iq-vt100", version = "0.1.0" }
```

Starting with 0.1.0, ShellGuard versions `iq-vt100` independently of
upstream `vt100`. If you used the earlier 0.18.x releases, change the
version in your manifest as shown above. The Rust import stays `vt100`.

Keep one parser per terminal. Pass each read directly to `Parser::process`,
even if it ends partway through a UTF-8 character or escape sequence.

```rust
use vt100::{Color, Parser};

let mut parser = Parser::new(Parser::DEFAULT_ROWS, Parser::DEFAULT_COLS, 1_000);
parser.process(b"build: \x1b[3");
parser.process(b"2mok\x1b[m");

let screen = parser.screen();
assert_eq!(screen.contents(), "build: ok");
assert_eq!(screen.cell(0, 7).unwrap().fgcolor(), Color::Idx(2));
```

`Screen::contents()` returns plain text. Use `contents_formatted()` to
redraw the visible screen or `contents_diff(&previous)` when the viewer
already has the previous screen at the same size. Both contain terminal
escape sequences.

The parser leaves host operations to the application. For example,
clipboard requests call methods on `Callbacks` that do nothing by
default. Treat requests from terminal output as untrusted.

The parser drops OSC callbacks with more than 1,024 bytes of parameter
data (including the command number, excluding separators) or more than
15 fields. This avoids dispatching a truncated prefix as a valid request.
Only BEL or a complete ST terminates a request. The in-tree decoder uses
fixed arrays for OSC fields, CSI parameters, and partial UTF-8. It skips
unsupported control strings. The same storage limits apply with or without
the standard library.

CSI has room for 32 numbers, including colon-separated subparameters,
and two intermediate bytes, including a private prefix. Decimal values
saturate at 65,535. Extra parameters or intermediates beyond these storage
limits discard the command.

The parser also checks the number of parameters for each operation.
For example, `CSI 5 A` moves up five rows. The trailing semicolon in
`CSI 5 ; A` adds an empty second parameter, so the parser calls
`Callbacks::unhandled_csi` and leaves the cursor in place. Only SGR
accepts colon-separated subparameters.

Control strings use the seven-bit string terminator (ESC followed by
backslash). A raw `0x9c` inside a device control string (DCS) is data,
since it can be part of a UTF-8 character.

The build runs `unicode-width` on the host to produce compact tables for
scalar widths and presentation selectors. A glyph occupies at most two
columns. This is a cell model with limited combining marks, not a general
implementation of Unicode grapheme segmentation.

Use `Parser::process_until` to check a cooperative deadline after each input
byte and after each batch of up to 32 repeated characters. A yield can leave
pending work even at the end of a read. Resume with the unread suffix before
waiting for more input. Other terminal commands and callbacks still run to
completion. `Parser::process` remains synchronous.

The library supports Rust 1.85. Disable default features to use `no_std`
with `alloc`. The optional `embedded-io` feature adds `Write` and
`WriteReady` implementations for the default parser.

Choose dimensions and history limits that fit your memory budget. The
grid, history, and rendered strings allocate. Application callbacks can
also allocate or panic. See the [verification notes](https://github.com/iqlusioninc/shellguard/blob/main/docs/KANI.md#terminal-emulator)
for the bounds of the Kani checks and the release symbol check.

## Read scrollback

The last argument to `Parser::new` limits how many rows the primary
screen retains above the live grid. `Parser::default()` retains none.
The alternate screen always has empty history.

`Screen::history()` borrows retained rows, oldest first. This example
formats the newest 50 rows in display order. Reuse the capture state
across rows to preserve soft wraps and changes in text style.

```rust
fn latest_rows(screen: &vt100::Screen) -> Result<String, std::fmt::Error> {
    let history = screen.history();
    let start = history.len().saturating_sub(50);
    let mut text = String::new();
    let mut state = vt100::capture::BasicFormattedCaptureState::default();
    for row in history.iter().skip(start) {
        row.write_formatted_basic(&mut text, &mut state)?;
    }
    Ok(text)
}
```

For a grid renderer, `row.cells()` borrows the stored cells. A row may
omit trailing blanks or exceed the current width after a resize.
`row.wrapped()` indicates that the text continues onto the next row,
which may be the first row of the live screen.

Row indexes can change as output arrives or the terminal resizes.
`Callbacks::on_scroll` reports rows as the parser discards them.
If you cache rows, use `Callbacks::history_cleared` to invalidate the
cache when the parser erases primary scrollback or resets the terminal.
A single call to `Parser::process` can clear history and refill it to
the same length. Direct calls to `Screen::clear_scrollback` bypass
callbacks, so clear the cache yourself in that case.

## Development

Run the parser tests from the ShellGuard workspace root.

```sh
cargo test --locked -p iq-vt100
cargo test --locked -p iq-vt100 --no-default-features
cargo test --locked -p iq-vt100 --no-default-features --features embedded-io --test write
```

Each line of a `tests/data/fixtures/*.in` file describes one input chunk.
The corresponding numbered pair records the exact bytes (`.typescript`)
and expected screen (`.json`). Review changes to both when updating a
recording. For changes to wrapping, resizing, or scrollback, also run
`cargo test --locked -p sgd` to check what a remote viewer receives.

## License and provenance

Jesse Luehrs wrote the original [`vt100`](https://github.com/doy/vt100-rust)
library. This crate retains its [MIT license](https://github.com/iqlusioninc/shellguard/blob/main/iq-vt100/LICENSE)
and copyright notice.

The first `iq-vt100` release, 0.18.0, combined upstream `vt100` 0.18.1
at `fb0f54ec7222f4805f33cd3ca530229e0a0fe6ad` with
[replghost's wrapping fix](https://github.com/doy/vt100-rust/pull/56)
for wide emoji. When a variation selector widens a glyph at the
right margin, the parser preserves the glyph and its attributes across
the scroll. A one-column screen has no room for the widened glyph.

[ShellGuard PR #65](https://github.com/iqlusioninc/shellguard/pull/65)
imported a snapshot of `iq-vt100` 0.18.2 from `iqlusioninc/vt100-rust`
at `c9a17f4976db9b4c07c45193f6c6ed7959fee179`. Development continues
in the ShellGuard workspace.
