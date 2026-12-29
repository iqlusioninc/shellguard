#!/usr/bin/env bash
# Inspect the actual release archives, including generic code emitted by a caller.
set -euo pipefail
cd "$(dirname "$0")/../.."
symbols=$(mktemp)
trap 'rm -f -- "$symbols"' EXIT
release="${CARGO_TARGET_DIR:-target}/release"

check_terminal_symbols() {
    cargo build --locked --release -p iq-vt100 --lib --example consumer "$@"
    # Fail closed on stripped objects or an incompatible demangler.
    nm -C "$release/libvt100.rlib" > "$symbols"
    grep -Eq ' T .*vt100::screen::Screen.*::contents_diff' "$symbols"
    nm -C "$release/examples/libconsumer.rlib" >> "$symbols"
    grep -Fq ' T consumer::terminal' "$symbols"
    grep -Fq ' T consumer::resize' "$symbols"
    grep -Fq ' T consumer::consume' "$symbols"
    grep -Fq ' T consumer::repaint' "$symbols"
    grep -Fq ' T consumer::plain_rows' "$symbols"
    grep -Fq ' T consumer::formatted_rows' "$symbols"
    grep -Fq ' T consumer::diff_rows' "$symbols"
    if grep -E 'panic|begin_unwind|rust_begin_unwind|unwrap_failed|expect_failed|assert_failed|slice_.*fail|capacity_overflow' "$symbols"; then
        echo "Unexpected terminal panic reference in release archives" >&2
        exit 1
    fi
}

check_terminal_symbols --no-default-features
check_terminal_symbols --no-default-features --features embedded-io
check_terminal_symbols
check_terminal_symbols --all-features
