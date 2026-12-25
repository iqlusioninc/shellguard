#!/usr/bin/env bash
# Compile real non-test daemon callers. Do not enable cfg(test) fixtures
# or accept a build failure unrelated to the operation under test.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R Cargo.toml Cargo.lock shellguard shellguard-client shellguard-protocol shellguard-server shellguard-tailscale sgd "$work/"
cd "$work"
printf '\nmod caller;\n' >> sgd/src/main.rs
cp sgd/tests/authority/valid.rs sgd/src/caller.rs
cargo check --locked --all-features -p sgd --bin sgd

# Compile each class separately. Type errors can prevent rustc from
# running later passes such as borrow checking and privacy checking.
for code in E0423 E0451 E0599 E0616 E0624 E0308 E0382; do
    sed "/\/\/~ E/ { /$code/!s|.*||; }" sgd/tests/authority/invalid.rs > sgd/src/caller.rs
    if cargo check --locked --all-features -p sgd --bin sgd --message-format=json > build.json 2> build.log; then
        echo "unexpected success for $code" >&2
        exit 1
    fi
    # Compare primary source lines so two diagnostics for one misuse
    # cannot make up for a missing rejection elsewhere.
    grep -n "//~ $code" sgd/src/caller.rs | cut -d: -f1 > expected
    jq -r --arg code "$code" '
        select(.reason == "compiler-message" and .message.level == "error")
        | .message
        | if .code.code == $code then
            [.spans[] | select(.is_primary and (.file_name | endswith("src/caller.rs")))]
            | map(.line_start) | unique
            | if length == 1 then .[0] else "unexpected location" end
          else "unexpected error: " + (.code.code // .message) end
    ' build.json | sort -n > actual
    diff -u expected actual || {
        cat build.log >&2
        jq -r 'select(.reason == "compiler-message") | .message.rendered' build.json >&2
        exit 1
    }
    echo "Checked $(wc -l < actual) rejections for $code"
done
