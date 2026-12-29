#!/usr/bin/env bash
# Compile real non-test callers in both adapters. Do not enable cfg(test) fixtures
# or accept a build failure unrelated to the operation under test.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R Cargo.toml Cargo.lock cap-async shellguard shellguard-client shellguard-network shellguard-protocol shellguard-server sgd "$work/"
# The daemon needs the parser library, but none of its terminal recordings.
mkdir "$work/iq-vt100"
cp -R iq-vt100/Cargo.toml iq-vt100/build.rs iq-vt100/src iq-vt100/ci "$work/iq-vt100/"
cd "$work"

check_callers() {
    local package=$1 root=$2 target=$3 code
    shift 3
    local caller="$package/src/caller.rs" cases="$package/tests/authority"
    local check=(cargo check --locked --all-features -p "$package" "$target")
    cp "$package/src/$root" original.rs
    if [[ $root == server.rs ]]; then
        cases+="/terminals"
    fi
    printf '\n#[path = "caller.rs"]\nmod caller;\n' >> "$package/src/$root"
    cp "$cases/valid.rs" "$caller"
    "${check[@]}"

    # Compile each class separately. Type errors can prevent rustc from
    # running later passes such as borrow checking and privacy checking.
    for code in "$@"; do
        sed "/\/\/~ E/ { /$code/!s|.*||; }" "$cases/invalid.rs" > "$caller"
        if "${check[@]}" --message-format=json > build.json 2> build.log; then
            echo "unexpected success for $code" >&2
            exit 1
        fi
        # Compare primary source lines so two diagnostics for one misuse
        # cannot make up for a missing rejection elsewhere.
        grep -n "//~ $code" "$caller" | cut -d: -f1 > expected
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
        echo "Checked $(wc -l < actual) rejections for $code in $package"
    done
    mv original.rs "$package/src/$root"
}

check_callers sgd main.rs --bin=sgd E0423 E0451 E0599 E0616 E0624 E0308 E0382
# A new handler below server also sees private names from the parent.
check_callers sgd server.rs --bin=sgd E0603 E0616 E0624 E0308 E0599 E0382
# Test both the private grant and the narrower file API from the transfer module.
check_callers shellguard-network transfer.rs --lib E0277 E0451 E0599 E0616 E0308 E0382
