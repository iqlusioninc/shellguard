#!/usr/bin/env bash
# Run from a checkout with Kani 0.68.0 and jq installed. See docs/KANI.md.
set -euo pipefail
cd "$(dirname "$0")/.."
reports=$(mktemp -d)
trap 'rm -rf -- "$reports"' EXIT

# Kani can report success even if a cover property has become impossible.
# Check every harness and keep a floor on the number discovered in each run.
verify() {
    local report="$reports/$1.json" minimum=$2 covers=$3
    shift 3
    "$@" --output-format terse -Z unstable-options --export-json "$report"
    jq -er --argjson minimum "$minimum" --argjson covers "$covers" '
        .verification_results.summary as $s |
        [.property_details[].property_details] as $p |
        ([$p[].satisfied] | add) as $n |
        if $s.status == "completed" and $s.executed >= $minimum and
           $s.successful == $s.total_harnesses and $s.executed == ($p | length) and
           $n >= $covers and all($p[];
               .passed > 0 and .failed == 0 and .undetermined == 0 and
               .solver_error == 0 and .satisfied > 0 and .unsatisfiable == 0)
        then "\($s.executed)/\($s.total_harnesses) passed, all \($n) cover properties satisfied"
        else error("Incomplete verification or unreachable cover property in " + input_filename)
        end
    ' "$report"
}

verify launch 1 2 kani sgd/src/worker/launch.rs
verify libraries 7 19 cargo kani --lib --no-default-features \
    -p shellguard-protocol -p shellguard-server -Z stubbing
