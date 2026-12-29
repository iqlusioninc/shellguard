#!/usr/bin/env bash
# Run from a checkout with Kani 0.68.0 and jq installed. See docs/KANI.md.
set -euo pipefail
cd "$(dirname "$0")/.."
reports=$(mktemp -d)
trap 'rm -rf -- "$reports"' EXIT

# Kani can report success even if a cover property has become impossible.
# Match each harness and its cover count so an addition cannot mask a deletion.
verify() {
    local report="$reports/$1.json" expected=$2
    shift 2
    "$@" --output-format terse -Z unstable-options --export-json "$report"
    jq -er --argjson expected "$expected" '
        .verification_results.summary as $s |
        [.property_details[].property_details] as $p |
        (.property_details | map({key: .harness_id, value: .property_details.satisfied})
                           | from_entries) as $actual |
        if $actual != $expected then
            error("Expected \($expected), got \($actual) in " + input_filename)
        elif $s.status == "completed" and $s.executed == ($expected | length) and
           $s.successful == $s.total_harnesses and $s.executed == ($p | length) and
           all($p[];
               .passed > 0 and .failed == 0 and .undetermined == 0 and
               .solver_error == 0 and .satisfied > 0 and .unsatisfiable == 0)
        then "\($s.executed)/\($s.total_harnesses) passed, all \([$p[].satisfied] | add) cover properties satisfied"
        else error("Incomplete verification or unreachable cover property in " + input_filename)
        end
    ' "$report"
}

verify launch '{
    "a_spent_slot_stays_spent_and_never_becomes_local": 2
}' kani sgd/src/worker/launch.rs

verify libraries '{
    "firewall::proofs::rule_step_matches_shikaku": 5,
    "firewall::proofs::replacement_cannot_revive_an_attachment": 3,
    "handover::proofs::a_lost_reply_allows_only_the_two_adjacent_histories": 3,
    "jobs::proofs::command_reservation_respects_the_signed_budget": 3,
    "jobs::proofs::shell_retry_cannot_reopen_a_claim_even_after_retirement": 2,
    "jobs::proofs::start_consumes_only_the_exact_live_plan_once": 3,
    "jobs::proofs::status_requires_a_live_reader_at_query_and_delivery": 4,
    "jobs::proofs::status_retry_preserves_the_snapshot_but_rechecks_the_grant": 5,
    "login::proofs::shikaku::fixed_status_matches_relation": 3,
    "login::proofs::shikaku::first_release_and_immediate_retry": 9,
    "login::proofs::shikaku::observer_receipts_follow_the_live_grant": 6,
    "login::proofs::shikaku::retry_step_preserves_the_original_decision": 9,
    "login::proofs::status_does_not_change_owner_recovery": 7,
    "login::proofs::welcome_requires_current_certificate_when_recorded": 2,
    "login::proofs::welcome_retry_requires_the_original_live_exchange": 2,
    "login::proofs::observer_welcome_retry_requires_the_original_live_exchange": 2
}' cargo kani --lib --no-default-features \
    -p shellguard-protocol -p shellguard-server -Z stubbing

verify workflow '{
    "workflow::proofs::success_matches_shikaku": 6
}' cargo kani --lib --no-default-features -p shellguard-client --harness success_matches_shikaku

verify network '{
    "network::proofs::permissions_match_shikaku": 6,
    "network::proofs::effect_matches_shikaku": 12,
    "network::proofs::confirmed_matches_shikaku": 5,
    "network::proofs::live_matches_shikaku": 6,
    "network::proofs::tuples_match_shikaku": 7,
    "network::proofs::dial_claims_are_permanent_and_independent": 4
}' cargo kani --lib --no-default-features --features network \
    -p shellguard-protocol --harness network::proofs

verify resume '{
    "signals::resume::proofs::shikaku_matches_resume_transition": 5
}' cargo kani --lib --no-default-features --features terminal \
    -p shellguard-protocol --harness shikaku_matches_resume_transition

verify terminal '{
    "session::input_proofs::only_a_complete_record_advances_the_pty_ack": 7,
    "terminal::input_proofs::handover_retries_input_until_the_matching_ack": 5,
    "terminal::input_proofs::only_an_exact_final_receipt_confirms_pending_input": 5
}' cargo kani --lib --no-default-features --features terminal \
    -p shellguard-client -p shellguard-server --harness input_proofs -Z stubbing

verify lifetime '{
    "session::authority::proofs::effects_match_shikaku": 4,
    "session::authority::proofs::replacement_never_recovers_authority": 4
}' cargo kani --lib --no-default-features --features terminal \
    -p shellguard-server --harness session::authority::proofs

verify session '{
    "session::state_proofs::construction_starts_empty": 1,
    "session::state_proofs::contact_and_expiry_preserve_input": 5,
    "session::state_proofs::queue_admits_only_a_live_successor": 5,
    "session::state_proofs::write_preserves_the_cursor_or_completes_the_record": 5,
    "session::state_proofs::only_an_applied_resize_spends_a_sequence": 4,
    "session::state_proofs::discard_and_exit_retire_the_cursor": 4
}' cargo kani --lib --no-default-features --features terminal \
    -p shellguard-server --harness session::state_proofs -Z stubbing

verify detach '{
    "terminal::detach_proofs::detach_requires_an_empty_input_slot": 3,
    "terminal::detach_proofs::detach_retries_preserve_the_original_deadline": 6,
    "terminal::detach_proofs::only_a_matching_detached_receipt_confirms_detach": 9
}' cargo kani --lib --no-default-features --features terminal \
    -p shellguard-client --harness terminal::detach_proofs -Z stubbing

verify emulator '{
    "cell::proofs::placing_a_glyph_repairs_both_edges": 2,
    "cell::proofs::scalar_storage_preserves_flags_and_fits": 2,
    "grid::cursor::proofs::fit_matches_widened_sum": 2,
    "grid::cursor::proofs::pending_wrap_is_never_a_cell": 2,
    "grid::cursor::proofs::row_motion_accounts_for_every_line": 2,
    "decoder::proofs::csi_field_matches_its_boundaries": 2,
    "decoder::proofs::each_byte_preserves_decoder_bounds": 4,
    "decoder::proofs::osc_field_matches_its_boundaries": 2,
    "decoder::proofs::utf8_retains_only_incomplete_scalars": 3,
    "parser::proofs::repeat_batches_preserve_character_and_count": 2,
    "row::proofs::clipped_columns_match_intersection": 2,
    "row::proofs::erase_then_truncate_preserves_wide_pairs": 3,
    "width::proofs::every_scalar_has_a_bounded_width": 2
}' cargo kani --lib --no-default-features -p iq-vt100
