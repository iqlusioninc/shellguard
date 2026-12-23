//! Exercise local workflow authoring through the JSON and SSH codecs.

use anyhow::Result;
use shellguard_protocol::workflow::Plan;

#[test]
fn json_plan_round_trips_through_ssh_strings() -> Result<()> {
    let plan: Plan = serde_json::from_str(
        r#"{
            "name": "CI",
            "steps": [
                { "name": "Check", "argv": ["/usr/bin/cargo", "check", "--locked"] },
                { "name": "Test", "argv": ["/usr/bin/cargo", "test", "--locked"] }
            ]
        }"#,
    )?;

    let mut bytes = plan.to_bytes()?;
    assert!(Plan::from_bytes(&bytes)? == plan);

    // A valid prefix cannot stand in for the entire submitted plan.
    bytes.push(0);
    assert!(Plan::from_bytes(&bytes).is_err());
    Ok(())
}

#[test]
fn unknown_json_fields_are_rejected_at_both_levels() {
    for json in [
        r#"{"name":"CI","retry":2,"steps":[{"name":"Test","argv":["/bin/true"]}]}"#,
        r#"{"name":"CI","steps":[{"name":"Test","argv":["/bin/true"],"retry":2}]}"#,
    ] {
        assert!(serde_json::from_str::<Plan>(json).is_err());
    }
}
