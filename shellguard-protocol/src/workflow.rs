//! A versioned, ordered plan of commands. Validate the entire plan before
//! starting the first step, including steps a preceding failure might skip.
//!
//! Write `S(x) = BE32(len(x)) || x` for an SSH string (RFC 4251, section 5).
//! Lengths count bytes and `||` denotes concatenation. Each list preserves
//! source order. Only the step count measures entries instead of bytes.
//!
//! ```text
//! plan = S("workflow-v1@shellguard.sh") || S(name) || BE32(n) || step_1 || ... || step_n
//! step = S(S(name) || S(S(program) || S(arg_1) || ... || S(arg_m)))
//! ```
//!
//! Every argument is UTF-8. An empty argument still contributes its four
//! length bytes, so it remains distinguishable from an omitted argument.
//! Step boundaries let the decoder reject stray fields inside any step.

use alloc::{string::String, vec::Vec};
use anyhow::{Result, ensure};
use serde::Deserialize;
use ssh_encoding::{Decode, Decoder, Encode};

/// Maximum byte length including all SSH framing.
pub const MAX_PLAN: usize = 20 * 1024;
/// Maximum number of commands in one plan.
pub const MAX_STEPS: usize = 16;
const MAX_ARGV: usize = 64;

/// A declarative workflow. Validate locally parsed input with [`Plan::to_bytes`].
#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// Printable ASCII label of 1 to 48 bytes.
    pub name: String,
    /// One to [`MAX_STEPS`] commands in execution order.
    pub steps: Vec<Step>,
}

/// A command with literal arguments. No shell expansion is implied.
#[derive(Deserialize, Encode, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
#[ssh(length_prefixed)]
pub struct Step {
    /// Printable ASCII label of 1 to 48 bytes, unique within this plan.
    pub name: String,
    /// Absolute program path followed by up to 63 arguments, all NUL-free.
    pub argv: Vec<String>,
}

/// Dispatch on the domain and version before reading any commands.
#[derive(Encode, Decode)]
#[ssh(tag = "string", private_use)]
enum Header {
    #[ssh(tag = "workflow-v1@shellguard.sh")]
    V1 { name: String, count: usize },
}

impl Plan {
    /// Encode a fully validated plan, including the version and step count.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let header = Header::V1 {
            name: self.name.clone(),
            count: self.steps.len(),
        };

        // Each encoded length includes its own framing. Sum before allocating
        // so a large local argument cannot produce an oversized output buffer.
        let mut len = header.encoded_len()?;
        for step in &self.steps {
            len = len.saturating_add(step.encoded_len()?);
            ensure!(len <= MAX_PLAN, "workflow exceeds 20 KiB");
        }

        let mut bytes = Vec::with_capacity(len);
        header.encode(&mut bytes)?;
        for step in &self.steps {
            step.encode(&mut bytes)?;
        }
        Ok(bytes)
    }

    /// Accept exactly one complete, validated plan with no trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        // Bound the enclosing message before allocating any strings, then
        // bound each list before reserving space for its elements.
        ensure!(bytes.len() <= MAX_PLAN, "workflow exceeds 20 KiB");
        let mut reader = Decoder::from_bytes(bytes)?;
        let Header::V1 { name, count } =
            Header::decode(&mut reader).map_err(|_| anyhow::anyhow!("invalid workflow header"))?;
        check_count(count)?;
        let mut steps = Vec::with_capacity(count);

        // Read the same string of strings that Vec<String> encodes. Stop
        // before allocating a 65th entry even if all arguments are empty.
        for _ in 0..count {
            steps.push(reader.read_prefixed(|step| -> Result<Step> {
                let name = String::decode(step)?;
                let argv = step.read_prefixed(|args| -> Result<Vec<String>> {
                    let mut argv = Vec::new();
                    while !args.is_finished() {
                        ensure!(argv.len() < MAX_ARGV, "too many workflow arguments");
                        argv.push(String::decode(args)?);
                    }
                    Ok(argv)
                })?;
                Ok(Step { name, argv })
            })?);
        }
        let plan = reader.finish(Self { name, steps })?;
        plan.validate()?;
        Ok(plan)
    }

    fn validate(&self) -> Result<()> {
        check_label(&self.name)?;
        check_count(self.steps.len())?;
        for (i, step) in self.steps.iter().enumerate() {
            // At most 16 steps require at most 16 * 15 / 2 = 120 comparisons.
            // Comparing the preceding labels avoids allocating another index.
            check_label(&step.name)?;
            ensure!(
                !self.steps[..i].iter().any(|s| s.name == step.name),
                "duplicate workflow step name"
            );

            // Include the executable in the argument budget. A leading slash
            // makes program selection independent of the worker's PATH.
            ensure!(
                (1..=MAX_ARGV).contains(&step.argv.len()),
                "invalid workflow argument count"
            );
            ensure!(
                step.argv[0].starts_with('/'),
                "expected absolute workflow program path"
            );
            ensure!(
                step.argv.iter().all(|arg| !arg.contains('\0')),
                "NUL in workflow argument"
            );
        }
        Ok(())
    }
}

fn check_count(count: usize) -> Result<()> {
    ensure!(
        (1..=MAX_STEPS).contains(&count),
        "invalid workflow step count"
    );
    Ok(())
}

/// Validate a display name shared by the submitted plan and its history.
pub fn check_label(label: &str) -> Result<()> {
    ensure!(
        (1..=48).contains(&label.len()) && label.bytes().all(|b| (b' '..=b'~').contains(&b)),
        "expected 1 to 48 printable ASCII bytes in workflow label"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The argv payload has (4 + 10) + (4 + 0) = 18 bytes. The step body
    // has (4 + 4) + (4 + 18) = 30 bytes including the two string lengths.
    const CI: &[u8] = b"\0\0\0\x19workflow-v1@shellguard.sh\0\0\0\x02ci\0\0\0\x01\
        \0\0\0\x1e\0\0\0\x04test\0\0\0\x12\0\0\0\x0a/bin/false\0\0\0\0";

    #[test]
    fn exact_encoding() {
        let plan = Plan::from_bytes(CI).unwrap();
        assert_eq!(plan.name, "ci");
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].name, "test");
        assert!(plan.steps[0].argv == ["/bin/false", ""]);
        assert_eq!(plan.to_bytes().unwrap(), CI);
    }

    #[test]
    fn reject_malformed_plan() {
        for end in 0..CI.len() {
            assert!(Plan::from_bytes(&CI[..end]).is_err());
        }
        assert!(Plan::from_bytes(&[CI, &[0]].concat()).is_err());

        // Wrong version, control in label, invalid counts, short step,
        // invalid UTF-8, invalid argv length, relative path, and NUL.
        for (index, value) in [
            (14, b'2'),
            (33, 27),
            (38, 0),
            (38, 17),
            (42, 29),
            (47, 255),
            (54, 17),
            (59, b'.'),
            (60, 0),
        ] {
            let mut bad = CI.to_vec();
            bad[index] = value;
            assert!(Plan::from_bytes(&bad).is_err());
        }
    }

    #[test]
    fn limits_and_later_steps() {
        let mut plan = Plan::from_bytes(CI).unwrap();
        plan.steps[0].argv[1] = "x".repeat(MAX_PLAN - CI.len());
        let bytes = plan.to_bytes().unwrap();
        assert_eq!(bytes.len(), MAX_PLAN);
        assert!(Plan::from_bytes(&bytes).unwrap() == plan);
        plan.steps[0].argv[1].push('x');
        assert!(plan.to_bytes().is_err());

        plan.steps[0].argv.truncate(1);
        plan.steps[0].argv.resize(MAX_ARGV, String::new());
        assert!(Plan::from_bytes(&plan.to_bytes().unwrap()).unwrap() == plan);
        plan.steps[0].argv.push(String::new());
        assert!(plan.to_bytes().is_err());

        let mut plan = Plan::from_bytes(CI).unwrap();
        plan.steps.extend(Plan::from_bytes(CI).unwrap().steps);
        assert!(plan.to_bytes().is_err());
        plan.steps[1].name = "deploy".into();
        assert!(Plan::from_bytes(&plan.to_bytes().unwrap()).unwrap() == plan);
        plan.steps[1].argv.clear();
        assert!(plan.to_bytes().is_err());
    }
}
