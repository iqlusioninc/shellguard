//! Compile as a sibling of the admission module in a non-test build.
#![allow(dead_code)]

use crate::{Credential, Run, Service, admission::Grant};
use shellguard_protocol::auth::service::UploadGrant;

fn admit(run: Run, service: Service, credential: Credential) -> anyhow::Result<Grant> {
    run.authorize(service, credential)
}

fn dispatch(grant: Grant) -> anyhow::Result<()> {
    grant.execute()
}

fn inspect(evidence: UploadGrant<'_>) {
    let _ = evidence.into_parts();
}
