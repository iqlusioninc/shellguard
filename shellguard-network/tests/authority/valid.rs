//! Compile as a child of the transfer module in a non-test build.
#![allow(dead_code)]

use crate::service::{Credential, Run, Service, admission::Grant};
use shellguard_protocol::auth::service::UploadGrant;

async fn admit(run: Run, service: Service, credential: Credential) -> anyhow::Result<Grant> {
    run.authorize(service, credential).await
}

async fn dispatch(grant: Grant) -> anyhow::Result<()> {
    grant.execute().await
}

fn inspect(evidence: UploadGrant<'_>) {
    let _ = evidence.into_parts();
}

fn file_roles(source: super::cap_async::Source, target: super::cap_async::Target) {
    fn worker<T: Send>(_: T) {}
    worker(source);
    worker(target);
}
