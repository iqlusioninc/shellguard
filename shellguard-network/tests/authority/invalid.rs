//! Each marked line must produce its own primary rustc diagnostic.
#![allow(dead_code, unused)]

use crate::service::{
    Run,
    admission::{Action, Grant},
};
use shellguard_protocol::auth::service::{
    AgentGrant, DownloadGrant, ForwardGrant, UnixForwardGrant, UploadGrant,
};

fn substitute(proof: UploadGrant<'_>, forward: ForwardGrant<'_>) {
    let _: DownloadGrant<'_> = proof; //~ E0308
    let _: UploadGrant<'_> = forward; //~ E0308
    let _: Grant = proof; //~ E0308
    let _ = proof.execute(); //~ E0599
    let _ = proof.clone(); //~ E0599
    let _ = proof.into_parts();
    let _ = proof.into_parts(); //~ E0382
}

fn substitute_unix(unix: UnixForwardGrant<'_>, agent: AgentGrant<'_>) {
    let _: AgentGrant<'_> = unix; //~ E0308
    let _: ForwardGrant<'_> = agent; //~ E0308
    let _ = unix.execute(); //~ E0599
    let _ = agent.clone(); //~ E0599
    let _ = unix.into_parts();
    let _ = unix.into_parts(); //~ E0382
}

fn retarget(mut grant: Grant, run: Run, action: Action) {
    grant.run = run; //~ E0616
    grant.action = action; //~ E0616
    let _ = Grant { run, action }; //~ E0451
    let _ = grant.into_run(); //~ E0599
    let _ = grant.clone(); //~ E0599
    let _ = grant.execute();
    let _ = grant.execute(); //~ E0382
}

use cap_async::{Publication, Source, Staged, Target};

fn roles(source: Source, target: Target, stage: Staged, owner: Publication) {
    let _ = source.pool; //~ E0616
    let _ = source.file; //~ E0616
    let _ = target.pool; //~ E0616
    let _ = target.dir; //~ E0616
    let _ = target.leaf; //~ E0616
    let _ = stage.file; //~ E0616
    let _ = stage.owner; //~ E0616
    let _ = owner.0; //~ E0616
    let _ = source.clone(); //~ E0599
    let _ = target.clone(); //~ E0599
    let _ = stage.commit(); //~ E0599
    let _ = owner.clone(); //~ E0599
    let _ = owner.commit(|| Ok(()));
    let _ = owner.commit(|| Ok(())); //~ E0382
}

fn stays_on_owner(stage: Staged, owner: Publication) {
    fn worker<T: Send>(_: T) {}
    worker(stage); //~ E0277
    worker(owner); //~ E0277
}
