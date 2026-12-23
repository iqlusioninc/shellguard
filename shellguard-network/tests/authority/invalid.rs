//! Each marked line must produce its own primary rustc diagnostic.
#![allow(dead_code, unused)]

use crate::{Run, admission::Grant};
use shellguard_protocol::{
    auth::service::{DownloadGrant, ForwardGrant, UploadGrant},
    network::Effect,
};
use std::path::PathBuf;

fn substitute(proof: UploadGrant<'_>, forward: ForwardGrant<'_>) {
    let _: DownloadGrant<'_> = proof; //~ E0308
    let _: UploadGrant<'_> = forward; //~ E0308
    let _: Grant = proof; //~ E0308
    let _ = proof.execute(); //~ E0599
    let _ = proof.clone(); //~ E0599
    let _ = proof.into_parts();
    let _ = proof.into_parts(); //~ E0382
}

fn retarget(mut grant: Grant, run: Run, path: Option<PathBuf>, effect: Effect) {
    grant.run = run; //~ E0616
    grant.path = path; //~ E0616
    grant.effect = effect; //~ E0616
    let _ = Grant { run, effect, path }; //~ E0451
    let _ = grant.into_run(); //~ E0599
    let _ = grant.clone(); //~ E0599
    let _ = grant.execute();
    let _ = grant.execute(); //~ E0382
}
