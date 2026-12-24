//! Each marked line must produce its own primary rustc diagnostic.
#![allow(dead_code, unused)]

use crate::{
    handshake::{
        Admission, LoginDelivery, ObserverGrant, ObserverRequest, OwnerGrant, OwnerRequest,
        StatusAnswer, StatusQuery, Validity, ViewerGrant, ViewerRequest,
    },
    reply::{ReplyPath, ServerLink},
    server::Sessions,
};
use shellguard_protocol::{Id, auth::Owner, jobs::JobRef};
use shellguard_server::jobs::{StatusReceipt, Window};
use std::time::Duration;

#[rustfmt::skip]
fn manufacture(request: OwnerRequest, reader: Owner, job: JobRef, validity: Validity) {
    let _ = OwnerGrant(request); //~ E0423
    let _ = OwnerGrant::fixture(request); //~ E0599
    let _ = StatusQuery { reader, job, validity }; //~ E0451
}

fn duplicate(grant: OwnerGrant, query: StatusQuery) {
    let _ = grant.clone(); //~ E0599
    let _ = query.clone(); //~ E0599
}

fn retarget(mut query: StatusQuery, reader: Owner, job: JobRef, validity: Validity) {
    query.job = job; //~ E0616
    query.reader = reader; //~ E0616
    query.validity = validity; //~ E0616
}

fn enter(s: &mut Sessions, query: StatusQuery, request: OwnerRequest) {
    let _ = s.login(query); //~ E0308
    let _ = s.login(request); //~ E0308
}

fn inspect(s: &Sessions, grant: OwnerGrant, query: StatusQuery) {
    let reader = s.status_reader().unwrap();
    let _ = &reader.policy; //~ E0616
    let _ = &reader.complete; //~ E0616
    let _ = reader.login(grant); //~ E0599
    let _: Option<Admission> = reader.query(query); //~ E0308
}

fn replay(s: &mut Sessions, grant: OwnerGrant, query: StatusQuery) {
    let _ = s.login(grant);
    let _ = s.login(grant); //~ E0382
    let _ = s.status_reader().unwrap().query(query);
    let _ = s.status_reader().unwrap().query(query); //~ E0382
}

fn export(s: &Sessions, query: StatusQuery, answer: StatusAnswer, other: &Window<u8, u8>) {
    let _ = answer.0; //~ E0616
    let _ = answer.clone(); //~ E0599
    let _ = other.resolve_status(answer, Duration::ZERO); //~ E0308
    let _: Option<StatusReceipt> = s.status_reader().unwrap().query(query); //~ E0308
}

fn disclose(receipt: StatusReceipt) {
    let _ = StatusAnswer(receipt); //~ E0423
    let _ = receipt.summary; //~ E0616
    let _ = receipt.job; //~ E0616
    let _ = receipt.window; //~ E0616
}

fn redirect(
    s: &Sessions,
    link: &mut ServerLink,
    path: ReplyPath,
    attempt: Id,
    receipt: StatusReceipt,
    delivery: LoginDelivery,
) {
    let reply = Admission::Status(receipt);
    let _ = s.login_message(path, attempt, reply, None); //~ E0624
    let _ = s.status_reply(receipt); //~ E0624
    let _ = LoginDelivery(path, attempt, reply, None); //~ E0423
    let _ = s.send_login(link, reply); //~ E0308
    let _ = delivery.clone(); //~ E0599
    let _ = delivery.0; //~ E0616
    let _ = s.send_login(link, delivery);
    let _ = s.send_login(link, delivery); //~ E0382
}

fn reuse_reader(s: &Sessions, first: StatusQuery, second: StatusQuery) {
    let reader = s.status_reader().unwrap();
    let _ = reader.query(first);
    let _ = reader.query(second); //~ E0382
}

#[rustfmt::skip]
fn forge_observer(subject: Owner, job: JobRef, validity: Validity, binding: ReplyPath, request: ObserverRequest) {
    let _ = ObserverRequest { subject, job, offsets: [None; 2], validity, binding }; //~ E0451
    let _ = ObserverGrant(request); //~ E0423
    let _ = ObserverGrant::fixture(subject, job, binding); //~ E0599
}

fn observe(s: &mut Sessions, grant: ObserverGrant, query: StatusQuery) {
    let _ = grant.clone(); //~ E0599
    let _ = &grant.0; //~ E0616
    let _ = s.login(grant); //~ E0308
    let _ = s.status_reader().unwrap().query(grant); //~ E0308
    let slot = s.observer_slot().unwrap();
    let _ = &slot.command; //~ E0616
    let _ = &slot.window; //~ E0616
    let _ = slot.admit(query); //~ E0308
    let answer = grant.join(slot).unwrap();
    let _ = answer.0; //~ E0616
    let _ = grant.join(s.observer_slot().unwrap()); //~ E0382
}

fn reuse_slot(s: &mut Sessions, first: ObserverGrant, second: ObserverGrant) {
    let slot = s.observer_slot().unwrap();
    let _ = first.join(slot);
    let _ = second.join(slot); //~ E0382
}

#[rustfmt::skip]
fn forge_viewer(request: ViewerRequest) {
    let _ = ViewerGrant(request); //~ E0423
    let _ = ViewerGrant::fixture(request); //~ E0599
}

fn misuse_viewer(s: &mut Sessions, grant: ViewerGrant, owner: OwnerGrant) {
    let _ = grant.clone(); //~ E0599
    let _ = &grant.0; //~ E0616
    let _ = s.login(grant); //~ E0308
    let _ = s.login_viewer(owner); //~ E0308
    let _ = s.login_viewer(grant);
    let _ = s.login_viewer(grant); //~ E0382
}
