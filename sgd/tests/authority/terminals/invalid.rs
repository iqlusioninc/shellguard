//! Compile as a new handler under server, including access to the parent's private names.
#![allow(dead_code, unused)]
use super::{
    Admitted, AdmittedSend, Move, Msg, OwnerRequest, ReplyPath, Scope, SendRequest, ServerLink,
    Sessions,
    dispatch::{Record, SendRecord},
};
use shellguard_server::session::authority::Tenure;

fn fabricate(request: OwnerRequest, stamp: Tenure, path: ReplyPath, scope: Scope, msg: Msg<'_>) {
    let _ = super::admission::Admitted(request); //~ E0603
    let _ = super::dispatch::Record(stamp, path, scope, msg); //~ E0603
    let _ = super::terminals::pty::Terminal::spawn; //~ E0603
}

fn bypass(s: &mut Sessions, link: &mut ServerLink, request: OwnerRequest, path: ReplyPath, msg: Msg<'_>) {
    let _ = s.terminals.entries[0].terminal.input(b"x"); //~ E0616
    let _ = &mut s.terminals.instances; //~ E0616
    let _ = s.route(link, path, msg); //~ E0624
    let _ = s.finish_terminal(0, link); //~ E0624
    let _ = s.login_terminal(request); //~ E0308
    let _ = s.receive_terminal(link, msg); //~ E0308
}

fn redirect(s: &mut Sessions, permit: Admitted, record: Record<'_>, proposed: Move) {
    let _ = &mut permit.0; //~ E0616
    let _ = &record.0; //~ E0616
    let _ = &mut proposed.to; //~ E0616
    let _ = permit.clone(); //~ E0599
    let _ = record.clone(); //~ E0599
    let _ = proposed.clone(); //~ E0599
}

fn replay(s: &mut Sessions, link: &mut ServerLink, permit: Admitted, record: Record<'_>, proposed: Move) {
    let _ = s.login_terminal(permit);
    let _ = s.login_terminal(permit); //~ E0382
    let _ = s.receive_terminal(link, record);
    let _ = s.receive_terminal(link, record); //~ E0382
    let _ = s.commit_handover(proposed);
    let _ = s.commit_handover(proposed); //~ E0382
}

fn send_authority(
    s: &mut Sessions,
    link: &mut ServerLink,
    req: SendRequest,
    stamp: Tenure,
    path: ReplyPath,
    scope: Scope,
    permit: AdmittedSend,
    record: SendRecord<'_>,
    driver_record: Record<'_>,
) {
    let _ = super::admission::AdmittedSend(req); //~ E0603
    let _ = super::dispatch::SendRecord(stamp, path, scope, b"x"); //~ E0603
    let _ = &permit.0; //~ E0616
    let _ = &record.0; //~ E0616
    let _ = permit.clone(); //~ E0599
    let _ = record.clone(); //~ E0599
    let _ = s.login_terminal(permit); //~ E0308
    let _ = s.receive_terminal(link, record); //~ E0308
    let _ = s.receive_send(link, driver_record); //~ E0308
    let _ = s.admit_send(permit);
    let _ = s.admit_send(permit); //~ E0382
    let _ = s.receive_send(link, record);
    let _ = s.receive_send(link, record); //~ E0382
}
