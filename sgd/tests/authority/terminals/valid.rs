//! Compile as a sibling of the trusted dispatcher and terminal inventory.
#![allow(dead_code)]
use super::{
    Admitted, AdmittedSend, Admission, ServerLink, Sessions,
    dispatch::{Record, SendRecord},
};

fn enter(s: &mut Sessions, permit: Admitted) -> anyhow::Result<Admission> {
    s.login_terminal(permit)
}

fn deliver(s: &mut Sessions, link: &mut ServerLink, record: Record<'_>) -> anyhow::Result<()> {
    s.receive_terminal(link, record)
}

fn enter_send(s: &mut Sessions, permit: AdmittedSend) -> anyhow::Result<Admission> {
    s.admit_send(permit)
}

fn deliver_send(
    s: &mut Sessions,
    link: &mut ServerLink,
    record: SendRecord<'_>,
) -> anyhow::Result<()> {
    s.receive_send(link, record)
}
