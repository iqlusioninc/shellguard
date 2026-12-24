//! Compile as a sibling of the trusted dispatcher and terminal inventory.
#![allow(dead_code)]
use super::{Admitted, Admission, ServerLink, Sessions, dispatch::{ControlRecord, Record}};

fn enter(s: &mut Sessions, permit: Admitted) -> anyhow::Result<Admission> {
    s.login_terminal(permit)
}

fn deliver(s: &mut Sessions, link: &mut ServerLink, record: Record<'_>) -> anyhow::Result<()> {
    s.receive_terminal(link, record)
}

fn deliver_control(
    s: &mut Sessions,
    link: &mut ServerLink,
    record: ControlRecord<'_>,
) -> anyhow::Result<()> {
    s.receive_control(link, record)
}
