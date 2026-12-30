//! Compile as a sibling of the trusted dispatcher and terminal inventory.
#![allow(dead_code)]
use super::{Admitted, Admission, ServerLink, Sessions, dispatch::Record};

fn enter(s: &mut Sessions, permit: Admitted) -> anyhow::Result<Admission> {
    s.login_terminal(permit)
}

fn deliver(s: &mut Sessions, link: &mut ServerLink, record: Record<'_>) -> anyhow::Result<()> {
    s.receive_terminal(link, record)
}

fn command(s: &mut Sessions, permit: Admitted) -> anyhow::Result<Admission> {
    s.login_job(permit)
}
