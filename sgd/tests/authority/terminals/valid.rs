//! Compile as a sibling of the trusted dispatcher and terminal inventory.
#![allow(dead_code)]
use super::{
    Admitted, AdmittedViewer, Admission, ServerLink, Sessions,
    dispatch::{Record, ViewerRecord},
};

fn enter(s: &mut Sessions, permit: Admitted) -> anyhow::Result<Admission> {
    s.login_terminal(permit)
}

fn deliver(s: &mut Sessions, link: &mut ServerLink, record: Record<'_>) -> anyhow::Result<()> {
    s.receive_terminal(link, record)
}

fn enter_viewer(s: &mut Sessions, permit: AdmittedViewer) -> anyhow::Result<Admission> {
    s.admit_viewer(permit)
}

fn deliver_viewer(
    s: &mut Sessions,
    link: &mut ServerLink,
    record: ViewerRecord,
) -> anyhow::Result<()> {
    s.receive_viewer(link, record)
}
