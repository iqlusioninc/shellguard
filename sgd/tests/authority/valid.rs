//! Positive control compiled as a sibling of both trusted modules.
#![allow(dead_code)]

use crate::{
    handshake::{
        Admission, LoginDelivery, ObserverGrant, OwnerGrant, StatusAnswer, StatusQuery, ViewerGrant,
    },
    reply::ServerLink,
    server::Sessions,
};

fn owner(sessions: &mut Sessions, grant: OwnerGrant) -> anyhow::Result<Admission> {
    sessions.login(grant)
}

fn reader(sessions: &Sessions, query: StatusQuery) -> Option<StatusAnswer> {
    sessions.status_reader()?.query(query)
}

fn deliver(sessions: &Sessions, link: &mut ServerLink, reply: LoginDelivery) -> anyhow::Result<()> {
    sessions.send_login(link, reply)
}


fn observe(sessions: &mut Sessions, grant: ObserverGrant) -> anyhow::Result<()> {
    if let Some(slot) = sessions.observer_slot() {
        let _answer = grant.join(slot)?;
    }
    Ok(())
}

fn viewer(sessions: &mut Sessions, grant: ViewerGrant) -> anyhow::Result<Admission> {
    sessions.login_viewer(grant)
}
