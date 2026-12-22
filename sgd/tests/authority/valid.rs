//! Positive control compiled as a sibling of both trusted modules.
#![allow(dead_code)]

use crate::{
    handshake::{Admission, LoginDelivery, OwnerGrant, StatusAnswer, StatusQuery},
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
