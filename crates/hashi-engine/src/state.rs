//! État partagé du moteur.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::Instant;

use hashi_core::control::{PeerSummary, ServiceState};
use hashi_security::InstanceId;

const MAX_ERRORS: usize = 20;

#[derive(Debug, Clone)]
pub struct Peer {
    pub id: InstanceId,
    pub fullname: String,
    pub name: String,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    pub protocol_version: u32,
    pub online: bool,
    pub reachable: bool,
    pub verifying: bool,
    pub last_seen: Instant,
    /// Résultat du test de rappel : cette machine parvient-elle à se connecter ici ?
    pub inbound: Option<bool>,
    pub inbound_checking: bool,
}

impl Peer {
    pub fn summary(&self, trusted: bool) -> PeerSummary {
        PeerSummary {
            instance_id: self.id.to_string(),
            name: self.name.clone(),
            addresses: self.addresses.iter().map(ToString::to_string).collect(),
            port: self.port,
            protocol_version: self.protocol_version,
            online: self.online,
            reachable: self.reachable,
            trusted,
            last_seen_secs: self.last_seen.elapsed().as_secs(),
        }
    }
}

#[derive(Debug)]
pub struct State {
    pub peers: HashMap<InstanceId, Peer>,
    pub by_fullname: HashMap<String, InstanceId>,
    pub server: ServiceState,
    pub discovery: ServiceState,
    pub errors: VecDeque<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            peers: HashMap::new(),
            by_fullname: HashMap::new(),
            server: ServiceState::Stopped,
            discovery: ServiceState::Stopped,
            errors: VecDeque::new(),
        }
    }
}

impl State {
    pub fn push_error(&mut self, message: String) {
        if self.errors.len() == MAX_ERRORS {
            self.errors.pop_front();
        }
        self.errors.push_back(message);
    }

    pub fn peer_summaries(&self, is_trusted: impl Fn(&InstanceId) -> bool) -> Vec<PeerSummary> {
        let mut v: Vec<_> = self.peers.values().map(|p| p.summary(is_trusted(&p.id))).collect();
        v.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then(a.name.cmp(&b.name))
                .then(a.instance_id.cmp(&b.instance_id))
        });
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_ring_is_bounded() {
        let mut s = State::default();
        for i in 0..30 {
            s.push_error(format!("e{i}"));
        }
        assert_eq!(s.errors.len(), MAX_ERRORS);
        assert_eq!(s.errors.front().unwrap(), "e10");
    }
}
