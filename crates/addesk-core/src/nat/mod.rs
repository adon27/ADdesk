//! Getting through NAT (phase 2, task 6): gathering the candidates beyond the
//! host one, and carrying relayed traffic.
//!
//! str0m runs ICE but gathers nothing itself. A [`Gatherer`] lives beside the
//! `Rtc` in each transport loop and shares its UDP socket:
//!
//! - **STUN** ([`stun`]): a Binding request to each STUN server gives the
//!   address our socket appears as from outside: the server-reflexive
//!   candidate, which lets two NATs punch through to each other.
//! - **TURN** (`turn-client-proto`): an allocation on the TURN server gives
//!   a relay address: the relayed candidate, for when no direct path works.
//!   Packets str0m sends *from* the relay address are wrapped and sent to the
//!   TURN server; packets the TURN server forwards are unwrapped and handed to
//!   str0m as if they had arrived *at* the relay address. The client installs
//!   a permission for each remote candidate's IP, and the crate keeps the
//!   allocation and permissions refreshed.
//!
//! Candidates come out of [`Gatherer::poll_candidate`] as they are found and
//! are trickled to the other end.

pub mod stun;

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use str0m::Candidate;
use turn_client_proto::api::{TurnClientApi, TurnConfig, TurnEvent, TurnPollRet, TurnRecvRet};
use turn_client_proto::stun::agent::Transmit as TurnTransmit;
use turn_client_proto::stun::types::TransportType;
use turn_client_proto::types::TurnCredentials;
use turn_client_proto::udp::TurnClientUdp;

use crate::signal::IceServer;

/// STUN: resend after 0.5, 1.5 and 3.5 s, give up at 5.5 s (shorter than
/// RFC 8489's schedule: a candidate that late is of little use).
const STUN_RETRIES: [Duration; 3] = [Duration::from_millis(500), Duration::from_millis(1000), Duration::from_millis(2000)];
/// How long to wait for DNS when resolving server names.
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a TURN allocation may take before gathering counts as done.
const TURN_GIVE_UP: Duration = Duration::from_secs(6);

/// A STUN or TURN server from the session's `ice_servers`, resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Server {
    Stun(SocketAddr),
    /// UDP TURN with long-term credentials.
    Turn { addr: SocketAddr, username: String, credential: String },
}

/// Which candidates to offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CandidatePolicy {
    /// Host, server-reflexive and relayed.
    #[default]
    All,
    /// Relayed only: every packet goes through TURN. For testing the relay
    /// path, and for users who do not want their addresses shown to the peer.
    RelayOnly,
}

/// What to do with a received datagram.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    /// It was for the gatherer (a STUN answer, TURN control); nothing more.
    Consumed,
    /// Relayed data from a peer: give it to str0m as received from `peer` at
    /// the relay address `relay`.
    Relayed { peer: SocketAddr, relay: SocketAddr, data: Vec<u8> },
    /// Not ours: give it to str0m as it is.
    NotOurs,
}

/// What to do with a datagram str0m wants to send.
#[derive(Debug, PartialEq, Eq)]
pub enum Outgoing {
    /// Send it directly, as it is.
    Direct,
    /// Send these bytes to the TURN server instead.
    ViaTurn { server: SocketAddr, data: Vec<u8> },
    /// It is for the relay but cannot go yet (no permission for that peer
    /// yet); dropped. ICE retransmits.
    Drop,
}

/// Parses `stun:host[:port]` and `turn:host[:port][?transport=udp]` URLs.
/// Returns the scheme, host and port; `None` for anything else (`turns:`,
/// TCP transport), which this client does not use.
fn parse_url(url: &str) -> Option<(&'static str, String, u16)> {
    let (scheme, rest) = url.split_once(':')?;
    let scheme = match scheme {
        "stun" => "stun",
        "turn" => "turn",
        _ => return None,
    };
    let (hostport, query) = rest.split_once('?').unwrap_or((rest, ""));
    if !query.is_empty() && query != "transport=udp" {
        return None;
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => (h, p.parse().ok()?),
        _ => (hostport, 3478),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    (!host.is_empty()).then_some((scheme, host, port))
}

/// Resolves the session's ICE servers to addresses of the same IP family as
/// `base` (our socket). Unusable entries and failed lookups are skipped.
pub async fn resolve(ice_servers: &[IceServer], base: SocketAddr) -> Vec<Server> {
    let mut out = Vec::new();
    for s in ice_servers {
        for url in &s.urls {
            let Some((scheme, host, port)) = parse_url(url) else { continue };
            let lookup = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host.as_str(), port))).await;
            let Some(addr) = lookup.ok().and_then(|r| r.ok()).and_then(|mut a| a.find(|a| a.is_ipv4() == base.is_ipv4()))
            else {
                tracing::debug!("ice server {url}: no usable address");
                continue;
            };
            let server = match (scheme, &s.username, &s.credential) {
                ("stun", _, _) => Server::Stun(addr),
                ("turn", Some(u), Some(c)) => Server::Turn { addr, username: u.clone(), credential: c.clone() },
                _ => continue,
            };
            if !out.contains(&server) {
                out.push(server);
            }
        }
    }
    out
}

struct StunQuery {
    server: SocketAddr,
    id: stun::TransactionId,
    tries: usize,
    next: Option<Instant>,
}

struct Turn {
    client: TurnClientUdp,
    server: SocketAddr,
    relay: Option<SocketAddr>,
    started: Instant,
    /// Set when the allocation succeeded or failed.
    settled: bool,
}

/// Gathers server-reflexive and relayed candidates and carries relayed
/// traffic, for one session's UDP socket.
pub struct Gatherer {
    base: SocketAddr,
    policy: CandidatePolicy,
    epoch: Instant,
    stun: Vec<StunQuery>,
    /// Only the first TURN server is used (one relay is enough).
    turn: Option<Turn>,
    out: VecDeque<(SocketAddr, Vec<u8>)>,
    candidates: VecDeque<Candidate>,
    seen: Vec<SocketAddr>,
    permitted: HashMap<IpAddr, ()>,
    /// Remote IPs to permit once the relay is allocated.
    wanted: Vec<IpAddr>,
}

impl Gatherer {
    /// Starts gathering on the socket bound at `base` (also the host
    /// candidate's address).
    pub fn new(base: SocketAddr, servers: &[Server], policy: CandidatePolicy, now: Instant) -> Self {
        let mut g = Self {
            base,
            policy,
            epoch: now,
            stun: Vec::new(),
            turn: None,
            out: VecDeque::new(),
            candidates: VecDeque::new(),
            seen: Vec::new(),
            permitted: HashMap::new(),
            wanted: Vec::new(),
        };
        for s in servers {
            match s {
                // A relay-only session has no use for its public address.
                Server::Stun(addr) if policy == CandidatePolicy::All => {
                    let mut id = [0u8; 12];
                    let _ = getrandom::fill(&mut id);
                    g.out.push_back((*addr, stun::binding_request(&id)));
                    g.stun.push(StunQuery { server: *addr, id, tries: 0, next: Some(now + STUN_RETRIES[0]) });
                }
                Server::Turn { addr, username, credential } if g.turn.is_none() => {
                    let config = TurnConfig::new(TurnCredentials::new(username, credential));
                    let client = TurnClientUdp::allocate(base, *addr, config);
                    g.turn = Some(Turn { client, server: *addr, relay: None, started: now, settled: false });
                }
                _ => {}
            }
        }
        g.drive_turn(now);
        g
    }

    fn t(&self, now: Instant) -> turn_client_proto::stun::Instant {
        turn_client_proto::stun::Instant::from_nanos(now.saturating_duration_since(self.epoch).as_nanos() as i64)
    }

    /// The relay address, once allocated.
    pub fn relay_address(&self) -> Option<SocketAddr> {
        self.turn.as_ref().and_then(|t| t.relay)
    }

    /// True when nothing more will be found: every STUN query answered or
    /// given up, and the TURN allocation done or failed.
    pub fn is_done(&self) -> bool {
        self.stun.iter().all(|q| q.next.is_none()) && self.turn.as_ref().is_none_or(|t| t.settled)
    }

    /// The next candidate found, to add to str0m and trickle.
    pub fn poll_candidate(&mut self) -> Option<Candidate> {
        self.candidates.pop_front()
    }

    /// The next datagram to send from our socket (STUN requests, TURN control).
    pub fn poll_transmit(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        self.out.pop_front()
    }

    /// When [`Gatherer::handle_timeout`] wants to run next.
    pub fn next_timeout(&mut self, now: Instant) -> Option<Instant> {
        let mut next = self.stun.iter().filter_map(|q| q.next).min();
        let t = self.t(now);
        if let Some(turn) = &mut self.turn {
            if let TurnPollRet::WaitUntil(w) = turn.client.poll(t) {
                let w = self.epoch + Duration::from_nanos(w.as_nanos().max(0) as u64);
                next = Some(next.map_or(w, |n| n.min(w)));
            }
            if !turn.settled {
                let give_up = turn.started + TURN_GIVE_UP;
                next = Some(next.map_or(give_up, |n| n.min(give_up)));
            }
        }
        next
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        for q in &mut self.stun {
            if !q.next.is_some_and(|t| now >= t) {
                continue;
            }
            if q.tries < STUN_RETRIES.len() {
                // Resend, then wait the next interval (the last wait once more
                // after the final resend).
                self.out.push_back((q.server, stun::binding_request(&q.id)));
                q.tries += 1;
                let wait = STUN_RETRIES.get(q.tries).copied().unwrap_or(STUN_RETRIES[STUN_RETRIES.len() - 1]);
                q.next = Some(now + wait);
            } else {
                tracing::info!("stun: no answer from {}", q.server);
                q.next = None;
            }
        }
        if let Some(turn) = &mut self.turn {
            if !turn.settled && now >= turn.started + TURN_GIVE_UP {
                tracing::warn!("turn: no allocation from {} in {TURN_GIVE_UP:?}", turn.server);
                turn.settled = true;
            }
        }
        self.drive_turn(now);
    }

    /// Lets the TURN client run: collects what it wants to send and its events.
    fn drive_turn(&mut self, now: Instant) {
        let t = self.t(now);
        let Some(turn) = &mut self.turn else { return };
        let mut allocated = false;
        let _ = turn.client.poll(t);
        while let Some(tx) = turn.client.poll_transmit(t) {
            self.out.push_back((tx.to, tx.data.as_ref().to_vec()));
        }
        while let Some(event) = turn.client.poll_event() {
            match event {
                TurnEvent::AllocationCreated(TransportType::Udp, relay) => {
                    tracing::info!("turn: relay address {relay} on {}", turn.server);
                    turn.relay = Some(relay);
                    allocated = true;
                    turn.settled = true;
                    match Candidate::relayed(relay, self.base, "udp") {
                        Ok(c) => self.candidates.push_back(c),
                        Err(e) => tracing::warn!("turn: unusable relay address {relay}: {e}"),
                    }
                }
                TurnEvent::AllocationCreateFailed(family) => {
                    tracing::warn!("turn: allocation failed on {} ({family:?})", turn.server);
                    turn.settled = true;
                }
                TurnEvent::PermissionCreateFailed(_, ip) => tracing::warn!("turn: no permission for {ip}"),
                other => tracing::debug!("turn: {other:?}"),
            }
        }
        if allocated && !self.wanted.is_empty() {
            self.install_permissions(now);
        }
    }

    /// Looks at a datagram that arrived on our socket.
    pub fn receive(&mut self, from: SocketAddr, data: &[u8], now: Instant) -> Received {
        // An answer to one of our STUN queries?
        if let Some(id) = stun::transaction_id(data) {
            if let Some(q) = self.stun.iter_mut().find(|q| q.id == id && q.server == from) {
                if q.next.take().is_some() {
                    match stun::mapped_address(data) {
                        Some(mapped) => {
                            tracing::info!("stun: {} sees us as {mapped}", q.server);
                            // Behind no NAT the mapped address is the host one.
                            if mapped != self.base && !self.seen.contains(&mapped) {
                                self.seen.push(mapped);
                                match Candidate::server_reflexive(mapped, self.base, "udp") {
                                    Ok(c) => self.candidates.push_back(c),
                                    Err(e) => tracing::debug!("stun: unusable mapped address {mapped}: {e}"),
                                }
                            }
                        }
                        None => tracing::info!("stun: {} sent no usable mapped address", q.server),
                    }
                }
                return Received::Consumed;
            }
        }
        // From the TURN server?
        let t = self.t(now);
        let Some(turn) = &mut self.turn else { return Received::NotOurs };
        if from != turn.server {
            return Received::NotOurs;
        }
        let tx = TurnTransmit::new(data, TransportType::Udp, from, self.base);
        let result = match turn.client.recv(tx, t) {
            TurnRecvRet::PeerData(d) => match turn.relay {
                Some(relay) => Received::Relayed { peer: d.peer, relay, data: d.data().to_vec() },
                None => Received::Consumed,
            },
            TurnRecvRet::Ignored(_) => Received::NotOurs,
            _ => Received::Consumed,
        };
        self.drive_turn(now);
        result
    }

    /// Decides how a datagram str0m sends from `source` to `destination`
    /// leaves our socket.
    pub fn outgoing(&mut self, source: SocketAddr, destination: SocketAddr, data: &[u8], now: Instant) -> Outgoing {
        let t = self.t(now);
        let Some(turn) = self.turn.as_mut().filter(|t| t.relay == Some(source)) else {
            return Outgoing::Direct;
        };
        // str0m may try a peer we have not seen as a candidate (peer reflexive).
        if !turn.client.have_permission(TransportType::Udp, destination.ip()) {
            if self.permitted.insert(destination.ip(), ()).is_none() {
                let _ = turn.client.create_permission(TransportType::Udp, destination.ip(), t);
                self.drive_turn(now);
            }
            return Outgoing::Drop;
        }
        let server = turn.server;
        match turn.client.send_to(TransportType::Udp, destination, data, t) {
            Ok(Some(tx)) => Outgoing::ViaTurn { server, data: tx.build().data },
            Ok(None) => Outgoing::Drop,
            Err(e) => {
                tracing::debug!("turn: cannot send to {destination}: {e}");
                Outgoing::Drop
            }
        }
    }

    /// A remote candidate arrived: let its IP through the relay. Remembered
    /// if the relay is not allocated yet, and permitted when it is.
    pub fn permit(&mut self, peer: IpAddr, now: Instant) {
        if self.turn.is_none() || self.permitted.contains_key(&peer) || self.wanted.contains(&peer) {
            return;
        }
        self.wanted.push(peer);
        self.install_permissions(now);
    }

    fn install_permissions(&mut self, now: Instant) {
        let t = self.t(now);
        let Some(turn) = self.turn.as_mut().filter(|t| t.relay.is_some()) else { return };
        for peer in self.wanted.drain(..) {
            if self.permitted.insert(peer, ()).is_none() {
                if let Err(e) = turn.client.create_permission(TransportType::Udp, peer, t) {
                    tracing::debug!("turn: permission for {peer}: {e}");
                }
            }
        }
        self.drive_turn(now);
    }

    /// The candidate policy this gatherer was made with.
    pub fn policy(&self) -> CandidatePolicy {
        self.policy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ice_server_urls_parse_as_webrtc_writes_them() {
        assert_eq!(parse_url("stun:stun.cloudflare.com:3478"), Some(("stun", "stun.cloudflare.com".into(), 3478)));
        assert_eq!(parse_url("stun:example.org"), Some(("stun", "example.org".into(), 3478)));
        assert_eq!(
            parse_url("turn:turn.cloudflare.com:3478?transport=udp"),
            Some(("turn", "turn.cloudflare.com".into(), 3478))
        );
        assert_eq!(parse_url("turn:[2001:db8::1]:3478"), Some(("turn", "2001:db8::1".into(), 3478)));
        assert_eq!(parse_url("turn:turn.cloudflare.com:3478?transport=tcp"), None);
        assert_eq!(parse_url("turns:turn.cloudflare.com:5349?transport=tcp"), None);
        assert_eq!(parse_url("http://x"), None);
    }

    #[tokio::test]
    async fn resolve_keeps_usable_servers_once_each() {
        let base: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let servers = resolve(
            &[
                IceServer { urls: vec!["stun:127.0.0.1:3478".into(), "stun:127.0.0.1".into()], username: None, credential: None },
                // TURN without credentials is unusable.
                IceServer { urls: vec!["turn:127.0.0.1:3479".into()], username: None, credential: None },
                IceServer {
                    urls: vec!["turn:127.0.0.1:3480?transport=udp".into(), "turns:127.0.0.1:5349".into()],
                    username: Some("u".into()),
                    credential: Some("c".into()),
                },
            ],
            base,
        )
        .await;
        assert_eq!(
            servers,
            vec![
                Server::Stun("127.0.0.1:3478".parse().unwrap()),
                Server::Turn { addr: "127.0.0.1:3480".parse().unwrap(), username: "u".into(), credential: "c".into() },
            ]
        );
    }
}
