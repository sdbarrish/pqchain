//! Peer book: the addresses a node knows and how it chooses whom to dial.
//!
//! Designed against discovery poisoning (KNOWN_ISSUES D5):
//!
//! - **No overwrites by gossip.** A peer's address can be changed only by the
//!   peer itself (its authenticated `Hello`) or by a successful dial. Third
//!   parties can add new entries but never redirect an existing one.
//! - **Per-source quota.** At most [`MAX_PER_SOURCE`] unverified entries may be
//!   attributed to any one informant, so a single peer cannot fill the table.
//! - **Eviction.** When full, a new entry may replace an unverified one (the
//!   informant with the most entries loses first); verified entries are never
//!   evicted by gossip.
//! - **Failure backoff and removal.** Failed dials back off exponentially;
//!   unverified entries are dropped after [`MAX_FAILURES_UNVERIFIED`] failures,
//!   verified ones after [`MAX_FAILURES_VERIFIED`].
//! - **Unpredictable dial order.** Candidates are ordered by a keyed hash with
//!   a per-node random salt, so ground addresses cannot jump the queue.
//!   Verified peers are tried first.
//! - **Only vouched-for entries are re-shared**: addresses we dialed
//!   successfully, or that the peer claimed for itself over an authenticated
//!   connection. Hearsay is never forwarded.
//!
//! Remaining (documented in KNOWN_ISSUES): an attacker running many real
//! identities (Sybil) can still occupy many slots; there is no IP-diversity
//! rule for outbound connections.

use crate::crypto::{sha3_256, Address};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub const MAX_KNOWN_PEERS: usize = 1_000;
/// Unverified entries one informant may account for.
pub const MAX_PER_SOURCE: usize = 32;
pub const MAX_FAILURES_UNVERIFIED: u32 = 3;
pub const MAX_FAILURES_VERIFIED: u32 = 10;
/// Base and cap of the dial backoff.
pub const BACKOFF_BASE: Duration = Duration::from_secs(2);
pub const BACKOFF_MAX: Duration = Duration::from_secs(600);
/// Entries shared per `Peers` message.
pub const SHARE_LIMIT: usize = 64;

#[derive(Clone, Debug)]
pub struct Entry {
    pub addr: String,
    /// Who told us (the peer itself for a `Hello`).
    pub source: Address,
    /// We completed an authenticated handshake with this identity at `addr`.
    pub verified: bool,
    pub failures: u32,
    pub retry_at: Option<Instant>,
}

impl Entry {
    fn vouched(&self, id: &Address) -> bool {
        self.verified || self.source == *id
    }
}

pub struct PeerBook {
    me: Address,
    salt: [u8; 32],
    entries: BTreeMap<Address, Entry>,
}

fn valid_addr(addr: &str) -> bool {
    addr.parse::<std::net::SocketAddr>().is_ok_and(|s| s.port() != 0)
}

impl PeerBook {
    pub fn new(me: Address) -> Self {
        let mut salt = [0u8; 32];
        rand::fill(&mut salt);
        PeerBook { me, salt, entries: BTreeMap::new() }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn get(&self, id: &Address) -> Option<&Entry> {
        self.entries.get(id)
    }

    /// `id` announced its own listen address over an authenticated connection.
    /// Returns true if this is new information (worth telling others).
    pub fn hello(&mut self, id: Address, addr: String) -> bool {
        if id == self.me || !valid_addr(&addr) {
            return false;
        }
        if let Some(e) = self.entries.get_mut(&id) {
            if e.addr == addr {
                let news = e.source != id && !e.verified;
                e.source = id;
                return news;
            }
            *e = Entry { addr, source: id, verified: false, failures: 0, retry_at: None };
            return true;
        }
        self.insert(id, Entry { addr, source: id, verified: false, failures: 0, retry_at: None })
    }

    /// `source` told us that `id` listens at `addr`. Never changes an existing
    /// entry. Returns true if the entry was added.
    pub fn gossip(&mut self, source: Address, id: Address, addr: String) -> bool {
        if id == self.me || !valid_addr(&addr) || self.entries.contains_key(&id) {
            return false;
        }
        if id != source {
            let from_source = self.entries.values().filter(|e| e.source == source && !e.verified).count();
            if from_source >= MAX_PER_SOURCE {
                return false;
            }
        }
        self.insert(id, Entry { addr, source, verified: false, failures: 0, retry_at: None })
    }

    fn insert(&mut self, id: Address, e: Entry) -> bool {
        if self.entries.len() >= MAX_KNOWN_PEERS && !self.evict_one(&e.source) {
            return false;
        }
        self.entries.insert(id, e);
        true
    }

    /// Make room by dropping one unverified entry: one that has failed, else
    /// one from the informant with the most unverified entries. An informant
    /// may not evict to make room for more of its own entries.
    fn evict_one(&mut self, newcomer_source: &Address) -> bool {
        let mut per_source: BTreeMap<Address, usize> = BTreeMap::new();
        for e in self.entries.values().filter(|e| !e.verified) {
            *per_source.entry(e.source).or_default() += 1;
        }
        let victim = self
            .entries
            .iter()
            .filter(|(_, e)| !e.verified)
            .filter(|(_, e)| e.failures > 0 || e.source != *newcomer_source)
            .max_by_key(|(id, e)| (e.failures, per_source[&e.source], self.rank(id)))
            .map(|(id, _)| *id);
        match victim {
            Some(id) if self.entries[&id].failures > 0 || per_source[&self.entries[&id].source] > 1 => {
                self.entries.remove(&id);
                true
            }
            _ => false,
        }
    }

    /// A dial to `id` completed the authenticated handshake.
    pub fn dial_succeeded(&mut self, id: Address, addr: &str) {
        if let Some(e) = self.entries.get_mut(&id)
            && e.addr == addr
        {
            e.verified = true;
            e.failures = 0;
            e.retry_at = None;
        }
    }

    /// A dial to `id` failed (connection, timeout or identity mismatch).
    pub fn dial_failed(&mut self, id: Address, now: Instant) {
        let Some(e) = self.entries.get_mut(&id) else { return };
        e.failures += 1;
        let limit = if e.verified { MAX_FAILURES_VERIFIED } else { MAX_FAILURES_UNVERIFIED };
        if e.failures >= limit {
            self.entries.remove(&id);
            return;
        }
        let backoff = BACKOFF_BASE.saturating_mul(1 << e.failures.min(16)).min(BACKOFF_MAX);
        e.retry_at = Some(now + backoff);
    }

    fn rank(&self, id: &Address) -> [u8; 32] {
        let mut b = self.salt.to_vec();
        b.extend_from_slice(&id.0);
        sha3_256(&b)
    }

    /// Up to `room` peers to dial now, excluding `skip` (connected or banned):
    /// verified first, then in salted-hash order.
    pub fn candidates(&self, room: usize, now: Instant, skip: impl Fn(&Address) -> bool) -> Vec<(Address, String)> {
        let mut c: Vec<_> = self
            .entries
            .iter()
            .filter(|(id, e)| !skip(id) && e.retry_at.is_none_or(|t| t <= now))
            .map(|(id, e)| (!e.verified, self.rank(id), *id, e.addr.clone()))
            .collect();
        c.sort();
        c.into_iter().take(room).map(|(_, _, id, addr)| (id, addr)).collect()
    }

    /// Entries we can vouch for, to share with peers (verified first).
    pub fn shareable(&self) -> Vec<(Address, String)> {
        let mut v: Vec<_> = self
            .entries
            .iter()
            .filter(|(id, e)| e.vouched(id))
            .map(|(id, e)| (!e.verified, self.rank(id), *id, e.addr.clone()))
            .collect();
        v.sort();
        v.into_iter().take(SHARE_LIMIT).map(|(_, _, id, addr)| (id, addr)).collect()
    }
}
