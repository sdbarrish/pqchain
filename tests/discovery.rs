//! D5: discovery poisoning resistance of the peer book.

use pqchain::crypto::Address;
use pqchain::discovery::*;
use std::time::{Duration, Instant};

fn id(n: u32) -> Address {
    let mut a = [0u8; 32];
    a[..4].copy_from_slice(&n.to_be_bytes());
    a[31] = 1;
    Address(a)
}
fn addr(n: u32) -> String {
    format!("10.{}.{}.{}:9000", (n >> 16) & 255, (n >> 8) & 255, n & 255)
}
const ME: u32 = 0;

#[test]
fn gossip_cannot_redirect_a_known_peer() {
    let mut b = PeerBook::new(id(ME));
    let (honest, attacker) = (id(1), id(2));
    assert!(b.hello(honest, addr(1)));
    assert!(!b.gossip(attacker, honest, addr(666)), "third parties cannot change an address");
    assert_eq!(b.get(&honest).unwrap().addr, addr(1));
    // The peer itself may move.
    assert!(b.hello(honest, addr(7)));
    assert_eq!(b.get(&honest).unwrap().addr, addr(7));
    // Invalid or self entries are ignored.
    assert!(!b.gossip(attacker, id(3), "not-an-address".into()));
    assert!(!b.gossip(attacker, id(3), "10.0.0.1:0".into()));
    assert!(!b.gossip(attacker, id(ME), addr(9)));
}

#[test]
fn one_informant_cannot_fill_the_table() {
    let mut b = PeerBook::new(id(ME));
    let attacker = id(1);
    let added = (0..10_000).filter(|i| b.gossip(attacker, id(1_000 + i), addr(1_000 + i))).count();
    assert_eq!(added, MAX_PER_SOURCE);
    // An honest informant still gets its entries in.
    let honest = id(2);
    assert!(b.gossip(honest, id(50), addr(50)));
}

#[test]
fn full_table_evicts_the_largest_informant_never_verified_or_self_claimed_peers() {
    let mut b = PeerBook::new(id(ME));
    // Verified and self-claimed peers.
    for i in 1..=100 {
        b.hello(id(i), addr(i));
    }
    for i in 1..=50 {
        b.dial_succeeded(id(i), &addr(i));
    }
    // Many attacker identities, each relaying a full quota of bogus entries.
    let mut n = 100_000;
    for s in 0..60 {
        for _ in 0..MAX_PER_SOURCE {
            n += 1;
            b.gossip(id(10_000 + s), id(n), addr(n));
        }
    }
    assert_eq!(b.len(), MAX_KNOWN_PEERS);
    for i in 1..=100 {
        assert!(b.get(&id(i)).is_some(), "peer {i} must survive the flood");
    }
    // A newly announced honest peer can still get in, by evicting hearsay.
    assert!(b.hello(id(500), addr(500)));
    assert!(b.get(&id(500)).is_some());
    assert_eq!(b.len(), MAX_KNOWN_PEERS);
}

#[test]
fn failed_dials_back_off_then_evict() {
    let mut b = PeerBook::new(id(ME));
    let now = Instant::now();
    b.gossip(id(1), id(9), addr(9));
    b.dial_failed(id(9), now);
    assert!(b.candidates(10, now, |_| false).is_empty(), "backing off");
    assert_eq!(b.candidates(10, now + Duration::from_secs(5), |_| false).len(), 1);
    for _ in 1..MAX_FAILURES_UNVERIFIED {
        b.dial_failed(id(9), now);
    }
    assert!(b.get(&id(9)).is_none(), "unreachable hearsay is dropped");
    // Verified peers get more chances.
    b.hello(id(5), addr(5));
    b.dial_succeeded(id(5), &addr(5));
    for _ in 0..MAX_FAILURES_UNVERIFIED {
        b.dial_failed(id(5), now);
    }
    assert!(b.get(&id(5)).is_some());
    for _ in MAX_FAILURES_UNVERIFIED..MAX_FAILURES_VERIFIED {
        b.dial_failed(id(5), now);
    }
    assert!(b.get(&id(5)).is_none());
}

#[test]
fn dial_order_prefers_verified_and_cannot_be_ground() {
    let now = Instant::now();
    let mut b = PeerBook::new(id(ME));
    // Attacker entries with the smallest possible addresses come first by
    // address order; they must not crowd out a verified peer.
    for i in 0..20 {
        let mut a = [0u8; 32];
        a[31] = i as u8 + 2;
        b.gossip(id(77), Address(a), addr(200 + i));
    }
    b.hello(id(9), addr(9));
    b.dial_succeeded(id(9), &addr(9));
    let c = b.candidates(3, now, |_| false);
    assert_eq!(c[0].0, id(9), "verified first");
    // Salted order differs between nodes, so no address is first everywhere.
    let firsts: std::collections::BTreeSet<_> = (0..16)
        .map(|_| {
            let mut b = PeerBook::new(id(ME));
            for i in 0..20 {
                b.gossip(id(77 + i), id(300 + i), addr(300 + i));
            }
            b.candidates(1, now, |_| false)[0].0
        })
        .collect();
    assert!(firsts.len() > 1, "dial order must be node-specific");
    // Connected or banned peers are skipped.
    assert!(b.candidates(10, now, |a| *a == id(9)).iter().all(|(a, _)| *a != id(9)));
}

#[test]
fn only_vouched_entries_are_shared() {
    let mut b = PeerBook::new(id(ME));
    b.hello(id(1), addr(1)); // self-claimed over an authenticated connection
    b.gossip(id(1), id(2), addr(2)); // hearsay
    b.gossip(id(1), id(3), addr(3));
    b.dial_succeeded(id(3), &addr(3)); // hearsay we then verified
    let shared: Vec<_> = b.shareable().into_iter().map(|(a, _)| a).collect();
    assert!(shared.contains(&id(1)) && shared.contains(&id(3)));
    assert!(!shared.contains(&id(2)), "unverified hearsay is not forwarded");
    // A verified address must match: success at another address verifies nothing.
    b.dial_succeeded(id(2), &addr(99));
    assert!(!b.get(&id(2)).unwrap().verified);
}
