//! C5 / B5: weak-subjectivity checkpoints for full nodes; light clients that
//! follow Kerckhoffs certificates instead of trusting one node.

use pqchain::checkpoint::*;
use pqchain::consensus::FinalityCert;
use pqchain::crypto::*;
use pqchain::ledger::*;
use pqchain::node::{Engine, Msg, Store};
use pqchain::playfair::from_ledger_set;

fn genesis(keys: &[Keypair]) -> Ledger {
    Ledger::genesis(
        keys.iter()
            .map(|k| GenesisValidator { signing_key: k.public.clone(), withdrawal: k.address(), stake: 2_000 })
            .collect(),
        &[],
    )
}

/// A certified Kerckhoffs history of `n` blocks; `salt` varies the
/// timestamps so two histories from the same genesis differ (a long-range
/// fork signed by the same keys).
fn history(keys: &[Keypair], n: u64, salt: u64) -> (Ledger, Vec<(Block, FinalityCert)>) {
    let mut l = genesis(keys);
    let mut out: Vec<(Block, FinalityCert)> = Vec::new();
    for _ in 0..n {
        let (h, parent) = l.tip(ChainId::Kerckhoffs);
        let who = l.scheduled_proposer(ChainId::Kerckhoffs, h + 1, &parent, 0, l.current_anchor()).unwrap();
        let key = keys.iter().find(|k| k.address() == who).unwrap();
        let last = out.last().map(|(_, c)| c.clone());
        let b = propose_with_cert(&l, key, ChainId::Kerckhoffs, Body::Kerckhoffs(vec![]), 1_000 * salt + h + 1, 0, last);
        l.apply_block(&b).unwrap();
        let mut cert = FinalityCert::new(ChainId::Kerckhoffs, h + 1, b.hash());
        for k in keys {
            cert.add_vote(k);
        }
        out.push((b, cert));
    }
    (l, out)
}

fn engine(l: Ledger, tag: &str) -> (Engine, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("pqchain-cp-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (store, records) = Store::open(&dir).unwrap();
    (Engine::new(tag.into(), Keypair::generate(), l, store, records).unwrap(), dir)
}

fn pin(l: &Ledger, blocks: &[(ChainId, u64, Hash)]) -> Checkpoint {
    let mut cp = Checkpoint::from_genesis(&l.network_id, &l.validators);
    cp.blocks = blocks
        .iter()
        .map(|(c, h, hash)| PinnedBlock { chain: pqchain::node::chain_slug(*c), height: *h, hash: hex::encode(hash) })
        .collect();
    cp
}

#[test]
fn a_checkpoint_rejects_a_long_range_fork_during_sync() {
    let keys: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let (_, real) = history(&keys, 4, 1);
    let (_, fork) = history(&keys, 4, 2); // same (e.g. leaked) keys, other history
    assert_ne!(real[2].0.hash(), fork[2].0.hash());
    let cp = pin(&genesis(&keys), &[(ChainId::Kerckhoffs, 3, real[2].0.hash())]);

    // Without the checkpoint, a fresh node would follow the fork: it is
    // validly certified by the genesis keys.
    let (mut naive, d0) = engine(genesis(&keys), "naive");
    naive.on_msg(keys[0].address(), Msg::Blocks(fork.clone()));
    assert_eq!(naive.ledger.tip(ChainId::Kerckhoffs).0, 4, "certificates alone cannot tell histories apart");

    // With it, the fork is refused at the pinned height.
    let (mut e, d1) = engine(genesis(&keys), "pinned");
    e.set_checkpoint(&cp).unwrap();
    e.on_msg(keys[0].address(), Msg::Blocks(fork));
    assert!(e.ledger.tip(ChainId::Kerckhoffs).0 < 3);
    assert!(e.checkpoint_violation.as_deref().unwrap_or("").contains("long-range"));
    assert!(e.status_json()["checkpoint_violation"].is_string());

    // The real history passes.
    let (mut ok, d2) = engine(genesis(&keys), "real");
    ok.set_checkpoint(&cp).unwrap();
    ok.on_msg(keys[0].address(), Msg::Blocks(real));
    assert_eq!(ok.ledger.tip(ChainId::Kerckhoffs).0, 4);
    assert!(ok.checkpoint_violation.is_none());
    for d in [d0, d1, d2] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn checkpoints_must_match_the_network_and_local_history() {
    let keys: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let (_, real) = history(&keys, 2, 1);
    let (mut e, dir) = engine(genesis(&keys), "local");
    e.on_msg(keys[0].address(), Msg::Blocks(real.clone()));
    assert_eq!(e.ledger.tip(ChainId::Kerckhoffs).0, 2);
    // Contradicting what this node already accepted: refuse to start.
    let bad = pin(&genesis(&keys), &[(ChainId::Kerckhoffs, 2, [7; 32])]);
    assert!(e.set_checkpoint(&bad).unwrap_err().contains("followed another history"));
    // Another network.
    let mut other = pin(&genesis(&keys), &[]);
    other.network_id = hex::encode([9u8; 32]);
    assert!(e.set_checkpoint(&other).unwrap_err().contains("another network"));
    // Matching: fine. The node's own checkpoint matches itself.
    e.set_checkpoint(&pin(&genesis(&keys), &[(ChainId::Kerckhoffs, 2, real[1].0.hash())])).unwrap();
    let own = e.checkpoint();
    assert_eq!(own.kerckhoffs_height, 2);
    e.set_checkpoint(&own).unwrap();
    // Duplicate pins are malformed.
    let mut dup = own.clone();
    dup.blocks.push(dup.blocks[0].clone());
    assert!(dup.pins().unwrap_err().contains("twice"));
    // JSON round trip.
    let json = serde_json::to_string(&own).unwrap();
    assert_eq!(serde_json::from_str::<Checkpoint>(&json).unwrap(), own);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn light_client_follows_certificates_from_genesis() {
    let keys: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let (l, real) = history(&keys, 3, 1);
    let cp = Checkpoint::from_genesis(&l.network_id, &genesis(&keys).validators);
    let mut lc = cp.light_client().unwrap();
    for (b, cert) in &real {
        let h = b.header().height;
        let set = from_ledger_set(l.validators_at(h).unwrap());
        // A forged certificate (keys outside the trusted set) is refused.
        let strangers: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
        let mut forged = FinalityCert::new(ChainId::Kerckhoffs, h, b.hash());
        for k in &strangers {
            forged.add_vote(k);
        }
        assert!(follow(&mut lc.clone(), b.header(), &forged, set.clone()).is_err());
        // A validator list that does not match the header's set root is refused.
        let fake_set = from_ledger_set(&genesis(&strangers).validators);
        assert!(follow(&mut lc.clone(), b.header(), cert, fake_set).unwrap_err().contains("set root"));
        follow(&mut lc, b.header(), cert, set).unwrap();
    }
    assert_eq!(lc.tip, 3);
    // Headers must come in order.
    let mut fresh = cp.light_client().unwrap();
    let (b3, c3) = &real[2];
    assert!(follow(&mut fresh, b3.header(), c3, from_ledger_set(l.validators_at(3).unwrap())).is_err());
    // A tampered trust set cannot be loaded.
    let mut tampered = cp.clone();
    tampered.validators.truncate(tampered.validators.len() - 2);
    assert!(tampered.light_client().is_err());
}
