//! C2: finality votes and final chits are signed; contradicting ones are slashable.

use pqchain::codec::{Tx, Wire};
use pqchain::consensus::vote_msg;
use pqchain::crypto::*;
use pqchain::ledger::*;
use pqchain::node::{Engine, Msg, Store};

fn setup() -> (Vec<Keypair>, Keypair, Ledger) {
    let vals: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let alice = Keypair::generate();
    let l = Ledger::genesis(
        vals.iter()
            .map(|v| GenesisValidator { signing_key: v.public.clone(), withdrawal: v.address(), stake: 2_000 })
            .collect(),
        &[(alice.address(), 1_000)],
    );
    (vals, alice, l)
}

fn vote(k: &Keypair, c: ChainId, h: u64, hash: Hash) -> (Hash, Signature) {
    (hash, k.sign(ctx::VOTE, &vote_msg(c, h, &hash)))
}

fn slash_vote(voter: &Keypair, a: (Hash, Signature), b: (Hash, Signature)) -> KerckhoffsTx {
    let kind = KerckhoffsKind::SlashVote { chain: ChainId::Atbash, height: 5, voter: voter.address(), a, b };
    KerckhoffsTx { base: Transfer::default(), kind }
}

#[test]
fn conflicting_votes_slash_the_validator() {
    let (vals, alice, mut l) = setup();
    let v = &vals[1];
    l.delegations.push(Delegation { node: v.address(), stake: 300, reward: alice.address() });
    l.validators.get_mut(&v.address()).unwrap().delegated = 300;
    let burned = l.burned;
    let tx = slash_vote(v, vote(v, ChainId::Atbash, 5, [1; 32]), vote(v, ChainId::Atbash, 5, [2; 32]));
    let tx = KerckhoffsTx::from_bytes(&tx.to_bytes()).unwrap(); // evidence survives the wire
    l.apply_kerckhoffs(&tx).unwrap();
    assert!(l.validators[&v.address()].slashed);
    assert_eq!(l.burned - burned, 2_000, "own stake burned");
    assert_eq!(l.balance(ChainId::Kerckhoffs, &alice.address(), &NATIVE), 300, "delegators refunded");
    let again = slash_vote(v, vote(v, ChainId::Atbash, 5, [1; 32]), vote(v, ChainId::Atbash, 5, [3; 32]));
    assert!(l.apply_kerckhoffs(&again).unwrap_err().contains("already slashed"));
}

#[test]
fn invalid_vote_evidence_is_rejected() {
    let (vals, _, l) = setup();
    let (v, other) = (&vals[1], &vals[2]);
    let err = |tx: KerckhoffsTx| l.clone().apply_kerckhoffs(&tx).unwrap_err();
    // Same block twice is not equivocation.
    assert!(err(slash_vote(v, vote(v, ChainId::Atbash, 5, [1; 32]), vote(v, ChainId::Atbash, 5, [1; 32])))
        .contains("same block"));
    // A signature by someone else.
    assert!(err(slash_vote(v, vote(v, ChainId::Atbash, 5, [1; 32]), vote(other, ChainId::Atbash, 5, [2; 32])))
        .contains("signature invalid"));
    // Votes at different heights or chains are not evidence.
    assert!(err(slash_vote(v, vote(v, ChainId::Atbash, 5, [1; 32]), vote(v, ChainId::Atbash, 6, [2; 32])))
        .contains("signature invalid"));
    assert!(err(slash_vote(v, vote(v, ChainId::Atbash, 5, [1; 32]), vote(v, ChainId::Kerckhoffs, 5, [2; 32])))
        .contains("signature invalid"));
    // Unknown validator.
    let stranger = Keypair::generate();
    assert!(err(slash_vote(
        &stranger,
        vote(&stranger, ChainId::Atbash, 5, [1; 32]),
        vote(&stranger, ChainId::Atbash, 5, [2; 32])
    ))
    .contains("unknown validator"));
}

#[test]
fn chits_carry_signatures_on_the_wire() {
    let k = Keypair::generate();
    let (h, s) = vote(&k, ChainId::Atbash, 1, [9; 32]);
    for m in [
        Msg::Chits { id: 1, pref: Some(h), sig: Some(s) },
        Msg::Chits { id: 2, pref: Some(h), sig: None },
        Msg::Chits { id: 3, pref: None, sig: None },
    ] {
        let bytes = m.to_bytes();
        assert_eq!(Msg::from_bytes(&bytes).unwrap().to_bytes(), bytes);
    }
    // A signature without a preference is malformed.
    let mut bad = Msg::Chits { id: 3, pref: None, sig: None }.to_bytes();
    *bad.last_mut().unwrap() = 1;
    assert!(Msg::from_bytes(&bad).is_err());
}

#[test]
fn nodes_detect_conflicting_votes_and_submit_evidence() {
    let (vals, _, l) = setup();
    let dir = std::env::temp_dir().join(format!("pqchain-voteslash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (store, records) = Store::open(&dir).unwrap();
    let mut e = Engine::new("observer".into(), Keypair::generate(), l, store, records).unwrap();
    let liar = &vals[2];
    let (a, b) = (vote(liar, ChainId::Atbash, 1, [1; 32]), vote(liar, ChainId::Atbash, 1, [2; 32]));
    let msg = |(hash, sig): (Hash, Signature)| Msg::Vote { chain: ChainId::Atbash, height: 1, hash, voter: liar.address(), sig };
    e.on_msg(vals[0].address(), msg(a.clone()));
    assert_eq!(e.status_json()["mempool"], 0, "one vote is fine");
    e.on_msg(vals[0].address(), msg(a.clone()));
    assert_eq!(e.status_json()["mempool"], 0, "a repeated vote is fine");
    // A forged second vote (bad signature) is ignored, not reported.
    let forged = (b.0, vals[3].sign(ctx::VOTE, &vote_msg(ChainId::Atbash, 1, &b.0)));
    e.on_msg(vals[0].address(), msg(forged));
    assert_eq!(e.status_json()["mempool"], 0);
    // A genuine contradicting vote produces slashing evidence in the mempool.
    e.on_msg(vals[1].address(), msg(b.clone()));
    let kind = KerckhoffsKind::SlashVote { chain: ChainId::Atbash, height: 1, voter: liar.address(), a, b };
    let evidence = Tx::Kerckhoffs(KerckhoffsTx { base: Transfer::default(), kind });
    assert_eq!(e.tx_status_json(&evidence.id(), 0)["status"], "pending");
    let _ = std::fs::remove_dir_all(&dir);
}
