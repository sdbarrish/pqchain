//! D6: size-based minimum fees and the mempool fee market.

use pqchain::codec::{Tx, Wire};
use pqchain::crypto::*;
use pqchain::ledger::*;
use pqchain::mempool::Mempool;
use pqchain::network::{estimate_fee, native_transfer};

struct Net {
    vals: Vec<Keypair>,
    users: Vec<Keypair>,
    l: Ledger,
}

fn net() -> Net {
    let vals: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let users: Vec<Keypair> = (0..5).map(|_| Keypair::generate()).collect();
    let funds: Vec<_> = users.iter().map(|u| (u.address(), 1_000)).collect();
    let l = Ledger::genesis(
        vals.iter()
            .map(|v| GenesisValidator {
                signing_key: v.public.clone(),
                withdrawal: v.address(),
                stake: 2_000,
            })
            .collect(),
        &funds,
    );
    Net { vals, users, l }
}

/// A payment from user `i` that burns `tip` on top of the minimum fee.
fn pay(n: &Net, i: usize, tip: u64) -> Tx {
    let u = &n.users[i];
    let to = TxOut::native(n.vals[0].address(), 10);
    let (base, k) =
        native_transfer(&n.l, ChainId::Atbash, Source::Local, u, vec![to], None, tip).unwrap();
    Tx::Utxo(
        ChainId::Atbash,
        AtbashTx {
            base,
            create_asset: None,
        }
        .sign(&vec![u; k]),
    )
}

#[test]
fn minimum_fee_grows_with_size() {
    let n = net();
    let u = &n.users[0];
    let utxo = n.l.utxos_of(ChainId::Atbash, &u.address())[0].0;
    let tx = |fee: u64| {
        let base = Transfer::spend(
            &[(utxo, Source::Local, u)],
            vec![TxOut::native(u.address(), 1_000 - fee)],
        );
        AtbashTx {
            base,
            create_asset: None,
        }
        .sign(&[u])
    };
    // An ML-DSA payment is ~5.4 KB (public key + signature), so it owes 1 + 6.
    let need = TX_FEE + size_fee(tx(0).to_bytes().len());
    assert!(need > TX_FEE + 4, "{need}");
    let err = n.l.clone().apply_atbash(&tx(need - 1)).unwrap_err();
    assert!(err.contains("fee"), "{err}");
    n.l.clone().apply_atbash(&tx(need)).unwrap();
    // The wallet's estimate covers the real size.
    assert!(estimate_fee(u, 1, 1, 0) >= need);
    // A larger transaction (more inputs) owes more.
    assert!(estimate_fee(u, 3, 1, 0) > estimate_fee(u, 1, 1, 0));
}

#[test]
fn full_pool_admits_only_higher_rates_and_evicts_the_cheapest() {
    let n = net();
    let mut pool = Mempool::new(2);
    let cheap = pay(&n, 0, 0);
    let mid = pay(&n, 1, 5);
    pool.insert(cheap.clone(), &n.l).unwrap();
    pool.insert(mid.clone(), &n.l).unwrap();
    // Same rate as the cheapest: refused.
    let err = pool.insert(pay(&n, 2, 0), &n.l).unwrap_err();
    assert!(err.contains("mempool full"), "{err}");
    assert!(pool.min_rate_per_kb() > 0.0);
    // Higher rate: the cheapest is evicted.
    let rich = pay(&n, 3, 50);
    pool.insert(rich.clone(), &n.l).unwrap();
    assert_eq!(pool.len(), 2);
    assert!(!pool.contains(&cheap.id()));
    assert!(pool.contains(&mid.id()) && pool.contains(&rich.id()));
    // Invalid transactions never get in, whatever they pay.
    let mut stolen = pay(&n, 4, 100);
    if let Tx::Utxo(_, t) = &mut stolen {
        t.base.outputs[0].amount += 1;
    }
    assert!(pool.insert(stolen, &n.l).is_err());
}

#[test]
fn proposers_pick_highest_rate_first_and_free_proofs_before_all() {
    let n = net();
    let mut pool = Mempool::new(100);
    let txs: Vec<Tx> = (0..4).map(|i| pay(&n, i, [0, 30, 10, 20][i])).collect();
    for t in &txs {
        pool.insert(t.clone(), &n.l).unwrap();
    }
    let picked = pool.select(ChainId::Atbash, &n.l, 3);
    let ids: Vec<_> = picked.iter().map(|t| t.id()).collect();
    assert_eq!(
        ids,
        vec![txs[1].id(), txs[3].id(), txs[2].id()],
        "by fee rate, capped at 3"
    );

    // A fee-free exit (validity-limited) ranks above any paying transaction.
    let exit = Tx::Kerckhoffs(KerckhoffsTx::exit(n.vals[3].address(), &n.vals[3]));
    let k_pay = {
        let mut l = n.l.clone();
        let ex = Some((
            ChainId::Kerckhoffs,
            vec![TxOut::native(n.users[4].address(), 500)],
        ));
        let (base, k) = native_transfer(
            &l,
            ChainId::Atbash,
            Source::Local,
            &n.users[4],
            vec![],
            ex,
            0,
        )
        .unwrap();
        l.apply_atbash(
            &AtbashTx {
                base,
                create_asset: None,
            }
            .sign(&vec![&n.users[4]; k]),
        )
        .unwrap();
        let out = TxOut::native(n.vals[0].address(), 10);
        let (base, k) = native_transfer(
            &l,
            ChainId::Kerckhoffs,
            Source::Atomic,
            &n.users[4],
            vec![out],
            None,
            200,
        )
        .unwrap();
        (
            l,
            Tx::Kerckhoffs(
                KerckhoffsTx {
                    base,
                    kind: KerckhoffsKind::Transfer,
                }
                .sign(&vec![&n.users[4]; k]),
            ),
        )
    };
    let (l, rich) = k_pay;
    let mut pool = Mempool::new(100);
    pool.insert(rich.clone(), &l).unwrap();
    pool.insert(exit.clone(), &l).unwrap();
    let picked = pool.select(ChainId::Kerckhoffs, &l, 10);
    assert_eq!(picked[0].id(), exit.id());
    assert_eq!(picked.len(), 2);
}

#[test]
fn dependent_transactions_follow_their_cheaper_parent() {
    let n = net();
    let u = &n.users[0];
    // Parent pays the minimum; the child spends the parent's change and pays a lot.
    let parent = pay(&n, 0, 0);
    let mut after = n.l.clone();
    parent.apply(&mut after).unwrap();
    let (base, k) = native_transfer(
        &after,
        ChainId::Atbash,
        Source::Local,
        u,
        vec![TxOut::native(n.vals[1].address(), 5)],
        None,
        300,
    )
    .unwrap();
    let child = Tx::Utxo(
        ChainId::Atbash,
        AtbashTx {
            base,
            create_asset: None,
        }
        .sign(&vec![u; k]),
    );
    let mut pool = Mempool::new(10);
    pool.insert(parent.clone(), &n.l).unwrap();
    pool.insert(child.clone(), &n.l).unwrap();
    let picked: Vec<_> = pool
        .select(ChainId::Atbash, &n.l, 10)
        .iter()
        .map(|t| t.id())
        .collect();
    assert_eq!(picked, vec![parent.id(), child.id()]);
    // Once the parent is in a block, the child is still pending and valid.
    let mut next = n.l.clone();
    parent.apply(&mut next).unwrap();
    pool.revalidate(&next);
    assert!(
        !pool.contains(&parent.id()),
        "included parent leaves the pool"
    );
    assert!(pool.contains(&child.id()), "child stays pending");
}
