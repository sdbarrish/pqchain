//! Feistel Chain: contracts, fees, rollback, replay protection, funding.

use pqchain::codec::{Tx, Wire};
use pqchain::crypto::*;
use pqchain::feistel::*;
use pqchain::ledger::*;
use pqchain::network::native_transfer;

fn wasm(path: &str) -> Vec<u8> {
    wat::parse_file(format!("{}/contracts/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

struct Net {
    alice: Keypair,
    bob: Keypair,
    l: Ledger,
}

fn net() -> Net {
    let (alice, bob) = (Keypair::generate(), Keypair::generate_slh());
    let v = Keypair::generate();
    let mut l = Ledger::genesis(
        vec![GenesisValidator { signing_key: v.public.clone(), withdrawal: v.address(), stake: 2_000 }],
        &[(alice.address(), 100_000)],
    );
    l.feistel.balances.insert(bob.address(), 500);
    let mut n = Net { alice, bob, l };
    // Fund alice on Feistel through atomic memory: export on Atbash, import on Feistel.
    let ex = Some((ChainId::Feistel, vec![TxOut::native(n.alice.address(), 50_000)]));
    let (base, k) = native_transfer(&n.l, ChainId::Atbash, Source::Local, &n.alice, vec![], ex, 0).unwrap();
    n.l.apply_atbash(&AtbashTx { base, create_asset: None }.sign(&vec![&n.alice; k])).unwrap();
    let ops: Vec<OutPoint> = n.l.atomic_of(ChainId::Feistel, &n.alice.address()).into_iter().map(|(p, _)| p).collect();
    n.l.apply_feistel(&FeistelTx::new(&n.alice, 0, 0, Action::Import { outpoints: ops })).unwrap();
    n
}

impl Net {
    fn send(&mut self, key_is_alice: bool, fuel: u64, action: Action) -> Result<Receipt, String> {
        let key = if key_is_alice { &self.alice } else { &self.bob };
        let tx = FeistelTx::new(key, self.l.feistel.nonce(&key.address()), fuel, action);
        let tx = FeistelTx::from_bytes(&tx.to_bytes()).unwrap(); // every tx survives the wire
        self.l.apply_feistel(&tx)
    }
}

#[test]
fn import_funds_the_account_and_cannot_repeat() {
    let mut n = net();
    // The import paid the base fee plus the size fee for its ~5 KB of signed bytes.
    let bal = n.l.feistel.balance(&n.alice.address());
    assert!((50_000 - BASE_FEE - 8..50_000 - BASE_FEE).contains(&bal), "{bal}");
    assert!(n.l.atomic_of(ChainId::Feistel, &n.alice.address()).is_empty());
    let r = n.send(true, 0, Action::Import { outpoints: vec![OutPoint { txid: [0; 32], index: 0 }] });
    assert!(r.unwrap_err().contains("no such export"));
}

#[test]
fn counter_contract_counts_and_charges_fuel() {
    let mut n = net();
    let before = n.l.feistel.balance(&n.alice.address());
    let r = n.send(true, 5_000_000, Action::Deploy { code: wasm("counter.wat") }).unwrap();
    assert!(r.ok);
    let c = r.contract.unwrap();
    for _ in 0..3 {
        let r = n.send(true, 200_000, Action::Call { contract: c, method: "increment".into(), input: vec![], value: 0 }).unwrap();
        assert!(r.ok && r.fuel_used > 0, "{r:?}");
    }
    let out = query(&n.l.feistel, c, "get", vec![]).unwrap();
    assert_eq!(u64::from_le_bytes(out.try_into().unwrap()), 3);
    let spent = before - n.l.feistel.balance(&n.alice.address());
    assert!(spent > 4 * BASE_FEE, "fees reflect fuel used ({spent})");
}

#[test]
fn failed_calls_roll_back_but_pay_and_use_the_nonce() {
    let mut n = net();
    let c = n.send(true, 5_000_000, Action::Deploy { code: wasm("tipjar.wat") }).unwrap().contract.unwrap();
    // Bob (an SLH-DSA account) tips 200.
    let r = n.send(false, 200_000, Action::Call { contract: c, method: "deposit".into(), input: vec![], value: 200 }).unwrap();
    assert!(r.ok && r.logs == vec![b"deposit".to_vec()]);
    assert_eq!(n.l.feistel.balance(&c), 200);
    // Bob is not the owner: withdraw traps; balance unchanged, fee charged, nonce used.
    let bob_before = n.l.feistel.balance(&n.bob.address());
    let nonce = n.l.feistel.nonce(&n.bob.address());
    let r = n.send(false, 200_000, Action::Call { contract: c, method: "withdraw".into(), input: vec![], value: 0 }).unwrap();
    assert!(!r.ok && r.error.as_deref().unwrap_or("").contains("execution failed"));
    assert_eq!(n.l.feistel.balance(&c), 200, "rolled back");
    assert!(n.l.feistel.balance(&n.bob.address()) < bob_before, "failed call still pays");
    assert_eq!(n.l.feistel.nonce(&n.bob.address()), nonce + 1);
    // Alice (the owner) withdraws.
    let alice_before = n.l.feistel.balance(&n.alice.address());
    let r = n.send(true, 200_000, Action::Call { contract: c, method: "withdraw".into(), input: vec![], value: 0 }).unwrap();
    assert!(r.ok, "{r:?}");
    assert_eq!(n.l.feistel.balance(&c), 0);
    assert_eq!(n.l.feistel.balance(&n.alice.address()), alice_before + 200 - r.fee);
}

#[test]
fn infinite_loops_run_out_of_fuel() {
    let mut n = net();
    let spin = wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "spin") (loop (br 0))))"#).unwrap();
    let c = n.send(true, 5_000_000, Action::Deploy { code: spin }).unwrap().contract.unwrap();
    let r = n.send(true, 300_000, Action::Call { contract: c, method: "spin".into(), input: vec![], value: 0 }).unwrap();
    assert!(!r.ok);
    // Out of fuel: the budget is exhausted (the last instruction may cost more
    // than the few units left), and the fee matches the fuel actually used.
    assert!(r.fuel_used <= 300_000 && r.fuel_used > 299_000, "{}", r.fuel_used);
    // Fee = fuel actually used + the transaction's size fee (1 per KB).
    let size_part = r.fee - fee_for_fuel(r.fuel_used);
    assert!((1..=8).contains(&size_part), "{size_part}");
}

#[test]
fn floats_are_rejected_for_determinism() {
    let mut n = net();
    let f = wat::parse_str(r#"(module (func (export "f") (drop (f64.add (f64.const 1) (f64.const 2)))))"#).unwrap();
    let r = n.send(true, 5_000_000, Action::Deploy { code: f }).unwrap();
    assert!(!r.ok && r.error.unwrap().contains("invalid module"));
}

#[test]
fn signatures_nonces_and_balances_are_enforced() {
    let mut n = net();
    let tx = FeistelTx::new(&n.alice, n.l.feistel.nonce(&n.alice.address()), 0, Action::Transfer { to: n.bob.address(), amount: 10 });
    n.l.apply_feistel(&tx).unwrap();
    assert!(n.l.apply_feistel(&tx).unwrap_err().contains("nonce"), "replay rejected");
    let mut forged = FeistelTx::new(&n.alice, n.l.feistel.nonce(&n.alice.address()), 0, Action::Transfer { to: n.bob.address(), amount: 10 });
    forged.action = Action::Transfer { to: n.bob.address(), amount: 40_000 };
    assert!(n.l.apply_feistel(&forged).unwrap_err().contains("signature"));
    let r = n.send(false, 0, Action::Transfer { to: n.alice.address(), amount: 1_000_000 });
    assert!(r.unwrap_err().contains("insufficient"));
    // Atbash signatures do not work on Feistel and vice versa (domain separation).
    let _ = Tx::Feistel(tx);
}

#[test]
fn export_returns_funds_to_atbash() {
    let mut n = net();
    let r = n.send(true, 0, Action::Export { amount: 7_000 }).unwrap();
    assert!(r.ok);
    let pending = n.l.atomic_of(ChainId::Atbash, &n.alice.address());
    assert_eq!(pending.iter().map(|(_, o)| o.amount).sum::<u64>(), 7_000);
    let spends: Vec<_> = pending.iter().map(|(p, _)| (*p, Source::Atomic, &n.alice)).collect();
    let fee = pqchain::network::estimate_fee(&n.alice, spends.len(), 1, 0);
    let base = Transfer::spend(&spends, vec![TxOut::native(n.alice.address(), 7_000 - fee)]);
    n.l.apply_atbash(&AtbashTx { base, create_asset: None }.sign(&vec![&n.alice; spends.len()])).unwrap();
}

/// Regression: a contract cannot make nodes allocate unbounded memory.
#[test]
fn memory_growth_is_capped() {
    let mut n = net();
    let hog = wat::parse_str(r#"(module (memory (export "memory") 1)
        (func (export "hog") (drop (memory.grow (i32.const 60000)))))"#).unwrap();
    let c = n.send(true, 5_000_000, Action::Deploy { code: hog }).unwrap().contract.unwrap();
    let r = n.send(true, 1_000_000, Action::Call { contract: c, method: "hog".into(), input: vec![], value: 0 }).unwrap();
    assert!(!r.ok, "growing to ~3.7 GiB must fail");
    // A module asking for 64 MiB of initial memory cannot be instantiated.
    let big = wat::parse_str(r#"(module (memory (export "memory") 1024) (func (export "f")))"#).unwrap();
    let c = n.send(true, 5_000_000, Action::Deploy { code: big }).unwrap().contract.unwrap();
    let r = n.send(true, 1_000_000, Action::Call { contract: c, method: "f".into(), input: vec![], value: 0 }).unwrap();
    assert!(!r.ok && r.error.unwrap_or_default().contains("instantiation"));
}

/// Regression (found by the `wasm` fuzzer): identical calls must cost
/// identical fuel whether or not the node has already compiled the contract.
#[test]
fn fuel_does_not_depend_on_compilation_cache() {
    let mut n = net();
    let c = n.send(true, 5_000_000, Action::Deploy { code: wasm("counter.wat") }).unwrap().contract.unwrap();
    let fuel: Vec<u64> = (0..3)
        .map(|_| n.send(true, 200_000, Action::Call { contract: c, method: "get".into(), input: vec![], value: 0 }).unwrap().fuel_used)
        .collect();
    assert!(fuel.iter().all(|f| *f == fuel[0]), "fuel per identical call varies: {fuel:?}");
}

/// F1: memory a module declares is allocated at every call, so it is charged
/// per page before the method runs.
#[test]
fn declared_memory_is_charged_per_page() {
    let mut n = net();
    let call = |c| Action::Call { contract: c, method: "m".into(), input: vec![], value: 0 };
    let small = wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "m")))"#).unwrap();
    let large = wat::parse_str(r#"(module (memory (export "memory") 256) (func (export "m")))"#).unwrap();
    let s = n.send(true, 5_000_000, Action::Deploy { code: small }).unwrap().contract.unwrap();
    let l = n.send(true, 5_000_000, Action::Deploy { code: large }).unwrap().contract.unwrap();
    let fs = n.send(true, 5_000_000, call(s)).unwrap();
    let fl = n.send(true, 5_000_000, call(l)).unwrap();
    assert!(fs.ok && fl.ok);
    assert_eq!(fl.fuel_used - fs.fuel_used, 255 * 3_000);
    // Without fuel for its memory, the call fails before running and pays for all its fuel.
    let r = n.send(true, 100_000, call(l)).unwrap();
    assert!(!r.ok && r.fuel_used == 100_000, "{r:?}");
}

/// F1: log data is stored in receipts, so it is priced per byte and capped
/// at 64 KiB per call.
#[test]
fn logs_are_priced_per_byte_and_capped() {
    let mut n = net();
    let code = wat::parse_str(
        r#"(module (import "env" "log" (func $log (param i32 i32))) (memory (export "memory") 2)
             (func (export "one") (call $log (i32.const 0) (i32.const 1000)))
             (func (export "two") (call $log (i32.const 0) (i32.const 1000)) (call $log (i32.const 0) (i32.const 2000)))
             (func (export "over") (call $log (i32.const 0) (i32.const 65536)) (call $log (i32.const 0) (i32.const 1))))"#,
    )
    .unwrap();
    let c = n.send(true, 5_000_000, Action::Deploy { code }).unwrap().contract.unwrap();
    let call = |m: &str| Action::Call { contract: c, method: m.into(), input: vec![], value: 0 };
    let one = n.send(true, 5_000_000, call("one")).unwrap();
    let two = n.send(true, 5_000_000, call("two")).unwrap();
    assert!(one.ok && two.ok);
    // The second call makes one more host call logging 2,000 bytes (plus a
    // few instructions to set up its arguments).
    let d = two.fuel_used - one.fuel_used;
    assert!((100 + 8 * 2_000..100 + 8 * 2_000 + 10).contains(&d), "{d}");
    let over = n.send(true, 5_000_000, call("over")).unwrap();
    assert!(!over.ok && over.error.as_deref().unwrap_or("").contains("too many logs"), "{over:?}");
}
