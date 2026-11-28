//! Cost of a contract call (counter.increment), averaged over many calls.
//! Run: cargo run --release --example feistel_bench

use pqchain::crypto::*;
use pqchain::feistel::{Action, FeistelTx};
use pqchain::ledger::*;
use std::time::Instant;

fn main() {
    let alice = Keypair::from_seed([1; 32]);
    let v = Keypair::from_seed([2; 32]);
    let mut l = Ledger::genesis(vec![GenesisValidator { signing_key: v.public.clone(), withdrawal: v.address(), stake: 2_000 }], &[]);
    l.feistel.balances.insert(alice.address(), 1_000_000_000);
    let small = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/contracts/counter.wat")).unwrap();
    // Same contract plus 3,000 filler functions (~100 KB of code).
    let filler: String = (0..3000).map(|i| format!("(func $f{i} (result i64) (i64.add (i64.const {i}) (i64.mul (i64.const 3) (i64.const 7))))\n")).collect();
    let t = small.trim_end();
    let big = t[..t.len() - 1].to_string() + &filler + ")"; // drop the module's closing paren, add fillers
    let mut nonce = 0;
    for (name, src) in [("counter (small)", small), ("counter + 3,000 functions", big)] {
        let code = wat::parse_str(&src).unwrap();
        let size = code.len();
        let r = l.apply_feistel(&FeistelTx::new(&alice, nonce, 49_000_000, Action::Deploy { code })).unwrap();
        nonce += 1;
        let c = r.contract.unwrap_or_else(|| panic!("deploy failed: {:?}", r.error));
        let n = 300u64;
        let txs: Vec<FeistelTx> = (0..n)
            .map(|i| FeistelTx::new(&alice, nonce + i, 200_000, Action::Call { contract: c, method: "increment".into(), input: vec![], value: 0 }))
            .collect();
        nonce += n;
        let t = Instant::now();
        for tx in &txs {
            assert!(l.apply_feistel(tx).unwrap().ok);
        }
        println!("{name:<28} {:>7} bytes: {:?} per call (incl. signature check)", size, t.elapsed() / n as u32);
    }
}
