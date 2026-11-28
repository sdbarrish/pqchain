//! How does per-transaction cost scale with state size?
//! Applies payments to ledgers holding N unspent outputs.
//! Run: cargo run --release --example state_bench

use pqchain::crypto::*;
use pqchain::ledger::*;
use pqchain::network::native_transfer;
use std::time::Instant;

fn main() {
    let alice = Keypair::from_seed([1; 32]);
    let v = Keypair::from_seed([2; 32]);
    println!("{:>10} {:>16} {:>18}", "UTXOs", "per tx (apply)", "ledger clone");
    for n in [10_000u32, 100_000, 500_000] {
        let mut l = Ledger::genesis(
            vec![GenesisValidator { signing_key: v.public.clone(), withdrawal: v.address(), stake: 2_000 }],
            &[(alice.address(), 1_000_000)],
        );
        let other = Address([7; 32]);
        for i in 0..n {
            l.atbash_utxos.insert(OutPoint { txid: Enc::new("bench").u64(i as u64).hash(), index: 0 }, TxOut::native(other, 1));
        }
        // Pre-sign transactions so only application is timed.
        let mut txs = Vec::new();
        let mut scratch = l.clone();
        for _ in 0..20 {
            let (base, k) = native_transfer(&scratch, ChainId::Atbash, Source::Local, &alice, vec![TxOut::native(other, 5)], None, 0).unwrap();
            let tx = AtbashTx { base, create_asset: None }.sign(&vec![&alice; k]);
            scratch.apply_atbash(&tx).unwrap();
            txs.push(tx);
        }
        let t = Instant::now();
        for tx in &txs {
            l.apply_atbash(tx).unwrap();
        }
        let per_tx = t.elapsed() / txs.len() as u32;
        let t = Instant::now();
        let c = l.clone();
        let clone = t.elapsed();
        drop(c);
        println!("{:>10} {:>16?} {:>18?}", n, per_tx, clone);
    }
}
