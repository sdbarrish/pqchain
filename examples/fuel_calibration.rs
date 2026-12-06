//! Fuel calibration (KNOWN_ISSUES F1): measure how long each kind of
//! contract operation takes per unit of fuel, relative to plain WebAssembly
//! instructions. An operation that costs much more time per fuel than the
//! baseline is under-priced: a contract could buy a lot of node CPU or memory
//! for little fee (a denial-of-service lever).
//!
//! Run: cargo run --release --example fuel_calibration
//! Each case is a contract method; timing subtracts an empty call (signature
//! check, instantiation) so only the measured work remains.

use pqchain::crypto::*;
use pqchain::feistel::{Action, FeistelTx};
use pqchain::ledger::*;
use std::time::Instant;

const IMPORTS: &str = r#"
  (import "env" "storage_read" (func $sread (param i32 i32 i32 i32) (result i32)))
  (import "env" "storage_write" (func $swrite (param i32 i32 i32 i32)))
  (import "env" "input" (func $input (param i32)))
  (import "env" "output" (func $output (param i32 i32)))
  (import "env" "log" (func $log (param i32 i32)))
  (import "env" "caller" (func $caller (param i32)))
"#;

/// A module with the shared imports, `pages` of memory, an `init` that
/// stores a 16 KiB value under key "k", and `run` with the given body.
fn module(pages: u32, run: &str) -> String {
    format!(
        r#"(module {IMPORTS}
  (memory (export "memory") {pages})
  (data (i32.const 0) "k")
  (func (export "init") (call $swrite (i32.const 0) (i32.const 1) (i32.const 1024) (i32.const 16384)))
  (func (export "empty"))
  (func (export "run") (local $i i32) {run}))"#
    )
}

/// `body` repeated `n` times in a counted loop.
fn repeat(n: u32, body: &str) -> String {
    format!(
        "(local.set $i (i32.const {n})) (loop $l {body} (local.set $i (i32.sub (local.get $i) (i32.const 1))) (br_if $l (local.get $i)))"
    )
}

struct Bench {
    l: Ledger,
    key: Keypair,
    nonce: u64,
}

impl Bench {
    fn tx(&mut self, action: Action) -> (u64, std::time::Duration, bool) {
        let tx = FeistelTx::new(&self.key, self.nonce, 49_000_000, action);
        self.nonce += 1;
        let t = Instant::now();
        let r = self.l.apply_feistel(&tx).expect("valid transaction");
        (r.fuel_used, t.elapsed(), r.ok)
    }
    fn deploy(&mut self, wat: &str) -> Address {
        let code = wat::parse_str(wat).expect("valid WAT");
        let tx = FeistelTx::new(&self.key, self.nonce, 49_000_000, Action::Deploy { code });
        self.nonce += 1;
        let r = self.l.apply_feistel(&tx).expect("valid transaction");
        r.contract.unwrap_or_else(|| panic!("deploy failed: {:?}", r.error))
    }
    /// (fuel, nanoseconds) of `run` minus `empty`, median of `reps`.
    fn measure(&mut self, c: Address, input: &[u8], reps: usize) -> (u64, f64) {
        let call = |m: &str| Action::Call { contract: c, method: m.into(), input: input.to_vec(), value: 0 };
        let mut samples = Vec::new();
        let mut fuel = 0;
        for _ in 0..reps {
            let (f0, t0, _) = self.tx(call("empty"));
            let (f1, t1, ok) = self.tx(call("run"));
            assert!(ok, "benchmark method failed: {:?}", self.l.feistel.balance(&self.key.address()));
            fuel = f1 - f0;
            samples.push(t1.as_nanos() as f64 - t0.as_nanos() as f64);
        }
        samples.sort_by(f64::total_cmp);
        (fuel, samples[reps / 2].max(1.0))
    }
}

fn main() {
    let key = Keypair::from_seed([1; 32]);
    let v = Keypair::from_seed([2; 32]);
    let mut l = Ledger::genesis(vec![GenesisValidator { signing_key: v.public.clone(), withdrawal: v.address(), stake: 2_000 }], &[]);
    l.feistel.balances.insert(key.address(), u64::MAX / 4);
    let mut b = Bench { l, key, nonce: 0 };

    let big_input = vec![7u8; 60_000];
    let cases: Vec<(&str, String, Vec<u8>)> = vec![
        ("instructions (i64 arithmetic loop)", module(1, &repeat(1_000_000, "(drop (i64.mul (i64.add (i64.const 3) (i64.const 4)) (i64.const 5)))")), vec![]),
        ("memory.fill 64 KiB", module(1, &repeat(200, "(memory.fill (i32.const 0) (i32.const 1) (i32.const 65536))")), vec![]),
        ("host call: caller()", module(1, &repeat(20_000, "(call $caller (i32.const 4096))")), vec![]),
        ("storage_read 16 KiB value", module(1, &repeat(500, "(drop (call $sread (i32.const 0) (i32.const 1) (i32.const 20000) (i32.const 16384)))")), vec![]),
        ("storage_read missing key", module(1, &repeat(5_000, "(drop (call $sread (i32.const 2) (i32.const 1) (i32.const 20000) (i32.const 16384)))")), vec![]),
        ("storage_write 16 KiB value", module(1, &repeat(100, "(call $swrite (i32.const 0) (i32.const 1) (i32.const 1024) (i32.const 16384))")), vec![]),
        ("input (60 KB)", module(1, &repeat(500, "(call $input (i32.const 0))")), big_input.clone()),
        ("output 64 KiB", module(2, &repeat(500, "(call $output (i32.const 0) (i32.const 65536))")), vec![]),
        ("log 1 KiB (x64, the 64 KiB maximum)", module(1, &repeat(64, "(call $log (i32.const 0) (i32.const 1024))")), vec![]),
        ("log 64 KiB once (the maximum)", module(2, "(call $log (i32.const 0) (i32.const 65536))"), vec![]),
        ("memory.grow by 255 pages (16 MiB)", module(1, "(drop (memory.grow (i32.const 255)))"), vec![]),
    ];

    println!("{:<38} {:>12} {:>12} {:>10} {:>8}", "operation", "fuel", "time", "ns/fuel", "x base");
    let mut base = None;
    let mut rows = Vec::new();
    for (name, wat, input) in &cases {
        let c = b.deploy(wat);
        let (fuel, ns) = b.measure(c, input, 7);
        let per = ns / fuel.max(1) as f64;
        let base_per = *base.get_or_insert(per);
        println!("{name:<38} {fuel:>12} {:>10.0}µs {per:>10.3} {:>8.1}", ns / 1000.0, per / base_per);
        rows.push((name.to_string(), fuel, ns, per / base_per));
    }

    // Instantiation: the memory a module declares is allocated (and zeroed)
    // on every call, before any instruction runs.
    let small = b.deploy(&module(1, ""));
    let large = b.deploy(&module(256, ""));
    let call = |c: Address| Action::Call { contract: c, method: "empty".into(), input: vec![], value: 0 };
    let t = |c: Address, b: &mut Bench| {
        let mut s: Vec<(u64, f64)> = (0..7).map(|_| {
            let (f, d, _) = b.tx(call(c));
            (f, d.as_nanos() as f64)
        }).collect();
        s.sort_by(|a, b| a.1.total_cmp(&b.1));
        s[3]
    };
    let (f1, t1) = t(small, &mut b);
    let (f256, t256) = t(large, &mut b);
    let (df, dt) = (f256.saturating_sub(f1), t256 - t1);
    let per = dt / df.max(1) as f64;
    println!(
        "{:<38} {df:>12} {:>10.0}µs {per:>10.3} {:>8.1}",
        "instantiate with 256 pages (16 MiB)",
        dt / 1000.0,
        per / base.unwrap()
    );

    // Deployment: validation + eager translation per byte of code.
    let filler: String = (0..3000).map(|i| format!("(func $f{i} (result i64) (i64.add (i64.const {i}) (i64.mul (i64.const 3) (i64.const 7))))\n")).collect();
    let code = wat::parse_str(format!("(module (memory (export \"memory\") 1) {filler})")).unwrap();
    let n = code.len();
    let tx = FeistelTx::new(&b.key, b.nonce, 49_000_000, Action::Deploy { code });
    b.nonce += 1;
    let t0 = Instant::now();
    let r = b.l.apply_feistel(&tx).unwrap();
    let dt = t0.elapsed().as_nanos() as f64;
    let per = dt / r.fuel_used as f64;
    println!(
        "{:<38} {:>12} {:>10.0}µs {per:>10.3} {:>8.1}   ({n} bytes)",
        "deploy (validate + translate)",
        r.fuel_used,
        dt / 1000.0,
        per / base.unwrap()
    );
}
