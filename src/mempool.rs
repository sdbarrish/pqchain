//! Transaction pool with a fee market (node policy, not consensus).
//!
//! Every transaction pays at least the consensus minimum (a base fee plus one
//! unit per KB, see `ledger::size_fee`). Above that, nodes rank pending
//! transactions by **fee per byte**:
//!
//! - when the pool is full, a new transaction is admitted only if it pays a
//!   higher rate than the cheapest pending one, which is evicted;
//! - proposers fill blocks highest rate first.
//!
//! Transactions that need no fee (slashing evidence, exits, reward claims,
//! bridge light-client updates and receipts) are validity-limited rather than
//! fee-limited, so they rank above every paying transaction.
//!
//! The fee of a transaction is measured, not declared: it is the amount the
//! ledger burns when applying it (all fees are burned).

use crate::codec::{Tx, Wire};
use crate::crypto::Hash;
use crate::ledger::{ChainId, Ledger};
use std::cmp::Ordering;

#[derive(Clone, Debug)]
pub struct Pooled {
    pub tx: Tx,
    pub id: Hash,
    /// Native tokens burned by applying the transaction.
    pub fee: u64,
    /// Encoded size in bytes.
    pub bytes: usize,
}

impl Pooled {
    /// Measure `tx` by applying it to `l` (which must already contain every
    /// transaction it depends on). On success `l` holds its effects.
    pub fn measure(tx: Tx, l: &mut Ledger) -> Result<Self, String> {
        let before = l.burned;
        tx.apply(l)?;
        let fee = l.burned.saturating_sub(before);
        let bytes = tx.to_bytes().len().max(1);
        Ok(Pooled {
            id: tx.id(),
            tx,
            fee,
            bytes,
        })
    }
    /// Fee-free transactions are validity-limited and always rank first.
    pub fn is_free(&self) -> bool {
        self.fee == 0
    }
    /// Compare fee rates (fee / bytes) exactly, without division.
    pub fn rate_cmp(&self, other: &Pooled) -> Ordering {
        match (self.is_free(), other.is_free()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            _ => (self.fee as u128 * other.bytes as u128)
                .cmp(&(other.fee as u128 * self.bytes as u128)),
        }
    }
    /// Fee rate in units per KB, for display.
    pub fn rate_per_kb(&self) -> f64 {
        self.fee as f64 * 1024.0 / self.bytes as f64
    }
}

/// Pending transactions in arrival order (so dependencies come first).
#[derive(Default)]
pub struct Mempool {
    entries: Vec<Pooled>,
    cap: usize,
}

impl Mempool {
    pub fn new(cap: usize) -> Self {
        Mempool {
            entries: Vec::new(),
            cap,
        }
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn contains(&self, id: &Hash) -> bool {
        self.entries.iter().any(|p| &p.id == id)
    }
    pub fn txs(&self) -> impl Iterator<Item = &Tx> {
        self.entries.iter().map(|p| &p.tx)
    }
    pub fn entries(&self) -> &[Pooled] {
        &self.entries
    }

    /// Admit `tx` if it is valid after everything already pending and, when the
    /// pool is full, pays a higher rate than the cheapest pending transaction
    /// (which is evicted, together with anything that depended on it).
    pub fn insert(&mut self, tx: Tx, base: &Ledger) -> Result<Hash, String> {
        let id = tx.id();
        if self.contains(&id) {
            return Ok(id);
        }
        let mut l = base.clone();
        for p in &self.entries {
            let _ = p.tx.apply(&mut l);
        }
        let new = Pooled::measure(tx, &mut l)?;
        if self.entries.len() >= self.cap {
            let (i, cheapest) = self
                .entries
                .iter()
                .enumerate()
                .min_by(|a, b| a.1.rate_cmp(b.1))
                .expect("cap > 0");
            if new.rate_cmp(cheapest) != Ordering::Greater {
                return Err(format!(
                    "mempool full: fee rate {:.2}/KB does not beat the cheapest pending {:.2}/KB",
                    new.rate_per_kb(),
                    cheapest.rate_per_kb()
                ));
            }
            self.entries.remove(i);
            self.entries.push(new);
            self.revalidate(base);
            if !self.contains(&id) {
                return Err("transaction depended on an evicted transaction".into());
            }
        } else {
            self.entries.push(new);
        }
        Ok(id)
    }

    /// Drop transactions that are no longer valid on top of `base` (after a
    /// block was applied), re-measuring the survivors.
    pub fn revalidate(&mut self, base: &Ledger) {
        let mut l = base.clone();
        self.entries = std::mem::take(&mut self.entries)
            .into_iter()
            .filter_map(|p| Pooled::measure(p.tx, &mut l).ok())
            .collect();
    }

    /// Choose up to `max` transactions for a block on `chain`, highest fee
    /// rate first. A transaction that depends on a cheaper pending one is
    /// retried after it (a few passes), so parents are not starved.
    pub fn select(&self, chain: ChainId, base: &Ledger, max: usize) -> Vec<Tx> {
        let mut cands: Vec<&Pooled> = self
            .entries
            .iter()
            .filter(|p| p.tx.chain() == chain)
            .collect();
        // Stable sort: equal rates keep arrival order.
        cands.sort_by(|a, b| b.rate_cmp(a));
        let mut l = base.clone();
        let mut picked = Vec::new();
        for _pass in 0..4 {
            let mut rest = Vec::new();
            for p in cands {
                if picked.len() >= max {
                    return picked;
                }
                // Application is atomic: a rejected transaction leaves `l` unchanged.
                if p.tx.apply(&mut l).is_ok() {
                    picked.push(p.tx.clone());
                } else {
                    rest.push(p);
                }
            }
            if rest.is_empty() || picked.len() >= max {
                break;
            }
            cands = rest;
        }
        picked
    }

    /// Lowest fee rate (units per KB) that would currently be admitted, or 0
    /// while the pool has room.
    pub fn min_rate_per_kb(&self) -> f64 {
        if self.entries.len() < self.cap {
            return 0.0;
        }
        self.entries
            .iter()
            .min_by(|a, b| a.rate_cmp(b))
            .map(|p| p.rate_per_kb())
            .unwrap_or(0.0)
    }
}
