//! In-process testnet: validator nodes and full nodes, each with its own
//! ledger replica, plus wallet helpers. (v0 simulates the network in one
//! process; v1 replaces this with real P2P over ML-KEM-768 + X25519.)

use crate::consensus::{sampled_quorum, FinalityCert, LightClient, Params, Voter};
use crate::crypto::*;
use crate::ledger::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Tier 1: stakes, proposes, votes, re-executes everything.
    Validator,
    /// No stake: re-executes and stores everything, serves RPC.
    FullNode,
}

pub struct Node {
    pub name: String,
    pub role: Role,
    /// Hot block-signing key (validators only).
    pub key: Option<Keypair>,
    pub ledger: Ledger,
}

pub struct Network {
    pub nodes: Vec<Node>,
    pub params: Params,
    pub clock: u64,
}

#[derive(Debug)]
pub struct Report {
    pub chain: ChainId,
    pub height: u64,
    pub winner: usize,
    pub rounds: u32,
    pub polls: u64,
    pub cert_votes: usize,
    pub cert_bytes: usize,
    pub light_client_stake_pct: u64,
}

impl Network {
    /// Reference ledger (all honest replicas are identical; checked by tests).
    pub fn ledger(&self) -> &Ledger {
        &self.nodes.iter().find(|n| n.role == Role::FullNode).unwrap_or(&self.nodes[0]).ledger
    }

    pub fn node_by_addr(&self, a: &Address) -> Option<&Node> {
        self.nodes.iter().find(|n| n.key.as_ref().map(|k| k.address()) == Some(*a))
    }

    /// The validator scheduled to propose the next block on `chain`.
    pub fn next_proposer(&self, chain: ChainId) -> &Node {
        let l = self.ledger();
        let (h, parent) = l.tip(chain);
        let a = l.scheduled_proposer(chain, h + 1, &parent, 0, l.current_anchor()).expect("no validators");
        self.node_by_addr(&a).expect("proposer node not running")
    }

    pub fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    /// Run consensus over competing candidate blocks for the next height of
    /// one chain and apply the winner on every replica.
    ///
    /// * `split(i)`: which candidate honest validator `i` hears about first.
    /// * `byzantine`: validators that vote adversarially.
    pub fn finalize(
        &mut self,
        candidates: &[Block],
        split: impl Fn(usize) -> usize,
        byzantine: &[Address],
    ) -> Result<Report, String> {
        let chain = candidates[0].header().chain;
        let height = candidates[0].header().height;
        let pre = self.ledger().clone();

        // Each validator independently re-executes every candidate.
        let mut voters = Vec::new();
        let mut voter_nodes = Vec::new();
        for (i, n) in self.nodes.iter().enumerate().filter(|(_, n)| n.role == Role::Validator) {
            let addr = n.key.as_ref().unwrap().address();
            let weight = pre.validators.get(&addr).map_or(0, |v| v.weight());
            if weight == 0 {
                continue; // not (or no longer) an active validator
            }
            let valid: Vec<bool> =
                candidates.iter().map(|b| n.ledger.clone().apply_block(b).is_ok()).collect();
            let first = split(voters.len()) % candidates.len();
            let initial = if valid[first] { Some(first) } else { valid.iter().position(|v| *v) };
            voters.push(Voter { weight, byzantine: byzantine.contains(&addr), offline: false, initial });
            voter_nodes.push(i);
        }
        if voters.iter().all(|v| v.byzantine || v.initial.is_none()) {
            return Err("no valid candidate block".into());
        }

        let out = sampled_quorum(&voters, candidates.len(), self.params);
        let winner = out.agreed().ok_or("consensus did not converge")?;
        let block = &candidates[winner];

        // Every replica (validators + full nodes) applies the accepted block.
        for n in &mut self.nodes {
            n.ledger.apply_block(block).map_err(|e| format!("{}: {e}", n.name))?;
        }

        // Honest validators sign a finality certificate for light clients.
        let mut cert = FinalityCert::new(chain, height, block.hash());
        for (vi, ni) in voter_nodes.iter().enumerate() {
            if !voters[vi].byzantine {
                cert.add_vote(self.nodes[*ni].key.as_ref().unwrap());
            }
        }
        let pct = LightClient::from_ledger(&pre).verify(&cert)?;

        Ok(Report {
            chain,
            height,
            winner,
            rounds: out.rounds,
            polls: out.polls,
            cert_votes: cert.votes.len(),
            cert_bytes: cert.size_bytes(),
            light_client_stake_pct: pct,
        })
    }
}

// ───────────────────────────── wallet helpers ─────────────────────────────

/// Pick native outputs owned by `owner` until `need` is covered.
pub fn select_native(
    l: &Ledger,
    chain: ChainId,
    source: Source,
    owner: &Address,
    need: u64,
) -> Result<(Vec<OutPoint>, u64), String> {
    let pool = match source {
        Source::Local => l.utxos_of(chain, owner),
        Source::Atomic => l.atomic_of(chain, owner),
        Source::Relay => Vec::new(),
    };
    select_from_pool(pool, need)
}

/// Coin selection over an explicit list of outputs (used by remote wallets).
pub fn select_from_pool(pool: Vec<(OutPoint, TxOut)>, need: u64) -> Result<(Vec<OutPoint>, u64), String> {
    let mut picked = Vec::new();
    let mut total = 0;
    for (p, o) in pool.into_iter().filter(|(_, o)| o.asset == NATIVE) {
        if total >= need {
            break;
        }
        picked.push(p);
        total += o.amount;
    }
    if total < need {
        return Err(format!("insufficient funds: have {total}, need {need}"));
    }
    Ok((picked, total))
}

/// Build an unsigned native transfer from `from`, with change back to `from`.
/// `locked` is value consumed without an output (stake).
pub fn native_transfer(
    l: &Ledger,
    chain: ChainId,
    source: Source,
    from: &Keypair,
    outputs: Vec<TxOut>,
    export: Option<(ChainId, Vec<TxOut>)>,
    locked: u64,
) -> Result<(Transfer, usize), String> {
    let pool = match source {
        Source::Local => l.utxos_of(chain, &from.address()),
        Source::Atomic => l.atomic_of(chain, &from.address()),
        Source::Relay => Vec::new(),
    };
    native_transfer_from_pool(pool, source, from, outputs, export, locked)
}

/// Bytes one signed input adds for this key (outpoint, source, key, signature).
pub fn input_bytes(key: &Keypair) -> usize {
    let sig = match key.alg() {
        ALG_SLH_DSA_SHAKE_128S => SLH_SIG_LEN,
        _ => SIG_LEN,
    };
    37 + 5 + key.public.bytes.len() + 5 + sig
}

const OUTPUT_BYTES: usize = 72;
/// Covers the transaction wrapper and list headers; overpayment is burned.
const FEE_MARGIN_BYTES: usize = 512;

/// Minimum fee (base 1 + size fee) for a transaction signed by `key` with
/// these inputs/outputs plus `extra_bytes` of kind-specific data.
pub fn estimate_fee(key: &Keypair, n_inputs: usize, n_outputs: usize, extra_bytes: usize) -> u64 {
    TX_FEE + size_fee(FEE_MARGIN_BYTES + n_inputs * input_bytes(key) + n_outputs * OUTPUT_BYTES + extra_bytes)
}

/// Like [`native_transfer`] but from an explicit UTXO list (remote wallets).
pub fn native_transfer_from_pool(
    pool: Vec<(OutPoint, TxOut)>,
    source: Source,
    from: &Keypair,
    outputs: Vec<TxOut>,
    export: Option<(ChainId, Vec<TxOut>)>,
    locked: u64,
) -> Result<(Transfer, usize), String> {
    native_transfer_sized(pool, source, from, outputs, export, locked, 0)
}

/// Like [`native_transfer_from_pool`], for transactions carrying
/// `extra_bytes` of kind-specific data (registrations, proofs, member lists).
pub fn native_transfer_sized(
    pool: Vec<(OutPoint, TxOut)>,
    source: Source,
    from: &Keypair,
    outputs: Vec<TxOut>,
    export: Option<(ChainId, Vec<TxOut>)>,
    locked: u64,
    extra_bytes: usize,
) -> Result<(Transfer, usize), String> {
    let sent: u64 = outputs.iter().chain(export.iter().flat_map(|(_, e)| e)).map(|o| o.amount).sum();
    let n_out = outputs.len() + export.as_ref().map_or(0, |(_, e)| e.len()) + 1; // + change
    // The fee depends on how many inputs are needed, which depends on the fee.
    let (mut n_in, mut picked) = (1usize, None);
    for _ in 0..8 {
        let need = sent + locked + estimate_fee(from, n_in, n_out, extra_bytes);
        let (ins, total) = select_from_pool(pool.clone(), need)?;
        if ins.len() <= n_in {
            picked = Some((ins, total, need));
            break;
        }
        n_in = ins.len();
    }
    let (ins, total, need) = picked.ok_or("could not settle the fee")?;
    let spends: Vec<_> = ins.iter().map(|p| (*p, source, from)).collect();
    let mut outs = outputs;
    if total > need {
        outs.push(TxOut::native(from.address(), total - need));
    }
    let mut t = Transfer::spend(&spends, outs);
    if let Some((dest, e)) = export {
        t.export_to = Some(dest);
        t.exported = e;
    }
    Ok((t, spends.len()))
}
