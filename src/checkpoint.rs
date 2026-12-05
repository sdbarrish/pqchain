//! Weak-subjectivity checkpoints (KNOWN_ISSUES C5, B5).
//!
//! Proof of stake has a long-range weakness: validators who have left (and
//! been repaid) lose nothing by signing an alternative history from long
//! ago, and their old keys may leak. A node syncing from scratch cannot tell
//! such a history from the real one by certificates alone.
//!
//! A checkpoint pins recent finalized blocks, obtained out of band from
//! sources the operator trusts (other operators, a block explorer, the
//! project's release notes):
//!
//! - **Full nodes** (`checkpoint` in the node config) refuse any block at a
//!   checkpointed height whose hash differs. Blocks link by parent hash, so
//!   the pinned block fixes all of its ancestors.
//! - **Light clients** start from the checkpoint's Kerckhoffs validator set
//!   (or the genesis set) and follow Kerckhoffs headers and finality
//!   certificates from there, exactly as Playfair's on-chain light clients do,
//!   instead of taking the validator set from one node.
//!
//! The file is JSON, produced by `GET /checkpoint` on a node or by
//! `wallet light-init --genesis` (the genesis set, height 0, needs no trust in
//! any node).

use crate::codec::{Reader, Wire, Writer};
use crate::consensus::FinalityCert;
use crate::crypto::Hash;
use crate::ledger::{BlockHeader, ChainId, ValidatorSet};
use crate::playfair::{self, BridgeValidators, Counterparty};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PinnedBlock {
    pub chain: String,
    pub height: u64,
    pub hash: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub network_id: String,
    /// Finalized blocks to pin (full nodes).
    #[serde(default)]
    pub blocks: Vec<PinnedBlock>,
    /// Kerckhoffs height whose resulting validator set is `validators`
    /// (light clients start here).
    pub kerckhoffs_height: u64,
    /// Hex of the canonical validator list (signing keys and weights).
    pub validators: String,
}

fn hex32(s: &str) -> Result<Hash, String> {
    hex::decode(s).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| format!("'{s}' is not a 32-byte hex hash"))
}

pub fn encode_set(v: &BridgeValidators) -> String {
    let mut w = Writer::default();
    w.list(v);
    hex::encode(w.0)
}

pub fn decode_set(s: &str) -> Result<BridgeValidators, String> {
    let b = hex::decode(s).map_err(|e| e.to_string())?;
    let mut r = Reader::new(&b);
    let v = r.list()?;
    r.finish()?;
    playfair::validate_set(&v)?;
    Ok(v)
}

impl Checkpoint {
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))
    }
    pub fn save(&self, path: &std::path::Path) -> Result<(), String> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    pub fn network(&self) -> Result<Hash, String> {
        hex32(&self.network_id)
    }

    /// Pinned (chain, height) -> hash, checked for duplicates and conflicts.
    pub fn pins(&self) -> Result<BTreeMap<(ChainId, u64), Hash>, String> {
        let mut m = BTreeMap::new();
        for p in &self.blocks {
            let c = crate::node::chain_from_str(&p.chain)?;
            if m.insert((c, p.height), hex32(&p.hash)?).is_some() {
                return Err(format!("checkpoint pins {} #{} twice", p.chain, p.height));
            }
        }
        Ok(m)
    }

    /// Light-client state at the checkpoint.
    pub fn light_client(&self) -> Result<Counterparty, String> {
        let set = decode_set(&self.validators)?;
        Ok(Counterparty {
            name: "light-client".into(),
            sets: BTreeMap::from([(self.kerckhoffs_height, set)]),
            tip: self.kerckhoffs_height,
        })
    }

    /// The genesis validator set as a checkpoint (height 0): trusts only the
    /// genesis file.
    pub fn from_genesis(network_id: &Hash, genesis_set: &ValidatorSet) -> Self {
        Checkpoint {
            network_id: hex::encode(network_id),
            blocks: Vec::new(),
            kerckhoffs_height: 0,
            validators: encode_set(&playfair::from_ledger_set(genesis_set)),
        }
    }
}

/// Advance a light client by one certified Kerckhoffs header: the certificate
/// must carry > 2/3 of the tracked set, and the new set must hash to the
/// header's `set_root`.
pub fn follow(lc: &mut Counterparty, header: &BlockHeader, cert: &FinalityCert, next: BridgeValidators) -> Result<(), String> {
    playfair::check_update(lc, header, cert, &next)?;
    lc.sets.insert(header.height, next);
    lc.tip = header.height;
    while lc.sets.len() > playfair::KEEP_SETS {
        lc.sets.pop_first();
    }
    Ok(())
}

/// Wire helper so callers can decode a header/cert pair from hex.
pub fn decode<T: Wire>(s: &str) -> Result<T, String> {
    T::from_bytes(&hex::decode(s).map_err(|e| e.to_string())?)
}
