//! PQ-Chain testnet v0: a post-quantum multi-chain prototype.
//!
//! * `crypto`    – ML-DSA-65 (FIPS 204, formally verified libcrux) + SHA3-256
//! * `ledger`    – Atbash Chain (UTXO assets) + Kerckhoffs Chain (staking/slashing) + atomic memory
//! * `consensus` – Sampled Quorum Consensus, finality certificates, light client
//! * `network`   – in-process validators / full nodes, wallet helpers
//!
//! PROTOTYPE: not audited, not for real value.
#![forbid(unsafe_code)]

pub mod checkpoint;
pub mod codec;
pub mod consensus;
pub mod crypto;
pub mod discovery;
pub mod feistel;
pub mod hamming;
pub mod ledger;
pub mod mempool;
pub mod network;
pub mod playfair;
pub mod ratelimit;
pub mod node;
pub mod rpc;
pub mod snapshot;
pub mod transport;
pub mod wallet;

#[cfg(kani)]
mod proofs;
