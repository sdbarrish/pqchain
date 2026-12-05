//! Networked node: storage, gossip, block proposal, sampled-quorum voting
//! over the network, finality certificates and catch-up sync.
//!
//! All protocol state lives in [`Engine`], a synchronous state machine behind
//! a mutex. Async tasks only move bytes: one reader and one writer per peer
//! connection, a ticker, the listener, dialers and the RPC server.

use crate::codec::*;
use crate::consensus::{vote_msg, FinalityCert, LightClient, Params};
use crate::crypto::*;
use crate::ledger::*;
use crate::mempool::Mempool;
use crate::transport;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

pub const ROUND_TIME: Duration = Duration::from_secs(2);
pub const POLL_TIMEOUT: Duration = Duration::from_millis(400);
pub const TICK: Duration = Duration::from_millis(20);
pub const STATUS_EVERY: Duration = Duration::from_secs(1);
pub const MAX_BLOCK_TXS: usize = 1_000;
pub const MAX_MEMPOOL: usize = 10_000;
pub const MAX_ORPHANS: usize = 256;
pub const SYNC_BATCH: u64 = 32;
/// Honest validators do not vote for blocks anchored more than this many
/// Kerckhoffs blocks behind their own tip (C3).
pub const MAX_ANCHOR_LAG: u64 = 8;
/// How long a proposer waits for the parent block's certificate to form.
pub const CERT_WAIT: Duration = Duration::from_millis(1_500);
/// Confirmation threshold wallets and RPC report against unless asked otherwise.
pub const DEFAULT_CONFIRMATIONS: u64 = 20;
/// Stop dialing newly discovered peers beyond this many connections.
pub const MAX_PEERS: usize = 32;
/// Per-peer message budget (messages/s, burst) and byte budget (bytes/s, burst).
pub const PEER_MSG_RATE: (f64, f64) = (500.0, 2_000.0);
pub const PEER_BYTE_RATE: (f64, f64) = (16.0 * 1024.0 * 1024.0, 64.0 * 1024.0 * 1024.0);
/// How long a peer that exceeded its budget is refused.
pub const BAN_TIME: Duration = Duration::from_secs(60);
/// Concurrent inbound handshakes, and handshakes per IP (per second, burst).
pub const MAX_PENDING_HANDSHAKES: usize = 32;
pub const HANDSHAKE_RATE_PER_IP: (f64, f64) = (4.0, 16.0);

/// Write a ledger snapshot every this many log records.
pub const SNAPSHOT_EVERY: u64 = 20;
const DISCOVERY_EVERY: Duration = Duration::from_secs(2);

/// Sampled-quorum parameters stored in the genesis file (part of the network id).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsensusParams {
    pub k: usize,
    pub alpha: usize,
    pub beta: u32,
}

impl Default for ConsensusParams {
    /// k=20, alpha=14, beta=20. See docs/CONSENSUS_ANALYSIS.md: alpha=12 lost
    /// safety against a split-brain adversary with 20% of stake; alpha=14 kept
    /// safety up to 30% (the protocol's 1/3 assumption).
    fn default() -> Self {
        ConsensusParams { k: 20, alpha: 14, beta: 20 }
    }
}

impl ConsensusParams {
    /// Reject parameter sets the analysis shows to be unsafe: alpha must be at
    /// least 70% of k.
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=100).contains(&self.k) || !(1..=100).contains(&self.beta) || self.alpha > self.k {
            return Err("consensus parameters out of range (1 <= k, beta <= 100; alpha <= k)".into());
        }
        if self.alpha * 10 < self.k * 7 {
            return Err(format!(
                "alpha={} is below 70% of k={}: unsafe against split-brain attacks (see docs/CONSENSUS_ANALYSIS.md)",
                self.alpha, self.k
            ));
        }
        Ok(())
    }

    pub fn params(&self) -> Params {
        Params { k: self.k, alpha: self.alpha, beta: self.beta, max_rounds: 0, adversary: crate::consensus::Adversary::Stall }
    }
}

pub fn chain_from_str(s: &str) -> Result<ChainId, String> {
    let s = s.to_ascii_lowercase();
    match s.as_str() {
        "kerckhoffs" | "k" => Ok(ChainId::Kerckhoffs),
        "atbash" | "a" => Ok(ChainId::Atbash),
        "feistel" | "f" => Ok(ChainId::Feistel),
        "hamming" | "h" => Ok(ChainId::Hamming),
        "playfair" | "p" => Ok(ChainId::Playfair),
        _ => s
            .strip_prefix("zone-")
            .or_else(|| s.strip_prefix("zone:"))
            .and_then(|n| n.parse().ok())
            .map(ChainId::Zone)
            .ok_or(format!("unknown chain '{s}' (use atbash, kerckhoffs or zone-N)")),
    }
}

pub fn chain_slug(c: ChainId) -> String {
    match c {
        ChainId::Kerckhoffs => "kerckhoffs".into(),
        ChainId::Atbash => "atbash".into(),
        ChainId::Feistel => "feistel".into(),
        ChainId::Hamming => "hamming".into(),
        ChainId::Playfair => "playfair".into(),
        ChainId::Zone(n) => format!("zone-{n}"),
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn short(h: &Hash) -> String {
    hex::encode(&h[..6])
}

// ───────────────────────────── files ─────────────────────────────

fn default_alg() -> String {
    alg_name(ALG_ML_DSA_65).into()
}

#[derive(Serialize, Deserialize)]
pub struct KeyFile {
    /// "ML-DSA-65" (default) or "SLH-DSA-SHAKE-128s".
    #[serde(default = "default_alg")]
    pub algorithm: String,
    pub address: String,
    pub public_key: String,
    /// Plaintext seed (legacy / unencrypted files only). Secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    /// Passphrase-encrypted seed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted: Option<EncryptedSeed>,
}

/// Seed encrypted at rest: Argon2id (memory-hard) derives a key from the
/// passphrase; ChaCha20-Poly1305 encrypts the seed with the address as
/// associated data (so a ciphertext cannot be moved to another file).
#[derive(Serialize, Deserialize, Clone)]
pub struct EncryptedSeed {
    pub kdf: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// Environment variable holding the key-file passphrase.
pub const PASSPHRASE_ENV: &str = "PQCHAIN_PASSPHRASE";
const KDF_M_COST_KIB: u32 = 64 * 1024;
const KDF_T_COST: u32 = 3;

fn kdf(pass: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<[u8; 32], String> {
    let params = argon2::Params::new(m, t, p, Some(32)).map_err(|e| e.to_string())?;
    let mut out = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(pass.as_bytes(), salt, &mut out)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn encrypt_seed(seed: &[u8; 32], address: &str, pass: &str) -> Result<EncryptedSeed, String> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let (mut salt, mut nonce) = ([0u8; 16], [0u8; 12]);
    rand::fill(&mut salt);
    rand::fill(&mut nonce);
    let mut key = kdf(pass, &salt, KDF_M_COST_KIB, KDF_T_COST, 1)?;
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&key));
    key.fill(0);
    let ct = cipher
        .encrypt(chacha20poly1305::Nonce::from_slice(&nonce), Payload { msg: seed, aad: address.as_bytes() })
        .map_err(|_| "encryption failed")?;
    Ok(EncryptedSeed {
        kdf: "argon2id".into(),
        m_cost_kib: KDF_M_COST_KIB,
        t_cost: KDF_T_COST,
        p_cost: 1,
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ct),
    })
}

pub fn decrypt_seed(e: &EncryptedSeed, address: &str, pass: &str) -> Result<[u8; 32], String> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    // Bound the KDF cost a (possibly hostile) file can demand.
    if e.kdf != "argon2id" || e.m_cost_kib > 1024 * 1024 || e.t_cost > 10 || e.p_cost > 8 {
        return Err("unsupported or excessive key-file KDF parameters".into());
    }
    let salt = hex::decode(&e.salt).map_err(|e| e.to_string())?;
    let nonce = hex::decode(&e.nonce).map_err(|e| e.to_string())?;
    if nonce.len() != 12 || salt.len() < 8 {
        return Err("malformed encrypted key".into());
    }
    let mut key = kdf(pass, &salt, e.m_cost_kib, e.t_cost, e.p_cost)?;
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&key));
    key.fill(0);
    let ct = hex::decode(&e.ciphertext).map_err(|e| e.to_string())?;
    let pt = cipher
        .decrypt(chacha20poly1305::Nonce::from_slice(&nonce), Payload { msg: &ct, aad: address.as_bytes() })
        .map_err(|_| "wrong passphrase or corrupted key file")?;
    pt.try_into().map_err(|_| "decrypted seed has the wrong length".into())
}

fn env_passphrase() -> Option<String> {
    std::env::var(PASSPHRASE_ENV).ok().filter(|p| !p.is_empty())
}

/// Save a key; encrypted if `PQCHAIN_PASSPHRASE` is set, plaintext otherwise.
pub fn save_key(path: &Path, k: &Keypair) -> Result<(), String> {
    save_key_with(path, k, env_passphrase().as_deref(), false)
}

/// Save a key with an explicit passphrase (None = plaintext). `replace`
/// overwrites an existing file atomically.
pub fn save_key_with(path: &Path, k: &Keypair, pass: Option<&str>, replace: bool) -> Result<(), String> {
    let address = k.address().to_text();
    let (seed, encrypted) = match pass {
        Some(p) => (None, Some(encrypt_seed(&k.seed(), &address, p)?)),
        None => (Some(hex::encode(k.seed())), None),
    };
    let f = KeyFile { algorithm: alg_name(k.alg()).into(), address, public_key: hex::encode(&k.public.bytes), seed, encrypted };
    let json = serde_json::to_string_pretty(&f).map_err(|e| e.to_string())?;
    let target = path.to_path_buf();
    let path = if replace { path.with_extension("tmp") } else { path.to_path_buf() };
    let path = path.as_path();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(json.as_bytes()).and_then(|_| file.sync_all()).map_err(|e| e.to_string())?;
    if replace {
        std::fs::rename(path, &target).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Load a key; encrypted files need `PQCHAIN_PASSPHRASE`.
pub fn load_key(path: &Path) -> Result<Keypair, String> {
    load_key_with(path, env_passphrase().as_deref())
}

/// Whether a key file is encrypted at rest.
pub fn key_is_encrypted(path: &Path) -> Result<bool, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let f: KeyFile = serde_json::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(f.encrypted.is_some())
}

pub fn load_key_with(path: &Path, pass: Option<&str>) -> Result<Keypair, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let f: KeyFile = serde_json::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?;
    let seed: [u8; 32] = match (&f.encrypted, &f.seed) {
        (Some(e), _) => {
            let p = pass.ok_or(format!("{}: encrypted key; set {PASSPHRASE_ENV}", path.display()))?;
            decrypt_seed(e, &f.address, p).map_err(|e| format!("{}: {e}", path.display()))?
        }
        (None, Some(seed)) => {
            static WARN: std::sync::Once = std::sync::Once::new();
            WARN.call_once(|| eprintln!("warning: {} is not encrypted (see `wallet encrypt-key`)", path.display()));
            hex::decode(seed).map_err(|e| e.to_string())?.try_into().map_err(|_| "seed must be 32 bytes")?
        }
        (None, None) => return Err(format!("{}: key file has no seed", path.display())),
    };
    let alg = [ALG_ML_DSA_65, ALG_SLH_DSA_SHAKE_128S]
        .into_iter()
        .find(|a| alg_name(*a) == f.algorithm)
        .ok_or(format!("{}: unknown algorithm {}", path.display(), f.algorithm))?;
    let k = Keypair::from_seed_alg(alg, seed)?;
    if k.address().to_text() != f.address {
        return Err(format!("{}: seed does not match address", path.display()));
    }
    Ok(k)
}

#[derive(Serialize, Deserialize, Clone)]
pub struct GenesisValidatorEntry {
    pub signing_key: String,
    pub withdrawal: String,
    pub stake: u64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Allocation {
    pub address: String,
    pub amount: u64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Genesis {
    pub network: String,
    pub validators: Vec<GenesisValidatorEntry>,
    pub allocations: Vec<Allocation>,
    /// Omitted = the safe defaults (k=20, alpha=14, beta=20).
    #[serde(default)]
    pub consensus: ConsensusParams,
}

impl Genesis {
    pub fn ledger(&self) -> Result<Ledger, String> {
        let mut vals = Vec::new();
        for v in &self.validators {
            vals.push(GenesisValidator {
                signing_key: PublicKey {
                    alg: ALG_ML_DSA_65,
                    bytes: hex::decode(&v.signing_key).map_err(|e| e.to_string())?,
                },
                withdrawal: Address::from_text(&v.withdrawal)?,
                stake: v.stake,
            });
        }
        let allocs = self
            .allocations
            .iter()
            .map(|a| Ok((Address::from_text(&a.address)?, a.amount)))
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Ledger::genesis(vals, &allocs))
    }

    /// Network ID = hash of the network name and the genesis state.
    pub fn network_id(&self) -> Result<Hash, String> {
        self.consensus.validate()?;
        let root = self.ledger()?.state_root();
        let c = &self.consensus;
        Ok(Enc::new("pqchain/network-id")
            .bytes(self.network.as_bytes())
            .bytes(&root)
            .u64(c.k as u64)
            .u64(c.alpha as u64)
            .u64(c.beta as u64)
            .hash())
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct NodeConfig {
    pub name: String,
    /// Paths are relative to the config file's directory.
    pub key: String,
    pub genesis: String,
    pub data_dir: String,
    pub listen: String,
    pub rpc: String,
    /// Bootstrap peers; more are discovered from them.
    pub peers: Vec<String>,
    /// Address other nodes should dial (defaults to `listen`).
    #[serde(default)]
    pub advertise: Option<String>,
    /// Weak-subjectivity checkpoint file (see `checkpoint`): blocks at its
    /// pinned heights must match, protecting a fresh sync against
    /// long-range attacks.
    #[serde(default)]
    pub checkpoint: Option<String>,
}

// ───────────────────────────── storage ─────────────────────────────

/// Append-only log of accepted blocks and finality certificates.
/// Record: len u32 | kind u8 | checksum 4 | payload. A torn final record
/// (crash mid-write) is detected and truncated on startup.
pub struct Store {
    file: std::fs::File,
    pub dir: PathBuf,
}

pub enum Record {
    Block(Block),
    Cert(FinalityCert),
}

impl Store {
    pub fn open(dir: &Path) -> Result<(Store, Vec<Record>), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let path = dir.join("chain.log");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        let mut records = Vec::new();
        let mut pos = 0usize;
        while pos + 9 <= buf.len() {
            let len = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
            let kind = buf[pos + 4];
            let sum = &buf[pos + 5..pos + 9];
            let Some(payload) = buf.get(pos + 9..pos + 9 + len) else { break };
            if &sha3_256(payload)[..4] != sum {
                break;
            }
            records.push(match kind {
                0 => Record::Block(Block::from_bytes(payload)?),
                1 => Record::Cert(FinalityCert::from_bytes(payload)?),
                _ => return Err("unknown record kind in chain.log".into()),
            });
            pos += 9 + len;
        }
        if pos != buf.len() {
            eprintln!("store: truncating {} bytes of incomplete data", buf.len() - pos);
            file.set_len(pos as u64).map_err(|e| e.to_string())?;
        }
        Ok((Store { file, dir: dir.to_path_buf() }, records))
    }

    fn append(&mut self, kind: u8, payload: &[u8]) {
        let mut rec = (payload.len() as u32).to_le_bytes().to_vec();
        rec.push(kind);
        rec.extend_from_slice(&sha3_256(payload)[..4]);
        rec.extend_from_slice(payload);
        if let Err(e) = self.file.write_all(&rec).and_then(|_| self.file.sync_data()) {
            eprintln!("store: write failed: {e}");
        }
    }
}

// ───────────────────────────── messages ─────────────────────────────

#[derive(Clone, Debug)]
pub enum Msg {
    /// Tips of every chain the sender tracks.
    Status { tips: Vec<(ChainId, u64)> },
    Tx(Tx),
    Block(Block),
    Query { id: u64, chain: ChainId, height: u64 },
    /// Answer to a poll. For a height the responder has already accepted, the
    /// answer is final and carries the responder's finality-vote signature
    /// (`vote_msg`), making a contradicting answer or vote slashable
    /// evidence. Preferences for undecided heights change legitimately under
    /// Snowball, so they are not signed.
    Chits { id: u64, pref: Option<Hash>, sig: Option<Signature> },
    Vote { chain: ChainId, height: u64, hash: Hash, voter: Address, sig: Signature },
    GetBlocks { chain: ChainId, from: u64 },
    Blocks(Vec<(Block, FinalityCert)>),
    WantBlock { chain: ChainId, height: u64, hash: Hash },
    /// Sent on connect: the address the sender accepts connections on.
    Hello { listen: String },
    /// Peers the sender knows: (node id, dialable address).
    Peers(Vec<(Address, String)>),
}

impl Wire for String {
    fn put(&self, w: &mut Writer) {
        w.bytes(self.as_bytes());
    }
    fn get(r: &mut Reader) -> DecodeResult<Self> {
        let b = r.bytes()?;
        if b.len() > 256 {
            return Err("string too long".into());
        }
        String::from_utf8(b).map_err(|_| "string not UTF-8".into())
    }
}

impl Wire for (Address, String) {
    fn put(&self, w: &mut Writer) {
        self.0.put(w);
        self.1.put(w);
    }
    fn get(r: &mut Reader) -> DecodeResult<Self> {
        Ok((Address::get(r)?, String::get(r)?))
    }
}

impl Wire for (ChainId, u64) {
    fn put(&self, w: &mut Writer) {
        self.0.put(w);
        w.u64(self.1);
    }
    fn get(r: &mut Reader) -> DecodeResult<Self> {
        Ok((ChainId::get(r)?, r.u64()?))
    }
}

impl Wire for (Block, FinalityCert) {
    fn put(&self, w: &mut Writer) {
        self.0.put(w);
        self.1.put(w);
    }
    fn get(r: &mut Reader) -> DecodeResult<Self> {
        Ok((Block::get(r)?, FinalityCert::get(r)?))
    }
}

impl Wire for Msg {
    fn put(&self, w: &mut Writer) {
        match self {
            Msg::Status { tips } => {
                w.u8(0);
                w.list(tips);
            }
            Msg::Tx(t) => {
                w.u8(1);
                t.put(w);
            }
            Msg::Block(b) => {
                w.u8(2);
                b.put(w);
            }
            Msg::Query { id, chain, height } => {
                w.u8(3);
                w.u64(*id);
                chain.put(w);
                w.u64(*height);
            }
            Msg::Chits { id, pref, sig } => {
                w.u8(4);
                w.u64(*id);
                match pref {
                    None => w.u8(0),
                    Some(h) => {
                        w.u8(1);
                        w.fixed(h);
                    }
                }
                match sig {
                    None => w.u8(0),
                    Some(s) => {
                        w.u8(1);
                        s.put(w);
                    }
                }
            }
            Msg::Vote { chain, height, hash, voter, sig } => {
                w.u8(5);
                chain.put(w);
                w.u64(*height);
                w.fixed(hash);
                voter.put(w);
                sig.put(w);
            }
            Msg::GetBlocks { chain, from } => {
                w.u8(6);
                chain.put(w);
                w.u64(*from);
            }
            Msg::Blocks(v) => {
                w.u8(7);
                w.list(v);
            }
            Msg::WantBlock { chain, height, hash } => {
                w.u8(8);
                chain.put(w);
                w.u64(*height);
                w.fixed(hash);
            }
            Msg::Hello { listen } => {
                w.u8(9);
                listen.put(w);
            }
            Msg::Peers(v) => {
                w.u8(10);
                w.list(v);
            }
        }
    }
    fn get(r: &mut Reader) -> DecodeResult<Self> {
        Ok(match r.u8()? {
            0 => Msg::Status { tips: r.list()? },
            1 => Msg::Tx(Tx::get(r)?),
            2 => Msg::Block(Block::get(r)?),
            3 => Msg::Query { id: r.u64()?, chain: ChainId::get(r)?, height: r.u64()? },
            4 => {
                let id = r.u64()?;
                let pref = match r.u8()? {
                    0 => None,
                    1 => Some(r.hash()?),
                    _ => return Err("bad chits flag".into()),
                };
                let sig = match r.u8()? {
                    0 => None,
                    1 if pref.is_some() => Some(Signature::get(r)?),
                    _ => return Err("bad chits signature flag".into()),
                };
                Msg::Chits { id, pref, sig }
            }
            5 => Msg::Vote {
                chain: ChainId::get(r)?,
                height: r.u64()?,
                hash: r.hash()?,
                voter: Address::get(r)?,
                sig: Signature::get(r)?,
            },
            6 => Msg::GetBlocks { chain: ChainId::get(r)?, from: r.u64()? },
            7 => Msg::Blocks(r.list()?),
            8 => Msg::WantBlock { chain: ChainId::get(r)?, height: r.u64()?, hash: r.hash()? },
            9 => Msg::Hello { listen: String::get(r)? },
            10 => Msg::Peers(r.list()?),
            _ => return Err("unknown message type".into()),
        })
    }
}

// ───────────────────────────── engine ─────────────────────────────

struct Quorum {
    pref: Hash,
    counts: BTreeMap<Hash, u64>,
    last: Option<Hash>,
    conf: u32,
}

struct Poll {
    chain: ChainId,
    height: u64,
    deadline: Instant,
    pending: BTreeMap<Address, usize>,
    votes: BTreeMap<Hash, usize>,
}

type PeerTx = (u64, mpsc::UnboundedSender<Vec<u8>>);

pub struct Engine {
    pub name: String,
    key: Keypair,
    pub me: Address,
    pub ledger: Ledger,
    store: Store,
    /// Records in the on-disk log (blocks + certificates).
    records: u64,
    last_snapshot: u64,
    accepted: BTreeMap<(ChainId, u64), (Block, Option<FinalityCert>)>,
    /// Where each accepted transaction is: (chain, block height, position).
    tx_index: std::collections::HashMap<Hash, (ChainId, u64, u32)>,
    mempool: Mempool,
    cands: BTreeMap<ChainId, Vec<Block>>,
    orphans: Vec<Block>,
    quorum: BTreeMap<ChainId, Quorum>,
    polls: BTreeMap<u64, Poll>,
    next_poll: u64,
    votes: BTreeMap<(ChainId, u64), Vec<(Hash, Address, Signature)>>,
    /// Validators we already submitted vote-equivocation evidence for.
    reported: BTreeSet<Address>,
    /// Checkpointed (chain, height) -> block hash.
    pins: BTreeMap<(ChainId, u64), Hash>,
    /// Set if a peer offered a finalized history contradicting the checkpoint.
    pub checkpoint_violation: Option<String>,
    wanted: BTreeSet<Hash>,
    /// Valid blocks this node declined to vote for (logged once).
    declined: BTreeSet<Hash>,
    wait_since: BTreeMap<ChainId, Instant>,
    /// When the latest block on each chain was accepted.
    accepted_at: BTreeMap<ChainId, Instant>,
    proposed: BTreeSet<(ChainId, u64, u32)>,
    pub peers: BTreeMap<Address, PeerTx>,
    /// Address this node advertises for inbound connections.
    pub listen: String,
    /// Discovered peers: node id -> dialable address.
    /// Known peer addresses (poisoning-resistant; see `discovery`).
    pub book: crate::discovery::PeerBook,
    /// Peers refused until the given time (exceeded their rate budget).
    pub banned: BTreeMap<Address, Instant>,
    last_status: Instant,
    last_sync_req: BTreeMap<ChainId, Instant>,
    pub params: Params,
}

impl Engine {
    pub fn new(name: String, key: Keypair, genesis: Ledger, store: Store, records: Vec<Record>) -> Result<Self, String> {
        let now = Instant::now();
        let me = key.address();
        let mut e = Engine {
            name,
            me: key.address(),
            key,
            ledger: genesis,
            store,
            records: 0,
            last_snapshot: 0,
            accepted: BTreeMap::new(),
            tx_index: std::collections::HashMap::new(),
            mempool: Mempool::new(MAX_MEMPOOL),
            cands: BTreeMap::new(),
            orphans: Vec::new(),
            quorum: BTreeMap::new(),
            polls: BTreeMap::new(),
            next_poll: 1,
            votes: BTreeMap::new(),
            reported: BTreeSet::new(),
            pins: BTreeMap::new(),
            checkpoint_violation: None,
            wanted: BTreeSet::new(),
            declined: BTreeSet::new(),
            wait_since: BTreeMap::new(),
            accepted_at: BTreeMap::new(),
            proposed: BTreeSet::new(),
            peers: BTreeMap::new(),
            listen: String::new(),
            book: crate::discovery::PeerBook::new(me),
            banned: BTreeMap::new(),
            last_status: now,
            last_sync_req: BTreeMap::new(),
            params: ConsensusParams::default().params(),
        };
        // Start from the latest snapshot if it covers a prefix of the log;
        // re-execute only the records after it.
        let n = records.len() as u64;
        let mut skip = 0u64;
        match crate::snapshot::load(&e.store.dir) {
            Ok(Some((ledger, covered))) if covered <= n && ledger.network_id == e.ledger.network_id => {
                e.ledger = ledger;
                skip = covered;
                e.last_snapshot = covered;
            }
            Ok(Some(_)) => eprintln!("snapshot is ahead of the log; ignoring it"),
            Ok(None) => {}
            Err(err) => eprintln!("ignoring snapshot: {err}"),
        }
        let started = Instant::now();
        for (i, r) in records.into_iter().enumerate() {
            match r {
                Record::Block(b) => {
                    if (i as u64) >= skip {
                        e.ledger.apply_block(&b).map_err(|err| format!("replay failed: {err}"))?;
                    }
                    e.index_txs(&b);
                    e.accepted.insert((b.header().chain, b.header().height), (b, None));
                }
                Record::Cert(c) => {
                    if let Some(entry) = e.accepted.get_mut(&(c.chain, c.height)) {
                        entry.1 = Some(c);
                    }
                }
            }
        }
        e.records = n;
        if n > 0 {
            e.log(format!(
                "restored from disk: snapshot covered {skip} records, re-executed {} in {} ms: kerckhoffs #{} atbash #{} state {}",
                n - skip,
                started.elapsed().as_millis(),
                e.ledger.tip(ChainId::Kerckhoffs).0,
                e.ledger.tip(ChainId::Atbash).0,
                short(&e.ledger.state_root())
            ));
        }
        Ok(e)
    }

    fn log(&self, s: String) {
        println!("[{}] {s}", self.name);
    }

    fn send(&self, to: &Address, m: &Msg) {
        if let Some((_, tx)) = self.peers.get(to) {
            let _ = tx.send(m.to_bytes());
        }
    }

    fn broadcast(&self, m: &Msg, except: Option<Address>) {
        let bytes = m.to_bytes();
        for (a, (_, tx)) in &self.peers {
            if Some(*a) != except {
                let _ = tx.send(bytes.clone());
            }
        }
    }

    pub fn is_active_validator(&self) -> bool {
        self.ledger.validators.get(&self.me).is_some_and(|v| v.weight() > 0)
    }

    /// Whether this node proposes and votes on `chain` (zones: members only).
    pub fn active_in(&self, chain: ChainId) -> bool {
        self.ledger
            .chain_validators(chain, self.ledger.current_anchor())
            .is_some_and(|s| s.get(&self.me).is_some_and(|v| v.weight() > 0))
    }

    pub fn on_connect(&mut self, peer: Address) {
        self.log(format!("connected to {peer} (ML-KEM-768 + X25519, ML-DSA-65 authenticated)"));
        if !self.listen.is_empty() {
            self.send(&peer, &Msg::Hello { listen: self.listen.clone() });
        }
        self.send(&peer, &self.peers_msg());
        self.send(&peer, &self.status_msg());
        // Catch the new peer up on undecided work: without this, a block proposed
        // before any peer connected (and its transactions) would never be seen by
        // the others, and the chain would stall.
        for b in self.cands.values().flatten() {
            self.send(&peer, &Msg::Block(b.clone()));
        }
        for t in self.mempool.txs().take(1_000) {
            self.send(&peer, &Msg::Tx(t.clone()));
        }
    }

    fn peers_msg(&self) -> Msg {
        // Only addresses we can vouch for; hearsay is never forwarded.
        Msg::Peers(self.book.shareable())
    }

    /// Known peers worth dialing: not connected, not ourselves, within MAX_PEERS.
    pub fn is_banned(&self, peer: &Address) -> bool {
        self.banned.get(peer).is_some_and(|until| *until > Instant::now())
    }

    pub fn ban(&mut self, peer: Address, why: &str) {
        self.banned.retain(|_, until| *until > Instant::now());
        self.banned.insert(peer, Instant::now() + BAN_TIME);
        self.peers.remove(&peer);
        self.log(format!("banned {peer} for {}s: {why}", BAN_TIME.as_secs()));
    }

    pub fn dial_candidates(&self) -> Vec<(Address, String)> {
        let room = MAX_PEERS.saturating_sub(self.peers.len());
        self.book.candidates(room, Instant::now(), |a| self.peers.contains_key(a) || self.is_banned(a))
    }

    fn status_msg(&self) -> Msg {
        Msg::Status { tips: self.ledger.chains().into_iter().map(|c| (c, self.ledger.tip(c).0)).collect() }
    }

    // ── transactions ──

    pub fn submit_tx(&mut self, tx: Tx, from: Option<Address>) -> Result<Hash, String> {
        if self.mempool.contains(&tx.id()) {
            return Ok(tx.id());
        }
        // Validity plus the fee market: when full, only a higher fee rate gets in.
        let id = self.mempool.insert(tx.clone(), &self.ledger)?;
        self.broadcast(&Msg::Tx(tx), from);
        Ok(id)
    }

    fn revalidate_mempool(&mut self) {
        self.mempool.revalidate(&self.ledger);
    }

    // ── blocks ──

    fn add_block(&mut self, b: Block, from: Option<Address>) {
        let (c, h) = (b.header().chain, b.header().height);
        let tip = self.ledger.tip(c).0;
        let hash = b.hash();
        if h <= tip
            || self.cands.get(&c).is_some_and(|v| v.iter().any(|x| x.hash() == hash))
            || self.orphans.iter().any(|x| x.hash() == hash)
        {
            return;
        }
        if h == tip + 1 {
            match self.ledger.clone().apply_block(&b) {
                Ok(()) if !self.votable(&b) => {
                    // Valid but against voting policy: do not prefer or relay it.
                    // If the network still finalizes it, it arrives via a certificate.
                    if self.declined.insert(hash) {
                        self.log(format!("not voting for {} #{h} {}: stale anchor or inactive proposer", c.name(), short(&hash)));
                    }
                    if self.orphans.len() < MAX_ORPHANS {
                        self.orphans.push(b);
                    }
                    return;
                }
                Ok(()) => {
                    let q = self.quorum.entry(c).or_insert(Quorum {
                        pref: hash,
                        counts: BTreeMap::new(),
                        last: None,
                        conf: 0,
                    });
                    // Deterministic tie-break between conflicting candidates: until a
                    // poll has succeeded, everyone prefers the lowest hash, so nodes
                    // that saw the candidates in different orders converge quickly.
                    // (Preference never affects safety, only speed.)
                    if q.counts.is_empty() && hash < q.pref {
                        q.pref = hash;
                    }
                    self.cands.entry(c).or_default().push(b.clone());
                    self.broadcast(&Msg::Block(b), from);
                    self.check_vote_finality(c, h);
                    return;
                }
                Err(e) if !e.contains("retry later") && !e.contains("missing or already spent") => {
                    self.log(format!("rejected {} #{h} {}: {e}", c.name(), short(&hash)));
                    return;
                }
                Err(_) => {}
            }
        }
        if self.orphans.len() >= MAX_ORPHANS {
            self.orphans.remove(0);
        }
        self.orphans.push(b);
    }

    /// Voting policy (not validity): only vote for blocks whose proposer is
    /// still active in this node's current view and whose anchor is recent.
    fn votable(&self, b: &Block) -> bool {
        let h = b.header();
        let active = self.ledger.validators.get(&h.proposer).is_some_and(|v| v.weight() > 0);
        let fresh = h.anchor + MAX_ANCHOR_LAG >= self.ledger.current_anchor();
        active && fresh
    }

    fn retry_orphans(&mut self) {
        let orphans = std::mem::take(&mut self.orphans);
        for b in orphans {
            self.add_block(b, None);
        }
    }

    /// Install a weak-subjectivity checkpoint. Fails if it is for another
    /// network or contradicts blocks this node already accepted.
    pub fn set_checkpoint(&mut self, cp: &crate::checkpoint::Checkpoint) -> Result<(), String> {
        if cp.network()? != self.ledger.network_id {
            return Err("checkpoint is for another network".into());
        }
        let pins = cp.pins()?;
        for ((c, h), want) in &pins {
            // The local block at that height: from the accepted index, or the
            // tip (blocks folded into a snapshot are not indexed).
            let local = self.accepted.get(&(*c, *h)).map(|(b, _)| b.hash()).or_else(|| {
                let (th, thash) = self.ledger.tip(*c);
                (th == *h).then_some(thash)
            });
            match local {
                Some(have) if have != *want => {
                    return Err(format!(
                        "local {} #{h} is {} but the checkpoint pins {}: this data directory followed another \
                         history; remove it and resync",
                        c.name(),
                        short(&have),
                        short(want)
                    ));
                }
                None if *h < self.ledger.tip(*c).0 => {
                    self.log(format!("checkpoint: {} #{h} is in a snapshot and cannot be compared locally", c.name()))
                }
                _ => {}
            }
        }
        self.log(format!("checkpoint: {} pinned blocks", pins.len()));
        self.pins = pins;
        Ok(())
    }

    /// A checkpoint of this node's latest certified blocks, for operators to
    /// publish and for light clients to start from.
    pub fn checkpoint(&self) -> crate::checkpoint::Checkpoint {
        let certified = |c: ChainId| {
            self.accepted.range((c, 0)..=(c, u64::MAX)).rev().find(|(_, (_, cert))| cert.is_some()).map(|((_, h), (b, _))| (*h, b.hash()))
        };
        let blocks = self
            .ledger
            .chains()
            .into_iter()
            .filter_map(|c| certified(c).map(|(h, hash)| crate::checkpoint::PinnedBlock { chain: chain_slug(c), height: h, hash: hex::encode(hash) }))
            .collect();
        let kh = certified(ChainId::Kerckhoffs).map_or(0, |(h, _)| h);
        let set = self.ledger.validators_at(kh).map(crate::playfair::from_ledger_set).unwrap_or_default();
        crate::checkpoint::Checkpoint {
            network_id: hex::encode(self.ledger.network_id),
            blocks,
            kerckhoffs_height: kh,
            validators: crate::checkpoint::encode_set(&set),
        }
    }

    fn accept(&mut self, b: Block, cert: Option<FinalityCert>, how: &str) {
        let (c, h, hash) = (b.header().chain, b.header().height, b.hash());
        if let Some(want) = self.pins.get(&(c, h))
            && *want != hash
        {
            // A finalized history that contradicts the checkpoint: a long-range
            // fork (or a checkpoint for another history). Never adopt it.
            let msg = format!(
                "refused {} #{h} {}: checkpoint pins {} (long-range fork?)",
                c.name(),
                short(&hash),
                short(want)
            );
            self.log(msg.clone());
            self.checkpoint_violation = Some(msg);
            return;
        }
        if let Err(e) = self.ledger.apply_block(&b) {
            self.log(format!("BUG: decided block {} #{h} failed to apply: {e}", c.name()));
            return;
        }
        self.persist(0, &b.to_bytes());
        let n = b.body.len();
        let anchor = b.header().anchor;
        self.index_txs(&b);
        if self.declined.len() > 10_000 {
            self.declined.clear();
        }
        self.accepted.insert((c, h), (b, None));
        self.cands.remove(&c);
        self.quorum.remove(&c);
        self.polls.retain(|_, p| p.chain != c);
        self.wait_since.insert(c, Instant::now());
        self.accepted_at.insert(c, Instant::now());
        self.revalidate_mempool();
        self.log(format!(
            "accepted {} #{h} {} ({n} txs) via {how}; state {}",
            c.name(),
            short(&hash),
            short(&self.ledger.state_root())
        ));

        // Validators of this chain sign the accepted block for the finality certificate.
        let signer = self
            .ledger
            .chain_validators(c, anchor)
            .and_then(|s| s.get(&self.me).map(|v| v.weight() > 0))
            .unwrap_or(false);
        if signer {
            let sig = self.key.sign(ctx::VOTE, &vote_msg(c, h, &hash));
            self.votes.entry((c, h)).or_default().push((hash, self.me, sig.clone()));
            self.broadcast(&Msg::Vote { chain: c, height: h, hash, voter: self.me, sig }, None);
        }
        match cert {
            Some(cert) => self.set_cert(c, h, cert),
            None => self.try_cert(c, h),
        }
        // Forget votes for old heights.
        self.votes.retain(|(vc, vh), _| *vc != c || *vh + 64 > h);
        self.retry_orphans();
    }

    fn persist(&mut self, kind: u8, bytes: &[u8]) {
        self.store.append(kind, bytes);
        self.records += 1;
        if self.records - self.last_snapshot >= SNAPSHOT_EVERY {
            match crate::snapshot::save(&self.store.dir, &self.ledger, self.records) {
                Ok(()) => {
                    self.last_snapshot = self.records;
                    self.log(format!("snapshot written at record {}", self.records));
                }
                Err(e) => self.log(format!("snapshot failed: {e}")),
            }
        }
    }

    fn set_cert(&mut self, c: ChainId, h: u64, cert: FinalityCert) {
        if self.accepted.get(&(c, h)).is_some_and(|e| e.1.is_none()) {
            self.persist(1, &cert.to_bytes());
            if let Some(entry) = self.accepted.get_mut(&(c, h)) {
                entry.1 = Some(cert);
            }
        }
    }

    /// Build a certificate from collected votes if > 2/3 of stake signed.
    fn cert_from_votes(&self, c: ChainId, h: u64, b: &Block) -> Option<FinalityCert> {
        let hash = b.hash();
        let votes = self.votes.get(&(c, h))?;
        let set = self.ledger.chain_validators(c, b.header().anchor)?;
        let mut cert = FinalityCert::new(c, h, hash);
        cert.votes = votes
            .iter()
            .filter(|(vh, a, _)| *vh == hash && set.get(a).is_some_and(|v| v.weight() > 0))
            .map(|(_, a, s)| (*a, s.clone()))
            .collect();
        LightClient::from_validators(&set).verify(&cert).ok()?;
        Some(cert)
    }

    fn try_cert(&mut self, c: ChainId, h: u64) {
        let Some((b, None)) = self.accepted.get(&(c, h)) else { return };
        if let Some(cert) = self.cert_from_votes(c, h, b) {
            self.set_cert(c, h, cert);
        }
    }

    /// Accept a candidate as soon as a valid > 2/3 certificate exists for it.
    /// This is how full nodes (which do not vote) follow the chain.
    fn check_vote_finality(&mut self, c: ChainId, h: u64) {
        // Candidates we vote on, plus valid blocks we declined to vote for: if
        // > 2/3 of stake certified one anyway, follow the network.
        let pool = self.cands.get(&c).into_iter().flatten().chain(
            self.orphans.iter().filter(|b| b.header().chain == c && b.header().height == h),
        );
        let found = pool.clone().find_map(|b| self.cert_from_votes(c, h, b).map(|cert| (b.clone(), cert)));
        if let Some((b, cert)) = found {
            self.accept(b, Some(cert), "finality certificate");
        }
    }

    /// The vote `voter` signed at (c, h), from pending votes or the certificate.
    fn signed_vote_by(&self, c: ChainId, h: u64, voter: &Address) -> Option<(Hash, Signature)> {
        if let Some((hash, _, sig)) = self.votes.get(&(c, h)).and_then(|l| l.iter().find(|(_, a, _)| a == voter)) {
            return Some((*hash, sig.clone()));
        }
        let (b, cert) = self.accepted.get(&(c, h))?;
        let (_, sig) = cert.as_ref()?.votes.iter().find(|(a, _)| a == voter)?;
        Some((b.hash(), sig.clone()))
    }

    /// Submit slashing evidence for a validator that signed two different
    /// blocks at one height (once per validator).
    fn report_vote_equivocation(&mut self, c: ChainId, h: u64, voter: Address, a: (Hash, Signature), b: (Hash, Signature)) {
        if !self.reported.insert(voter) {
            return;
        }
        self.log(format!("vote equivocation by {voter} at {c:?} #{h}: submitting slashing evidence"));
        let kind = KerckhoffsKind::SlashVote { chain: c, height: h, voter, a, b };
        let tx = Tx::Kerckhoffs(KerckhoffsTx { base: Transfer::default(), kind });
        if let Err(e) = self.submit_tx(tx, None) {
            self.log(format!("slashing evidence for {voter} rejected: {e}"));
        }
    }

    fn on_vote(&mut self, from: Address, c: ChainId, h: u64, hash: Hash, voter: Address, sig: Signature) {
        let tip = self.ledger.tip(c).0;
        if h + 64 <= tip || h > tip + 8 {
            return;
        }
        let prev = self.signed_vote_by(c, h, &voter);
        if prev.as_ref().is_some_and(|(ph, _)| *ph == hash) {
            return; // duplicate
        }
        let Some(v) = self.ledger.validators.get(&voter) else { return };
        if !v.signing_key.verify(ctx::VOTE, &vote_msg(c, h, &hash), &sig) {
            return;
        }
        if let Some(prev) = prev {
            // Two valid votes for different blocks at one height: slashable.
            self.report_vote_equivocation(c, h, voter, prev, (hash, sig));
            return;
        }
        if self.accepted.get(&(c, h)).is_some_and(|e| e.1.is_some()) {
            return;
        }
        let list = self.votes.entry((c, h)).or_default();
        list.push((hash, voter, sig.clone()));
        self.broadcast(&Msg::Vote { chain: c, height: h, hash, voter, sig }, Some(from));
        if h <= tip {
            self.try_cert(c, h);
        } else {
            let known = self.cands.get(&c).is_some_and(|v| v.iter().any(|b| b.hash() == hash));
            if !known && self.wanted.insert(hash) {
                self.send(&from, &Msg::WantBlock { chain: c, height: h, hash });
            }
            self.check_vote_finality(c, h);
        }
    }

    // ── consensus polls ──

    fn start_poll(&mut self, c: ChainId) {
        let Some(q) = self.quorum.get(&c) else { return };
        if self.polls.values().any(|p| p.chain == c) {
            return;
        }
        let Some(set) = self.ledger.chain_validators(c, self.ledger.current_anchor()) else { return };
        let active: Vec<(Address, u64)> =
            set.values().filter(|v| v.weight() > 0).map(|v| (v.node_id, v.weight())).collect();
        let total: u64 = active.iter().map(|(_, w)| w).sum();
        if total == 0 {
            return;
        }
        let mut sample: BTreeMap<Address, usize> = BTreeMap::new();
        for _ in 0..self.params.k {
            let mut r = rand::random_range(0..total);
            for (a, w) in &active {
                if r < *w {
                    *sample.entry(*a).or_default() += 1;
                    break;
                }
                r -= w;
            }
        }
        let id = self.next_poll;
        self.next_poll += 1;
        let height = self.ledger.tip(c).0 + 1;
        let mut poll = Poll {
            chain: c,
            height,
            deadline: Instant::now() + POLL_TIMEOUT,
            pending: BTreeMap::new(),
            votes: BTreeMap::new(),
        };
        for (a, m) in sample {
            if a == self.me {
                *poll.votes.entry(q.pref).or_default() += m;
            } else if self.peers.contains_key(&a) {
                poll.pending.insert(a, m);
                self.send(&a, &Msg::Query { id, chain: c, height });
            } // unreachable validators abstain
        }
        let done = poll.pending.is_empty();
        self.polls.insert(id, poll);
        if done {
            self.finish_poll(id);
        }
    }

    fn on_chits(&mut self, from: Address, id: u64, pref: Option<Hash>, sig: Option<Signature>) {
        let Some(p) = self.polls.get(&id) else { return };
        if !p.pending.contains_key(&from) {
            return;
        }
        let (c, h) = (p.chain, p.height);
        // A final chit must carry a valid finality-vote signature; one that
        // does not is not counted.
        let signed_ok = match (&pref, &sig) {
            (Some(hash), Some(s)) => self
                .ledger
                .validators
                .get(&from)
                .is_some_and(|v| v.signing_key.verify(ctx::VOTE, &vote_msg(c, h, hash), s)),
            (_, None) => true,
            (None, Some(_)) => false,
        };
        let p = self.polls.get_mut(&id).expect("checked above");
        let m = p.pending.remove(&from).expect("checked above");
        if let (Some(hash), true) = (pref, signed_ok) {
            *p.votes.entry(hash).or_default() += m;
        }
        let done = p.pending.is_empty();
        // A signed final chit is a finality vote: record it (this also catches
        // a validator contradicting its own earlier vote).
        if let (Some(hash), Some(s), true) = (pref, sig, signed_ok) {
            self.on_vote(from, c, h, hash, from, s);
        }
        if done {
            self.finish_poll(id);
        }
    }

    fn finish_poll(&mut self, id: u64) {
        let Some(p) = self.polls.remove(&id) else { return };
        let c = p.chain;
        if p.height != self.ledger.tip(c).0 + 1 {
            return;
        }
        let Some((best, n)) = p.votes.iter().max_by_key(|(_, n)| **n).map(|(h, n)| (*h, *n)) else {
            if let Some(q) = self.quorum.get_mut(&c) {
                q.conf = 0;
            }
            return;
        };
        let known = self.cands.get(&c).is_some_and(|v| v.iter().any(|b| b.hash() == best));
        let Some(q) = self.quorum.get_mut(&c) else { return };
        if n < self.params.alpha || !known {
            q.conf = 0;
            return;
        }
        *q.counts.entry(best).or_default() += 1;
        if q.counts[&best] > q.counts.get(&q.pref).copied().unwrap_or(0) {
            q.pref = best;
        }
        if q.last == Some(best) {
            q.conf += 1;
        } else {
            q.last = Some(best);
            q.conf = 1;
        }
        if q.conf >= self.params.beta {
            let pref = q.pref;
            if let Some(b) = self.cands.get(&c).and_then(|v| v.iter().find(|b| b.hash() == pref)).cloned() {
                self.accept(b, None, "sampled quorum");
            }
        }
    }

    // ── proposing ──

    fn maybe_propose(&mut self) {
        let now = Instant::now();
        for c in self.ledger.chains() {
            if !self.active_in(c) || self.cands.get(&c).is_some_and(|v| !v.is_empty()) {
                continue;
            }
            // Carry the parent's finality certificate (its signers earn the
            // parent's reward). Give it up to CERT_WAIT to form after acceptance.
            let tip = self.ledger.tip(c).0;
            let parent_cert = self.accepted.get(&(c, tip)).and_then(|(_, cert)| cert.clone());
            let fresh = self.accepted_at.get(&c).is_some_and(|t| now - *t < CERT_WAIT);
            if tip > 0 && parent_cert.is_none() && fresh {
                continue;
            }
            if !self.mempool.txs().any(|t| t.chain() == c) {
                self.wait_since.insert(c, now);
                continue;
            }
            let waited = now - *self.wait_since.entry(c).or_insert(now);
            let round = (waited.as_millis() / ROUND_TIME.as_millis()) as u32;
            let (h, parent) = self.ledger.tip(c);
            let anchor = self.ledger.current_anchor();
            if self.ledger.scheduled_proposer(c, h + 1, &parent, round, anchor) != Some(self.me) {
                continue;
            }
            if !self.proposed.insert((c, h + 1, round)) {
                continue;
            }
            // Highest fee rate first (fee-free proofs and evidence ahead of all).
            let picked = self.mempool.select(c, &self.ledger, MAX_BLOCK_TXS);
            if picked.is_empty() {
                continue;
            }
            let body = match c {
                ChainId::Kerckhoffs => Body::Kerckhoffs(
                    picked.into_iter().filter_map(|t| if let Tx::Kerckhoffs(t) = t { Some(t) } else { None }).collect(),
                ),
                ChainId::Feistel => Body::Feistel(
                    picked.into_iter().filter_map(|t| if let Tx::Feistel(t) = t { Some(t) } else { None }).collect(),
                ),
                ChainId::Playfair => Body::Playfair(
                    picked.into_iter().filter_map(|t| if let Tx::Playfair(t) = t { Some(t) } else { None }).collect(),
                ),
                ChainId::Hamming => {
                    let mut room = crate::hamming::MAX_BLOCK_DATA;
                    Body::Hamming(
                        picked
                            .into_iter()
                            .filter_map(|t| if let Tx::Hamming(t) = t { Some(t) } else { None })
                            .take_while(|t| room.checked_sub(t.data.len()).map(|r| room = r).is_some())
                            .collect(),
                    )
                }
                _ => Body::Atbash(
                    picked.into_iter().filter_map(|t| if let Tx::Utxo(_, t) = t { Some(t) } else { None }).collect(),
                ),
            };
            let b = propose_with_cert(&self.ledger, &self.key, c, body, unix_now(), round, parent_cert);
            self.log(format!("proposing {} #{} {} (round {round}, {} txs)", c.name(), h + 1, short(&b.hash()), b.body.len()));
            self.add_block(b, None);
        }
        self.proposed.retain(|(c, h, _)| *h > self.ledger.tip(*c).0);
    }

    // ── sync ──

    fn on_status(&mut self, from: Address, tips: Vec<(ChainId, u64)>) {
        let now = Instant::now();
        for (c, theirs) in tips {
            if !self.ledger.knows(c) {
                continue; // e.g. a zone created in a Kerckhoffs block we have not synced yet
            }
            let mine = self.ledger.tip(c).0;
            let recent = self.last_sync_req.get(&c).is_some_and(|t| now - *t < Duration::from_millis(500));
            if theirs > mine && !recent {
                self.last_sync_req.insert(c, now);
                self.send(&from, &Msg::GetBlocks { chain: c, from: mine + 1 });
            }
        }
    }

    fn on_get_blocks(&self, from: Address, c: ChainId, start: u64) {
        let mut out = Vec::new();
        for h in start..start + SYNC_BATCH {
            match self.accepted.get(&(c, h)) {
                Some((b, Some(cert))) => out.push((b.clone(), cert.clone())),
                _ => break,
            }
        }
        if !out.is_empty() {
            self.send(&from, &Msg::Blocks(out));
        }
    }

    fn on_blocks(&mut self, list: Vec<(Block, FinalityCert)>) {
        for (b, cert) in list {
            let (c, h) = (b.header().chain, b.header().height);
            let tip = self.ledger.tip(c).0;
            if h <= tip {
                continue;
            }
            if h != tip + 1 || cert.chain != c || cert.height != h || cert.block != b.hash() {
                break;
            }
            if b.header().anchor > self.ledger.current_anchor() {
                break; // need Kerckhoffs blocks first
            }
            let Some(set) = self.ledger.chain_validators(c, b.header().anchor) else { break };
            if LightClient::from_validators(&set).verify(&cert).is_err() {
                self.log(format!("sync: bad certificate for {} #{h}", c.name()));
                break;
            }
            if self.ledger.clone().apply_block(&b).is_err() {
                break; // cross-chain dependency not yet synced; retried later
            }
            self.accept(b, Some(cert), "sync");
        }
    }

    // ── dispatch ──

    pub fn on_msg(&mut self, from: Address, m: Msg) {
        match m {
            Msg::Status { tips } => self.on_status(from, tips),
            Msg::Tx(t) => {
                let _ = self.submit_tx(t, Some(from));
            }
            Msg::Block(b) => self.add_block(b, Some(from)),
            Msg::Query { id, chain, height } => {
                let tip = self.ledger.tip(chain).0;
                let (pref, sig) = if height <= tip {
                    let hash = self.accepted.get(&(chain, height)).map(|e| e.0.hash());
                    // Final answer: sign it exactly like a finality vote.
                    let sig = hash
                        .filter(|_| self.active_in(chain))
                        .map(|hash| self.key.sign(ctx::VOTE, &vote_msg(chain, height, &hash)));
                    (hash, sig)
                } else if height == tip + 1 {
                    (self.quorum.get(&chain).map(|q| q.pref), None)
                } else {
                    (None, None)
                };
                self.send(&from, &Msg::Chits { id, pref, sig });
            }
            Msg::Chits { id, pref, sig } => self.on_chits(from, id, pref, sig),
            Msg::Vote { chain, height, hash, voter, sig } => self.on_vote(from, chain, height, hash, voter, sig),
            Msg::GetBlocks { chain, from: start } => self.on_get_blocks(from, chain, start),
            Msg::Blocks(list) => self.on_blocks(list),
            Msg::Hello { listen } => {
                if self.book.hello(from, listen.clone()) {
                    // Tell everyone else about the newcomer (its own, authenticated claim).
                    let m = Msg::Peers(vec![(from, listen)]);
                    self.broadcast(&m, Some(from));
                }
            }
            Msg::Peers(list) => {
                for (id, addr) in list.into_iter().take(crate::discovery::SHARE_LIMIT) {
                    self.book.gossip(from, id, addr);
                }
            }
            Msg::WantBlock { chain, height, hash } => {
                let b = self
                    .cands
                    .get(&chain)
                    .and_then(|v| v.iter().find(|b| b.hash() == hash))
                    .or_else(|| self.accepted.get(&(chain, height)).map(|e| &e.0).filter(|b| b.hash() == hash))
                    .cloned();
                if let Some(b) = b {
                    self.send(&from, &Msg::Block(b));
                }
            }
        }
    }

    pub fn tick(&mut self) {
        let now = Instant::now();
        let expired: Vec<u64> = self.polls.iter().filter(|(_, p)| p.deadline <= now).map(|(id, _)| *id).collect();
        for id in expired {
            self.finish_poll(id);
        }
        for c in self.ledger.chains() {
            if self.cands.get(&c).is_some_and(|v| !v.is_empty()) && self.active_in(c) {
                self.start_poll(c);
            }
        }
        self.maybe_propose();
        if now - self.last_status >= STATUS_EVERY {
            self.last_status = now;
            self.broadcast(&self.status_msg(), None);
            // Re-announce undecided candidates in case a peer missed them.
            for b in self.cands.values().flatten() {
                self.broadcast(&Msg::Block(b.clone()), None);
            }
            self.retry_orphans();
        }
    }

    // ── RPC views ──

    pub fn status_json(&self) -> serde_json::Value {
        let chain = |c: ChainId| {
            let (h, hash) = self.ledger.tip(c);
            let certified = self.accepted.get(&(c, h)).is_some_and(|e| e.1.is_some());
            serde_json::json!({ "height": h, "hash": hex::encode(hash), "certified": certified || h == 0 })
        };
        let zones: Vec<serde_json::Value> = self
            .ledger
            .zones
            .values()
            .map(|z| {
                let mut v = chain(ChainId::Zone(z.id));
                v["id"] = z.id.into();
                v["name"] = z.name.clone().into();
                v["members"] = z.members.iter().map(|m| m.to_text()).collect::<Vec<_>>().into();
                v["member"] = z.members.contains(&self.me).into();
                // What the zone holds for other chains (the most it can ever release).
                v["backing_native"] = self.ledger.zone_backing.get(&(z.id, NATIVE)).copied().unwrap_or(0).into();
                v
            })
            .collect();
        serde_json::json!({
            "node": self.name,
            "address": self.me.to_text(),
            "validator": self.is_active_validator(),
            "peers": self.peers.keys().map(|a| a.to_text()).collect::<Vec<_>>(),
            "kerckhoffs": chain(ChainId::Kerckhoffs),
            "atbash": chain(ChainId::Atbash),
            "feistel": chain(ChainId::Feistel),
            "hamming": chain(ChainId::Hamming),
            "playfair": chain(ChainId::Playfair),
            "network_id": hex::encode(self.ledger.network_id),
            "counterparties": self.ledger.counterparties.iter().map(|(n, cp)| serde_json::json!({
                "network_id": hex::encode(n), "name": cp.name, "tracked_kerckhoffs_height": cp.tip,
                "escrowed": self.ledger.escrowed.get(n).copied().unwrap_or(0),
            })).collect::<Vec<_>>(),
            "contracts": self.ledger.feistel.contracts.len(),
            "zones": zones,
            "mempool": self.mempool.len(),
            "checkpoint_pins": self.pins.len(),
            "checkpoint_violation": self.checkpoint_violation,
            "mempool_min_fee_rate_per_kb": self.mempool.min_rate_per_kb(),
            "state_root": hex::encode(self.ledger.state_root()),
            "total_stake": self.ledger.total_weight(),
            "burned": self.ledger.burned,
            "minted": self.ledger.minted,
        })
    }

    /// Certified Kerckhoffs header at `h` with the validator set it produces.
    pub fn k_header(&self, h: u64) -> Option<(BlockHeader, FinalityCert, crate::playfair::BridgeValidators)> {
        let (b, cert) = self.accepted.get(&(ChainId::Kerckhoffs, h))?;
        let set = self.ledger.validator_history.get(&h)?;
        Some((b.header().clone(), cert.clone()?, crate::playfair::from_ledger_set(set)))
    }

    /// Proofs for every bridge message this network sent to `dest`.
    pub fn bridge_outbox(&self, dest: &Hash) -> Vec<crate::playfair::BridgeProof> {
        let mut out = Vec::new();
        for ((c, _), (b, cert)) in &self.accepted {
            let (ChainId::Playfair, Some(cert)) = (c, cert) else { continue };
            let msgs = bridge_messages(&self.ledger.network_id, &b.body);
            let hashes: Vec<Hash> = msgs.iter().map(|m| m.hash()).collect();
            for (i, m) in msgs.iter().enumerate().filter(|(_, m)| &m.dest_network == dest) {
                out.push(crate::playfair::BridgeProof {
                    msg: m.clone(),
                    header: b.header().clone(),
                    cert: cert.clone(),
                    leaf: i as u32,
                    branch: merkle_branch(&hashes, i),
                });
            }
        }
        out
    }

    /// A posted blob: its block, the block's certificate (if formed) and the tx.
    pub fn blob(&self, height: u64, index: usize) -> Option<(&Block, Option<&FinalityCert>, &BlobTx)> {
        let (b, cert) = self.accepted.get(&(ChainId::Hamming, height))?;
        let Body::Hamming(txs) = &b.body else { return None };
        Some((b, cert.as_ref(), txs.get(index)?))
    }

    /// Light-client inclusion proof for a blob (needs the finality certificate).
    pub fn blob_inclusion(&self, height: u64, index: usize) -> Option<crate::hamming::InclusionProof> {
        let (b, cert, tx) = self.blob(height, index)?;
        Some(crate::hamming::InclusionProof {
            header: b.header().clone(),
            cert: cert?.clone(),
            prefix_hash: tx.prefix_hash(),
            commitment: tx.commitment,
            tx_index: index as u32,
            tx_branch: merkle_branch(&b.body.tx_ids(), index),
        })
    }

    /// Unclaimed relay messages addressed to `owner` on `dest`, each with a
    /// self-contained proof (header + finality certificate + Merkle path).
    pub fn inbox(&self, dest: ChainId, owner: &Address) -> Vec<RelayIn> {
        let mut out = Vec::new();
        for (b, cert) in self.accepted.values() {
            let Some(cert) = cert else { continue };
            let msgs = b.messages();
            let hashes: Vec<Hash> = msgs.iter().map(RelayMsg::hash).collect();
            for (i, m) in msgs.iter().enumerate() {
                if m.dest == dest
                    && &m.out.owner == owner
                    && !self.ledger.relay_consumed.contains(&(m.src, m.outpoint()))
                {
                    out.push(RelayIn {
                        msg: m.clone(),
                        header: b.header().clone(),
                        cert: cert.clone(),
                        leaf: i as u32,
                        branch: merkle_branch(&hashes, i),
                    });
                }
            }
        }
        out
    }

    fn index_txs(&mut self, b: &Block) {
        let (c, h) = (b.header().chain, b.header().height);
        for (i, id) in b.body.tx_ids().into_iter().enumerate() {
            self.tx_index.insert(id, (c, h, i as u32));
        }
    }

    /// Status of a transaction against a confirmation threshold.
    ///
    /// Confirmations = blocks on the transaction's chain from its block to the
    /// tip, inclusive (1 = in the latest block). Accepted blocks are never
    /// reversed: a block with a finality certificate is final regardless of the
    /// count, so the threshold is a policy for cautious recipients, not a
    /// safety requirement.
    pub fn tx_status_json(&self, id: &Hash, required: u64) -> serde_json::Value {
        if let Some(&(c, h, pos)) = self.tx_index.get(id) {
            let tip = self.ledger.tip(c).0;
            let confirmations = tip.saturating_sub(h) + 1;
            let (b, cert) = &self.accepted[&(c, h)];
            serde_json::json!({
                "txid": hex::encode(id),
                "status": "confirmed",
                "chain": chain_slug(c),
                "height": h,
                "position": pos,
                "block": hex::encode(b.hash()),
                "confirmations": confirmations,
                "required": required,
                "meets_threshold": confirmations >= required,
                "final": cert.is_some(),
                "finality": if cert.is_some() {
                    "final: certified by > 2/3 of validator stake; accepted blocks are never reversed"
                } else {
                    "accepted by sampled quorum; certificate pending"
                },
            })
        } else if self.mempool.contains(id) {
            serde_json::json!({ "txid": hex::encode(id), "status": "pending", "confirmations": 0, "required": required,
                                "meets_threshold": required == 0, "final": false })
        } else {
            serde_json::json!({ "txid": hex::encode(id), "status": "unknown", "confirmations": 0, "required": required,
                                "meets_threshold": false, "final": false })
        }
    }

    pub fn block_json(&self, c: ChainId, h: u64) -> Option<serde_json::Value> {
        let (b, cert) = self.accepted.get(&(c, h))?;
        let hd = b.header();
        Some(serde_json::json!({
            "chain": chain_slug(c), "height": h, "hash": hex::encode(b.hash()),
            "parent": hex::encode(hd.parent), "proposer": hd.proposer.to_text(),
            "round": hd.round, "anchor": hd.anchor, "timestamp": hd.timestamp,
            "relay_messages": b.messages().len(),
            "txs": b.body.tx_ids().iter().map(hex::encode).collect::<Vec<_>>(),
            "certificate": cert.as_ref().map(|c| serde_json::json!({
                "votes": c.votes.len(), "bytes": c.size_bytes() })),
        }))
    }
}

// ───────────────────────────── async runtime ─────────────────────────────

pub type Shared = Arc<Mutex<Engine>>;
static CONN_ID: AtomicU64 = AtomicU64::new(1);

async fn run_session(engine: Shared, sess: transport::Session) {
    let peer = sess.peer;
    let conn = CONN_ID.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    {
        let mut e = engine.lock().unwrap();
        if peer == e.me || e.is_banned(&peer) {
            return;
        }
        e.peers.insert(peer, (conn, tx));
        e.on_connect(peer);
    }
    let mut writer = sess.writer;
    let wtask = tokio::spawn(async move {
        while let Some(b) = rx.recv().await {
            if writer.send(&b).await.is_err() {
                break;
            }
        }
    });
    let mut reader = sess.reader;
    let mut msgs = crate::ratelimit::Bucket::new(PEER_MSG_RATE.0, PEER_MSG_RATE.1);
    let mut volume = crate::ratelimit::Bucket::new(PEER_BYTE_RATE.0, PEER_BYTE_RATE.1);
    loop {
        let Ok(bytes) = reader.recv().await else { break };
        if !msgs.take(1.0) || !volume.take(bytes.len() as f64) {
            engine.lock().unwrap().ban(peer, "message rate limit exceeded");
            break;
        }
        match Msg::from_bytes(&bytes) {
            Ok(m) => engine.lock().unwrap().on_msg(peer, m),
            Err(err) => {
                eprintln!("bad message from {peer}: {err}");
                break;
            }
        }
    }
    wtask.abort();
    let mut e = engine.lock().unwrap();
    if e.peers.get(&peer).map(|p| p.0) == Some(conn) {
        e.peers.remove(&peer);
        e.log(format!("disconnected from {peer}"));
    }
}

fn resolve(base: &Path, p: &str) -> PathBuf {
    let p = Path::new(p);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

pub async fn run(config_path: &Path) -> Result<(), String> {
    let base = config_path.parent().unwrap_or(Path::new(".")).to_path_buf();
    let cfg: NodeConfig = serde_json::from_str(
        &std::fs::read_to_string(config_path).map_err(|e| format!("{}: {e}", config_path.display()))?,
    )
    .map_err(|e| e.to_string())?;
    let key_path = resolve(&base, &cfg.key);
    let genesis: Genesis = serde_json::from_str(
        &std::fs::read_to_string(resolve(&base, &cfg.genesis)).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let network_id = genesis.network_id()?;
    let (store, records) = Store::open(&resolve(&base, &cfg.data_dir))?;
    let mut genesis_ledger = genesis.ledger()?;
    genesis_ledger.network_id = network_id;
    let engine: Shared = Arc::new(Mutex::new(Engine::new(
        cfg.name.clone(),
        load_key(&key_path)?,
        genesis_ledger,
        store,
        records,
    )?));
    let key = Arc::new(load_key(&key_path)?);
    if let Some(cp) = &cfg.checkpoint {
        let cp = crate::checkpoint::Checkpoint::load(&resolve(&base, cp))?;
        engine.lock().unwrap().set_checkpoint(&cp)?;
    }
    {
        let mut e = engine.lock().unwrap();
        e.listen = cfg.advertise.clone().unwrap_or_else(|| cfg.listen.clone());
        e.params = genesis.consensus.params();
    }
    println!(
        "[{}] node {} starting · network {} · p2p {} · rpc {}",
        cfg.name,
        key.address(),
        short(&network_id),
        cfg.listen,
        cfg.rpc
    );

    // Inbound connections.
    let listener = TcpListener::bind(&cfg.listen).await.map_err(|e| format!("{}: {e}", cfg.listen))?;
    {
        let (engine, key) = (engine.clone(), key.clone());
        tokio::spawn(async move {
            let pending = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_HANDSHAKES));
            let per_ip = Arc::new(crate::ratelimit::Limiter::new(HANDSHAKE_RATE_PER_IP.0, HANDSHAKE_RATE_PER_IP.1, 10_000));
            loop {
                let Ok((s, from)) = listener.accept().await else { continue };
                // Handshakes cost ML-KEM + ML-DSA work before the peer is
                // authenticated: bound them per IP and in total.
                if !per_ip.take(&from.ip(), 1.0) {
                    continue; // drop the connection
                }
                let Ok(permit) = pending.clone().try_acquire_owned() else { continue };
                let (engine, key) = (engine.clone(), key.clone());
                tokio::spawn(async move {
                    let hs = tokio::time::timeout(Duration::from_secs(10), transport::accept(s, &key, &network_id)).await;
                    drop(permit);
                    match hs {
                        Ok(Ok(sess)) => run_session(engine, sess).await,
                        Ok(Err(e)) => eprintln!("inbound handshake failed: {e}"),
                        Err(_) => eprintln!("inbound handshake timed out"),
                    }
                });
            }
        });
    }

    // Outbound connections to configured peers, with reconnect.
    for addr in cfg.peers.clone() {
        let (engine, key) = (engine.clone(), key.clone());
        tokio::spawn(async move {
            loop {
                if let Ok(Ok(s)) = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr)).await {
                    let _ = s.set_nodelay(true);
                    match tokio::time::timeout(Duration::from_secs(10), transport::connect(s, &key, &network_id, None)).await {
                        Ok(Ok(sess)) => run_session(engine.clone(), sess).await,
                        Ok(Err(e)) => eprintln!("handshake with {addr} failed: {e}"),
                        Err(_) => eprintln!("handshake with {addr} timed out"),
                    }
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }

    // Peer discovery: dial peers learned from others, pinning their identity.
    {
        let (engine, key) = (engine.clone(), key.clone());
        tokio::spawn(async move {
            let dialing: Arc<Mutex<BTreeSet<Address>>> = Arc::default();
            loop {
                tokio::time::sleep(DISCOVERY_EVERY).await;
                let candidates = engine.lock().unwrap().dial_candidates();
                for (id, addr) in candidates {
                    if !dialing.lock().unwrap().insert(id) {
                        continue;
                    }
                    let (engine, key, dialing) = (engine.clone(), key.clone(), dialing.clone());
                    tokio::spawn(async move {
                        let mut session = None;
                        if let Ok(Ok(s)) = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr)).await {
                            let _ = s.set_nodelay(true);
                            let hs = transport::connect(s, &key, &network_id, Some(id));
                            if let Ok(Ok(sess)) = tokio::time::timeout(Duration::from_secs(10), hs).await {
                                session = Some(sess);
                            }
                        }
                        // Feed the outcome back: failures back off and eventually evict.
                        match session {
                            Some(sess) => {
                                engine.lock().unwrap().book.dial_succeeded(id, &addr);
                                run_session(engine, sess).await;
                            }
                            None => engine.lock().unwrap().book.dial_failed(id, Instant::now()),
                        }
                        dialing.lock().unwrap().remove(&id);
                    });
                }
            }
        });
    }

    // Protocol clock.
    {
        let engine = engine.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(TICK);
            loop {
                iv.tick().await;
                engine.lock().unwrap().tick();
            }
        });
    }

    crate::rpc::serve(&cfg.rpc, engine).await
}
