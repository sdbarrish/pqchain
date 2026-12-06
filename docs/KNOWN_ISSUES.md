# Known issues and limitations

Self-assessed by the development team before any external audit. Severities are our estimates for a
mainnet deployment holding real value: **High** = could lose funds or break safety, **Medium** = could
halt the network or degrade guarantees, **Low** = hardening or hygiene. None of these has been reviewed
by a third party.

## Consensus

| # | Issue | Severity |
|---|---|---|
| C1 | ~~Testnet consensus parameters unsafe~~ **Fixed.** Analysis showed `alpha = 12` lost safety to a 20% split-brain adversary. Defaults are now `alpha = 14, beta = 20`, configurable per network in genesis with `alpha >= 0.7 k` enforced. Remaining: the analysis is simulation-based (see `CONSENSUS_ANALYSIS.md`). | ~~High~~ Low |
| C2 | ~~Votes in polls (chits) are unsigned~~ **Partly fixed.** Finality-vote equivocation is now slashable (`SlashVote`), and poll answers about accepted heights carry the finality-vote signature, so contradicting them is slashable too; nodes submit evidence automatically. Remaining: answers about the undecided height are unsigned preferences. Under Snowball a preference may change from poll to poll, so a signature would not prove misbehaviour; a validator can still answer such polls dishonestly (bounded by the `alpha`/`beta` analysis in `CONSENSUS_ANALYSIS.md`) without leaving evidence. | ~~Medium~~ Low |
| C3 | ~~Anchor staleness~~ **Fixed (with a determinism bug found while fixing it).** Block validity previously also checked whether the proposer was slashed in the node's *current* state, so two honest nodes at different Kerckhoffs heights could disagree about the same block. Validity now depends only on the block, its parent and the set at its anchor. Staleness is handled by voting policy: validators do not vote for blocks whose proposer is slashed or exiting in their view, or whose anchor lags more than 8 Kerckhoffs blocks; such blocks are still followed if certified. Remaining: anchors are only bounded by policy, not by a validity rule. | ~~Medium~~ Low |
| C4 | **Predictable leader schedule.** Anyone can compute upcoming proposers and target them with DoS. Rounds keep the chain live but slower. | Low |
| C5 | ~~No long-range attack protection~~ **Partly fixed.** Nodes accept a weak-subjectivity checkpoint (pinned block hashes per chain) and refuse any contradicting history, during sync and at startup; `GET /checkpoint` exports one. Remaining: checkpoints are optional and obtained out of band (social consensus); a node syncing without one still trusts historical certificates; a node that synced a fork *below* the pinned height stops at the pin rather than switching (it must be wiped and resynced). | ~~Medium~~ Low |
| C6 | **Block timestamps are not validated.** They are informational only; nothing should depend on them. | Low |

## Denial of service

| # | Issue | Severity |
|---|---|---|
| D1 | ~~No per-peer rate limits~~ **Partly fixed.** Each connection has message (500/s, burst 2,000) and byte (16 MiB/s, burst 64 MiB) budgets; a peer exceeding them is disconnected and banned for 60 s. Remaining: bans are per identity, so an attacker can rotate keys (bounded by D2's per-IP handshake limit); budgets are not weighted by message cost (a vote costs an ML-DSA verification). | ~~Medium~~ Low |
| D2 | ~~Handshake cost unbounded~~ **Partly fixed.** At most 32 inbound handshakes run at once, and each IP may start 4 per second (burst 16); excess connections are dropped before any cryptography. Remaining: a distributed attacker with many IPs can still keep the 32 slots busy. | ~~Medium~~ Low |
| D3 | ~~RPC unlimited~~ **Partly fixed.** Per-IP budget of 50 requests/s (burst 100); contract queries, scans and submissions cost 10, shard fetches 2; excess requests get HTTP 429 (the wallet backs off and retries). Read-only queries are capped at 2M fuel. Remaining: RPC is still unauthenticated and scans are O(blocks); keep it on trusted interfaces. | ~~Medium~~ Low |
| D4 | ~~O(state) per transaction~~ **Fixed.** Growing state (UTXO sets, atomic memory, consumed-message sets, rewards, Feistel accounts and contract storage) uses persistent copy-on-write maps (`imbl`), so the scratch copy per transaction is O(1). Measured per-payment cost at 500,000 UTXOs: 35 ms → 0.14 ms; it no longer grows with state size (`examples/state_bench.rs`). | ~~Medium~~ Fixed |
| D5 | ~~Discovery poisoning~~ **Partly fixed.** Gossip can no longer redirect a known peer's address; one informant may add at most 32 unverified entries; a full table evicts hearsay (never verified or self-announced peers); failed dials back off and are evicted; dial order uses a per-node salt so ground addresses cannot jump the queue; only verified or self-announced addresses are re-shared. Remaining: a Sybil attacker running many real identities can still occupy slots; no IP/subnet diversity rule for outbound connections and no anchor (persistent) peers across restarts, so full eclipse resistance is not designed in. | ~~Medium~~ Low |
| D6 | ~~Low fees~~ **Partly fixed.** Every fee-paying transaction pays 1 per KB of its encoded size on top of its base fee (consensus rule), so large transactions cost proportionally more. Nodes run a fee market: pending transactions are ranked by fee per byte, a full pool evicts the cheapest for a better-paying one, and proposers pick the highest rate first; wallets can add a tip. Remaining: fee levels are not calibrated against real costs (see F1); there is no base fee that adjusts to congestion (EIP-1559 style), so in a sustained flood users must outbid each other; fee-free transactions are bounded only by their validity rules. | ~~Medium~~ Low |

## Cross-chain and bridges

| # | Issue | Severity |
|---|---|---|
| B1 | ~~Registration accepted on a fee alone~~ **Fixed.** Registering a counterparty now needs approval signatures from more than 2/3 of this network's own validator stake over the exact (network id, name, height, validator-set hash). Remaining: the approving validators must verify the counterparty's set out of band; the first set is still a trust anchor, now vouched for by the validators. | ~~High~~ Low |
| B2 | **No update skipping.** Light clients must apply every Kerckhoffs header in order. A counterparty with many Kerckhoffs blocks is expensive to follow. | Low |
| B3 | **Set pruning.** Only the newest 256 tracked sets are kept; a proof anchored before the oldest kept set cannot be delivered. | Low |
| B4 | ~~Zones' safety equals their members' honesty~~ **Partly fixed.** A zone can release at most what other chains relayed into it (per-asset backing in the primary state), so colluding members can steal their zone's users' funds but cannot mint on the Atbash Chain or other zones; zones need at least 4 members. Remaining: inside a zone, users still rely on the members (> 2/3 of them); zone-created assets cannot leave the zone; members are not separately bonded for zone misbehaviour beyond their primary stake (vote equivocation is slashable, fabricated blocks are not provable on-chain). | ~~Medium~~ Low |
| B5 | ~~Hamming light clients trust one node's validator set~~ **Fixed.** Light clients start from the genesis file or a checkpoint and follow every Kerckhoffs header and certificate (the Playfair `Update` rule); inclusion proofs are checked against the set at the block's anchor. Remaining: following is linear in Kerckhoffs height (B2), mitigated by the trust file advancing after each sync. | ~~Medium~~ Fixed |
| B6 | **No data-availability fraud proofs.** Correct encoding relies on validators re-encoding; nodes that only sample cannot prove a bad encoding. | Medium |
| B7 | **Blobs are never pruned.** Storage grows without bound. | Low |
| B8 | **Merkle proofs do not bind the leaf count.** With odd-sized levels a valid path can also verify at a "phantom" index. Callers bind indices separately (shard leaves include the index; consumption is keyed by message identity), but new uses must do the same. | Low |

## Execution (Feistel)

| # | Issue | Severity |
|---|---|---|
| F1 | ~~Fuel prices are not calibrated~~ **Fixed.** `examples/fuel_calibration.rs` measures time per fuel for every class of operation against plain instructions. It found host calls that copy data charged a flat 100 fuel (output 18×, input 16×, storage reads 3× the baseline), logs at 281× (64 × 64 KiB stored in the receipt for 6,400 fuel) and module memory allocated free at each instantiation (16 MiB for 0 fuel, ~0.9 ms). Copies now cost 1 fuel per 16 bytes, logs 8 fuel per byte with a 64 KiB total per call, and declared memory 3,000 fuel per page; every measured operation is now at most 1.7× the baseline (table in PROTOCOL §4.4). Remaining: figures are from one x86-64 machine; rerun the example on the reference hardware validators are expected to use before mainnet. | ~~Medium~~ Low |
| F2 | ~~Each call recompiles the module~~ **Fixed.** One shared engine and a bounded cache of compiled modules keyed by code hash; modules are translated eagerly so fuel never depends on the cache. A call to a 62 KB contract fell from 1.14 ms to 0.14 ms (`examples/feistel_bench.rs`). | ~~Medium~~ Fixed |
| F3 | ~~State cloned per transaction~~ **Fixed** with D4; contract code is shared (`Arc`) so copying a contract record does not copy its code. | ~~Medium~~ Fixed |
| F4 | **No cross-contract calls, upgrades or contract destruction.** Feature gaps rather than bugs. | Low |

## Economics

| # | Issue | Severity |
|---|---|---|
| E1 | ~~Unbounded issuance~~ **Fixed.** Total issuance is capped at 20,000,000 with the per-block reward halving each time half of the remainder is issued. Remaining: issuance is still per block, so busier chains pay out faster (within the cap). | ~~Medium~~ Low |
| E2 | ~~No uptime requirement~~ **Fixed.** Each block carries its parent's finality certificate; the parent's reward goes only to validators who signed it, and absent validators' shares are not issued. Remaining: a proposer may omit some signatures from the certificate it includes (it needs only > 2/3), which costs the omitted validators that block's reward; there is no bonus for including more. | ~~Medium~~ Low |
| E3 | **Rewards are not formally verified.** Kani could not finish the 128-bit arithmetic; covered by a 200,000-case full-range test and the supply fuzzer instead. | Low |

## Keys and operations

| # | Issue | Severity |
|---|---|---|
| K1 | ~~Keys stored as plaintext seed files~~ **Partly fixed.** Key files are now encrypted at rest (Argon2id, 64 MiB, 3 passes → ChaCha20-Poly1305, address bound as associated data) when `PQCHAIN_PASSPHRASE` is set; `wallet encrypt-key` converts old files; plaintext files still load with a warning. Remaining: the passphrase comes from an environment variable, keys are decrypted into process memory, and there is no HSM or key-ceremony tooling. | ~~High~~ Medium |
| K2 | **Block keys cannot be rotated** without exiting and re-registering the validator. | Low |
| K3 | **Randomness** for keys and hedged signing comes from `rand`'s OS-seeded CSPRNG; production should use a vetted hardware source. | Low |
| K4 | **Research code.** `research/stark-agg` (on branch `v2-stark-spike`) uses example-grade parameters and is not part of the node. | Info |

## Fixed during development (for the record)

| Issue | Found by | Fix |
|---|---|---|
| Rejected transactions left partial state changes in the mempool/proposer scratch state | `supply` fuzzer | All transaction application is atomic; regression test |
| Snapshot decoder accepted non-canonical encodings | `snapshot` fuzzer | Strictly increasing keys required |
| Log data and initial memory were nearly free (281× and unmetered vs. instruction cost) | `fuel_calibration` example | Per-byte log fuel with a per-call cap; per-page instantiation fuel; per-byte copy fuel (F1) |
| Contracts could grow memory toward 4 GiB | review during audit preparation | 16 MiB memory cap and instance limits; regression test |
| Validator weight could overflow on extreme values | Kani review | Saturating addition |
| Blocks proposed before peers connected were never delivered, stalling the chain (intermittent) | two-network script, after raising alpha | New peers receive pending candidates and mempool; candidates re-announced every second |
| Contract fuel depended on whether a node had compiled the module before (lazy translation charged as fuel), introduced by the module cache before release | `wasm` fuzzer (determinism check) | Eager translation; regression input in `fuzz/regressions/wasm`; unit test |
| Block validity depended on each node's Kerckhoffs progress (proposer slashed "now"), so honest nodes could disagree | review of C3 | Validity uses only the anchor's set; stale/inactive proposers handled by voting policy; regression test |
| A zone's members could certify a fabricated block and mint unlimited tokens on the Atbash Chain (relay claims checked only the certificate) | review of B4 | Per-zone backing (`zone_backing`), minimum 4 members; regression test `a_colluding_zone_cannot_release_more_than_it_holds` |
| A fresh node followed any history certified by the genesis keys, including a fork signed with old (possibly leaked) keys | review of C5 | Checkpoints in `src/checkpoint.rs`; regression test syncs a long-range fork with and without a checkpoint (`tests/checkpoint.rs`) |
| Conflicting finality votes by one validator were silently ignored (only the first was kept) | review of C2 | `SlashVote` evidence, automatic detection in the node, signed final poll answers; tests in `tests/vote_slashing.rs` |
| Gossip could overwrite a known peer's address, and dial order was by address (groundable) | review of D5 | `discovery::PeerBook`: no gossip overwrites, per-source quota, eviction, backoff, salted order; tests in `tests/discovery.rs` |
| Flat fee of 1 regardless of size: a 5 KB payment and a registration carrying dozens of keys and signatures paid the same | review of D6 | `size_fee` (1 per KB) in every fee rule; mempool ranks by fee per byte; tests in `tests/mempool.rs` |
| Consensus setting `alpha = 12` of 20 allowed a 20% adversary to split honest validators | `examples/consensus_analysis.rs` | Defaults `alpha = 14, beta = 20`; `alpha >= 0.7 k` enforced; regression test |
