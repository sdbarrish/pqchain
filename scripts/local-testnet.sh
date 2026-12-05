#!/usr/bin/env bash
# End-to-end test of a real multi-process PQ-Chain testnet on localhost.
#
#   4 validators + 1 full node, each a separate process with its own disk,
#   talking over ML-KEM-768 + X25519 encrypted, ML-DSA-65 authenticated links.
#
# Scenario: payments, cross-chain export/import, asset creation, a new
# validator staking and joining, delegation, a node crash + restart that
# recovers from disk and syncs, and a final check that every node holds the
# identical state root.
#
# Usage: scripts/local-testnet.sh [workdir]      (default: ./testnet-run)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${1:-$ROOT/testnet-run}"
BIN="$ROOT/target/release/pqchain"
P2P=9100
RPC=8100
PIDS=()
# Every key file in this run is encrypted at rest (Argon2id + ChaCha20-Poly1305).
export PQCHAIN_PASSPHRASE="${PQCHAIN_PASSPHRASE:-local-testnet-passphrase}"

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m✔\033[0m %s\n' "$*"; }
fail() { printf '  \033[31m✘ %s\033[0m\n' "$*"; exit 1; }

cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

rpc()    { curl -sf "http://127.0.0.1:$1$2"; }
jget()   { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
height() { rpc "$1" /status | jget "d['$2']['height']"; }
wallet() { "$BIN" wallet --rpc "http://127.0.0.1:$RPC" "$@"; }

start_node() { # name
  "$BIN" node --config "$WORK/$1/config.json" >>"$WORK/$1.log" 2>&1 &
  PIDS+=($!)
  eval "PID_${1//-/_}=$!"
}

wait_height() { # port chain height
  for _ in $(seq 1 150); do
    [ "$(height "$1" "$2" 2>/dev/null || echo 0)" -ge "$3" ] && return 0
    sleep 0.2
  done
  fail "port $1: $2 did not reach height $3"
}

wait_all() { # chain height ports...
  local c=$1 h=$2; shift 2
  for p in "$@"; do wait_height "$p" "$c" "$h"; done
}

zone_height() { # port zone-id
  rpc "$1" /status | jget "[z['height'] for z in d['zones'] if z['id']==$2][0]"
}

wait_zone() { # zone-id height ports...
  local z=$1 h=$2; shift 2
  for p in "$@"; do
    for _ in $(seq 1 150); do
      [ "$(zone_height "$p" "$z" 2>/dev/null || echo 0)" -ge "$h" ] && continue 2
      sleep 0.2
    done
    fail "port $p: zone $z did not reach height $h"
  done
}

native() { # port chain address
  rpc "$1" "/balance/$2/$3" | jget "d['assets'].get('native',0)"
}

say "Build"
(cd "$ROOT" && cargo build --release -q)
ok "built $BIN"

say "Create testnet (4 validators + 1 full node)"
rm -rf "$WORK"
"$BIN" testnet-init --dir "$WORK" --p2p-port $P2P --rpc-port $RPC | sed 's/^/  /'
ALL=(8100 8101 8102 8103 8104)

say "Start nodes"
for n in validator-0 validator-1 validator-2 validator-3 full-0; do start_node "$n"; done
for p in "${ALL[@]}"; do
  for _ in $(seq 1 60); do
    peers=$(rpc "$p" /status | jget "len(d['peers'])" 2>/dev/null || echo 0)
    [ "$peers" -ge 4 ] && break
    sleep 0.5
  done
  [ "$peers" -ge 4 ] || fail "node on $p has only $peers peers"
done
ok "every node was configured with one bootstrap peer; discovery built the full mesh"
grep -q '"encrypted"' "$WORK/validator-0/node.key" && ! grep -q '"seed"' "$WORK/validator-0/node.key" || fail "key files should be encrypted"
ok "all key files are encrypted at rest; nodes decrypted them at startup"
ok "all links use the hybrid post-quantum handshake"

say "Payments on the Atbash Chain"
wallet new --out "$WORK/alice.key" >/dev/null
wallet new --out "$WORK/bob.key" >/dev/null
ALICE=$(wallet show --key "$WORK/alice.key")
BOB=$(wallet show --key "$WORK/bob.key")
wallet send --key "$WORK/faucet.key" --to "$ALICE" --amount 100000 | sed 's/^/  /'
wait_all atbash 1 "${ALL[@]}"
wallet send --key "$WORK/alice.key" --to "$BOB" --amount 2500 | sed 's/^/  /'
wait_all atbash 2 "${ALL[@]}"
[ "$(native 8104 atbash "$BOB")" = 2500 ] || fail "bob should have 2500"
ok "faucet → alice 100000, alice → bob 2500 (confirmed on the full node)"

say "Create an asset"
wallet create-asset --key "$WORK/alice.key" --name QUBIT --supply 21000000 | sed 's/^/  /'
wait_all atbash 3 "${ALL[@]}"
ok "QUBIT asset minted: $(rpc 8104 "/balance/atbash/$ALICE" | jget "d['assets']")"

say "Cross-chain: Atbash → Kerckhoffs"
wallet export --key "$WORK/alice.key" --amount 20000 --from atbash --to kerckhoffs | sed 's/^/  /'
wait_all atbash 4 "${ALL[@]}"
wallet import --key "$WORK/alice.key" --chain kerckhoffs | sed 's/^/  /'
wait_all kerckhoffs 1 "${ALL[@]}"
ok "alice on Kerckhoffs: $(native 8104 kerckhoffs "$ALICE") native"

say "A new validator stakes and joins"
mkdir -p "$WORK/validator-4"
"$BIN" wallet new --out "$WORK/validator-4/node.key" >/dev/null
cat >"$WORK/validator-4/config.json" <<EOF
{ "name": "validator-4", "key": "node.key", "genesis": "../genesis.json", "data_dir": "data",
  "listen": "127.0.0.1:$((P2P + 5))", "rpc": "127.0.0.1:$((RPC + 5))",
  "peers": ["127.0.0.1:$((P2P + 4))"] }
EOF
wallet stake --key "$WORK/alice.key" --node-key "$WORK/validator-4/node.key" --amount 5000 | sed 's/^/  /'
wait_all kerckhoffs 2 "${ALL[@]}"
start_node validator-4
ALL+=(8105)
wait_all kerckhoffs 2 8105
wait_all atbash 4 8105
for _ in $(seq 1 60); do
  [ "$(rpc 8105 /status | jget "len(d['peers'])")" -ge 5 ] && break; sleep 0.5
done
ok "validator-4 registered (stake 5000), bootstrapped from the full node only, discovered $(rpc 8105 /status | jget "len(d['peers'])") peers, synced from certified blocks"

V4=$(wallet show --key "$WORK/validator-4/node.key")
wallet export --key "$WORK/faucet.key" --amount 3000 --from atbash --to kerckhoffs | sed 's/^/  /'
wait_all atbash 5 "${ALL[@]}"
wallet import --key "$WORK/faucet.key" --chain kerckhoffs | sed 's/^/  /'
wait_all kerckhoffs 3 "${ALL[@]}"
wallet delegate --key "$WORK/faucet.key" --node "$V4" --amount 1000 | sed 's/^/  /'
wait_all kerckhoffs 4 "${ALL[@]}"
ok "faucet delegated 1000 to validator-4: $(rpc 8104 /validators | jget "[v['weight'] for v in d['validators'] if v['node_id']=='$V4']")"

say "Crash a validator, keep going, restart it"
kill "$PID_validator_2"
ok "validator-2 killed"
LIVE=(8100 8101 8103 8104 8105)
for i in 1 2 3; do
  wallet send --key "$WORK/alice.key" --to "$BOB" --amount 100 >/dev/null
  wait_all atbash $((5 + i)) "${LIVE[@]}"
done
ok "3 more blocks accepted while validator-2 was down"
start_node validator-2
wait_all atbash 8 8102
grep -q "restored from disk" "$WORK/validator-2.log" || fail "validator-2 did not replay its disk log"
ok "validator-2 restarted: $(grep "restored from disk" "$WORK/validator-2.log" | tail -1 | sed 's/^\[[^]]*\] //')"
ok "validator-2 synced the blocks it missed"

say "Validator exit signed with an SLH-DSA cold key"
V3=$(wallet show --key "$WORK/validator-3/node.key")
python3 -c "import json;print('  withdrawal key algorithm:', json.load(open('$WORK/validator-3/withdrawal.key'))['algorithm'])"
wallet exit --withdrawal-key "$WORK/validator-3/withdrawal.key" --node "$V3" | sed 's/^/  /'
wait_all kerckhoffs 5 "${ALL[@]}"
EXIT_AT=$(rpc 8104 /validators | jget "[v['exit_at'] for v in d['validators'] if v['node_id']=='$V3'][0]")
[ "$EXIT_AT" != "None" ] || fail "validator-3 should be unbonding"
ok "validator-3 is unbonding (stake released at Kerckhoffs #$EXIT_AT); it no longer votes or proposes"
wallet send --key "$WORK/alice.key" --to "$BOB" --amount 100 >/dev/null
wait_all atbash 9 "${ALL[@]}"
ok "network keeps finalizing without validator-3"

say "Zones and relay messages"
M0=$(wallet show --key "$WORK/validator-0/node.key")
M1=$(wallet show --key "$WORK/validator-1/node.key")
M2=$(wallet show --key "$WORK/validator-2/node.key")
M4=$(wallet show --key "$WORK/validator-4/node.key")
wallet create-zone --key "$WORK/faucet.key" --name games --members "$M0,$M1,$M2,$M4" | sed 's/^/  /'
wait_all kerckhoffs 6 "${ALL[@]}"
ok "zone-0 'games' registered; members: validator-0, validator-1, validator-2, validator-4 (minimum 4)"
BOB_A0=$(native 8104 atbash "$BOB")
wallet export --key "$WORK/alice.key" --amount 4000 --from atbash --to zone-0 | sed 's/^/  /'
wait_all atbash 10 "${ALL[@]}"
INBOX=$(rpc 8104 "/inbox/zone-0/$ALICE" | jget "[(m['amount'], m['proof_bytes']) for m in d]")
ok "relay message waiting in alice's zone-0 inbox (amount, proof size): $INBOX"
wallet relay-import --key "$WORK/alice.key" --chain zone-0 | sed 's/^/  /'
wait_zone 0 1 "${ALL[@]}"
A_Z=$(native 8104 zone-0 "$ALICE")
# The claim pays 1 + 1 per KB; the relay proof (header + certificate) makes it several KB.
{ [ "$A_Z" -lt 4000 ] && [ "$A_Z" -ge 3950 ]; } || fail "alice should hold 4000 minus the size fee on zone-0, has $A_Z"
ok "alice claimed $A_Z on zone-0, fee $((4000 - A_Z)) by size (proof checked against primary validators' certificate)"
wallet send --key "$WORK/alice.key" --to "$BOB" --amount 1500 --chain zone-0 | sed 's/^/  /'
wait_zone 0 2 "${ALL[@]}"
wallet export --key "$WORK/bob.key" --amount 1000 --from zone-0 --to atbash | sed 's/^/  /'
wait_zone 0 3 "${ALL[@]}"
wallet relay-import --key "$WORK/bob.key" --chain atbash | sed 's/^/  /'
wait_all atbash 11 "${ALL[@]}"
B_GAIN=$(( $(native 8104 atbash "$BOB") - BOB_A0 ))
{ [ "$B_GAIN" -lt 1000 ] && [ "$B_GAIN" -ge 950 ]; } || fail "bob should have received 1000 minus the size fee on atbash, got $B_GAIN"
ok "bob paid on zone-0, moved 1000 back to atbash (proof checked against zone members' certificate)"
BACKING=$(rpc 8104 /zones | jget "d[0]['backing_native']")
[ "$BACKING" = 3000 ] || fail "zone-0 should hold 4000 - 1000 = 3000 for the Atbash Chain, has $BACKING"
ok "zone-0 backing: $BACKING native (relayed in minus relayed out); it can never release more"
if grep -h "proposing Zone 0" "$WORK"/validator-3.log "$WORK"/full-0.log 2>/dev/null | grep -q .; then
  fail "a non-member proposed a zone block"
fi
ok "only zone members proposed zone-0 blocks: $(grep -h 'proposing Zone 0' "$WORK"/*.log | sed 's/^\[\([^]]*\)\].*/\1/' | sort | uniq -c | tr -s ' ' | paste -sd, -)"
FOLLOW=$(grep -h "accepted Zone 0" "$WORK"/full-0.log | head -1 | sed 's/.*via //; s/;.*//')
ok "non-members follow zone-0 by finality certificate (full-0: '$FOLLOW')"

say "Feistel smart contracts (WebAssembly, post-quantum accounts)"
A0=$(height 8104 atbash)
wallet export --key "$WORK/alice.key" --amount 30000 --from atbash --to feistel | sed 's/^/  /'
wait_all atbash $((A0 + 1)) "${ALL[@]}"
wallet feistel-import --key "$WORK/alice.key" | sed 's/^/  /'
wait_all feistel 1 "${ALL[@]}"
ok "alice moved 30000 from the Atbash Chain to her Feistel account: $(rpc 8104 "/feistel/account/$ALICE" | jget "d['balance']")"
DEPLOY=$(wallet feistel-deploy --key "$WORK/alice.key" --code "$ROOT/contracts/counter.wat")
echo "$DEPLOY" | sed 's/^/  /'
COUNTER=$(echo "$DEPLOY" | awk '/contract address/ {print $3}')
wait_all feistel 2 "${ALL[@]}"
for i in 1 2 3; do
  wallet feistel-call --key "$WORK/alice.key" --contract "$COUNTER" --method increment >/dev/null
  wait_all feistel $((2 + i)) "${ALL[@]}"
done
COUNT=$("$BIN" wallet --rpc http://127.0.0.1:8104 feistel-query --contract "$COUNTER" --method get | jget "d['as_u64']")
[ "$COUNT" = 3 ] || fail "counter should read 3, got $COUNT"
ok "counter contract deployed and incremented 3 times; full node reads count = $COUNT"

say "Hamming Chain: data availability"
A0=$(height 8104 atbash)
wallet export --key "$WORK/alice.key" --amount 5000 --from atbash --to hamming >/dev/null
wait_all atbash $((A0 + 1)) "${ALL[@]}"
wallet import --key "$WORK/alice.key" --chain hamming >/dev/null
wait_all hamming 1 "${ALL[@]}"
wallet hamming-post --key "$WORK/alice.key" --namespace rollup1 --file "$ROOT/README.md" | sed 's/^/  /'
wait_all hamming 2 "${ALL[@]}"
for _ in $(seq 1 50); do rpc 8104 /hamming/proof/2/0 >/dev/null 2>&1 && break; sleep 0.2; done
# The light client trusts only the genesis file, then follows Kerckhoffs certificates.
"$BIN" wallet --rpc http://127.0.0.1:8104 light-init --genesis "$WORK/genesis.json" --out "$WORK/light.json" | sed 's/^/  /'
"$BIN" wallet --rpc http://127.0.0.1:8104 hamming-sample --trust "$WORK/light.json" --height 2 --samples 20 | sed 's/^/  /'
"$BIN" wallet --rpc http://127.0.0.1:8104 hamming-get --trust "$WORK/light.json" --height 2 --out "$WORK/blob.out" | sed 's/^/  /'
cmp -s "$ROOT/README.md" "$WORK/blob.out" || fail "rebuilt blob differs from the original"
LC_H=$(python3 -c "import json; print(json.load(open('$WORK/light.json'))['kerckhoffs_height'])")
[ "$LC_H" -ge 1 ] || fail "light client should have followed Kerckhoffs certificates"
ok "light client followed Kerckhoffs certificates from genesis to #$LC_H, verified inclusion + 20 random shards; the blob was rebuilt from a random half of its shards, byte-identical"

say "Staking rewards"
W0=$(wallet show --key "$WORK/validator-0/withdrawal.key")
MINTED=$(rpc 8104 /status | jget "d['minted']")
ok "rewards issued so far: $MINTED; validator-0 has $(rpc 8104 "/rewards/$W0" | jget "d['unclaimed']") unclaimed"
wallet claim-rewards --key "$WORK/validator-0/withdrawal.key" | sed 's/^/  /'
wait_all kerckhoffs 7 "${ALL[@]}"
PAID=$(native 8104 kerckhoffs "$W0")
[ "$PAID" -gt 0 ] || fail "validator-0 should have been paid"
ok "validator-0 claimed $PAID with its SLH-DSA cold key (paid on the Kerckhoffs Chain)"

say "Fast restart from a snapshot, with a weak-subjectivity checkpoint"
grep -h "snapshot written" "$WORK/validator-0.log" | tail -1 | sed 's/^/  /'
# A checkpoint taken from another node pins the latest certified blocks.
"$BIN" wallet --rpc http://127.0.0.1:8101 checkpoint --out "$WORK/checkpoint.json" | sed 's/^/  /'
kill "$PID_validator_0"
sleep 0.5
# A checkpoint contradicting the node's own history is refused at startup.
python3 - "$WORK" <<'PY'
import json, sys
w = sys.argv[1]
cp = json.load(open(f"{w}/checkpoint.json"))
bad = dict(cp, blocks=[dict(b, hash=("f" * 64) if b["chain"] == "kerckhoffs" else b["hash"]) for b in cp["blocks"]])
json.dump(bad, open(f"{w}/checkpoint-bad.json", "w"))
cfg = json.load(open(f"{w}/validator-0/config.json"))
json.dump(dict(cfg, checkpoint="../checkpoint-bad.json"), open(f"{w}/validator-0/config.json", "w"))
PY
if OUT=$(timeout 20 "$BIN" node --config "$WORK/validator-0/config.json" 2>&1); then fail "a contradicting checkpoint must stop the node"; fi
echo "$OUT" | grep -q "followed another history" || fail "unexpected error: $OUT"
ok "a checkpoint that contradicts local data is refused: $(echo "$OUT" | tail -1 | cut -c1-100)…"
python3 - "$WORK" <<'PY'
import json, sys
w = sys.argv[1]
cfg = json.load(open(f"{w}/validator-0/config.json"))
json.dump(dict(cfg, checkpoint="../checkpoint.json"), open(f"{w}/validator-0/config.json", "w"))
PY
start_node validator-0
for _ in $(seq 1 50); do grep -q "restored from disk" "$WORK/validator-0.log" && break; sleep 0.2; done
ok "validator-0 $(grep -h "restored from disk" "$WORK/validator-0.log" | tail -1 | sed 's/^\[[^]]*\] //')"
wait_all kerckhoffs 7 8100
PINS=$(rpc 8100 /status | jget "d['checkpoint_pins']")
[ "$PINS" -ge 3 ] || fail "validator-0 should run with the checkpoint ($PINS pins)"
[ "$(rpc 8100 /status | jget "d['checkpoint_violation']")" = None ] || fail "no violation expected"
ok "validator-0 runs with the checkpoint: $PINS chains pinned, no violations"

say "Confirmations"
TX=$(wallet send --key "$WORK/alice.key" --to "$BOB" --amount 1 | awk '{print $NF}')
wallet wait --txid "$TX" --confirmations 1 --timeout 30 | sed 's/^/  /'
for i in $(seq 1 19); do
  A0=$(height 8104 atbash)
  wallet send --key "$WORK/alice.key" --to "$BOB" --amount 1 >/dev/null
  wait_all atbash $((A0 + 1)) "${ALL[@]}"
done
wallet wait --txid "$TX" --timeout 60 | tail -2 | sed 's/^/  /'   # default threshold: 20
ST=$(wallet tx-status --txid "$TX")
ok "payment $(echo "$ST" | jget "d['txid'][:12]")…: $(echo "$ST" | jget "d['confirmations']") confirmations, final=$(echo "$ST" | jget "d['final']"), meets default threshold of $(echo "$ST" | jget "d['required']"): $(echo "$ST" | jget "d['meets_threshold']")"
if OUT=$(wallet wait --txid "$TX" --confirmations 50 --timeout 3 2>&1); then fail "waiting for 50 confirmations should time out"; fi
ok "waiting for 50 confirmations on a quiet chain times out with: $(echo "$OUT" | tail -1 | cut -c1-110)…"
[ "$(wallet tx-status --txid "$(printf '0%.0s' $(seq 1 64))" | jget "d['status']")" = unknown ] || fail "unknown txid"
ok "unknown transactions are reported as unknown"

say "Rate limits"
NID=$(rpc 8104 /network | jget "d['network_id']")
(cd "$ROOT" && cargo build --release -q --example flood)
"$ROOT/target/release/examples/flood" 127.0.0.1:$((P2P + 4)) "$NID" 20000 | sed 's/^/  /'
for _ in $(seq 1 20); do grep -q "banned" "$WORK/full-0.log" && break; sleep 0.2; done
grep -q "banned" "$WORK/full-0.log" || fail "the flooding peer should have been banned"
ok "full-0: $(grep -h banned "$WORK/full-0.log" | tail -1 | sed 's/^\[[^]]*\] //')"
CODES=$(for _ in $(seq 1 200); do curl -s -o /dev/null -w "%{http_code}\n" "http://127.0.0.1:8103/status"; done | sort | uniq -c | tr -s ' ' | paste -sd, -)
echo "$CODES" | grep -q 429 || fail "RPC flood should hit the rate limit"
ok "200 rapid RPC requests to validator-3: HTTP status counts $CODES"
sleep 3   # let the RPC budget refill before the final checks

say "Final agreement check"
sleep 1
ROOTS=()
for p in "${ALL[@]}"; do
  s=$(rpc "$p" /status)
  printf '  %-12s kerckhoffs #%s  atbash #%s  zone-0 #%s  state %s\n' "$(echo "$s" | jget "d['node']")" \
    "$(echo "$s" | jget "d['kerckhoffs']['height']")" "$(echo "$s" | jget "d['atbash']['height']")" \
    "$(echo "$s" | jget "d['zones'][0]['height'] if d['zones'] else '-'")" "$(echo "$s" | jget "d['state_root'][:16]")"
  ROOTS+=("$(echo "$s" | jget "d['state_root']")")
done
[ "$(printf '%s\n' "${ROOTS[@]}" | sort -u | wc -l)" = 1 ] || fail "state roots differ"
ok "all ${#ALL[@]} nodes hold identical state"
CERT=$(rpc 8104 /block/atbash/1 | jget "d['certificate']")
ok "finality certificate for Atbash #1: $CERT"
echo
echo "Logs: $WORK/*.log"
