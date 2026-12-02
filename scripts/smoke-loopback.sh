#!/usr/bin/env bash
# Start the three PhantomX security services on loopback and validate their real
# wire contract (health, signed policy, fail-closed stake, audit hash chain).
#
# This is a self-contained readiness check for the security host. It does not
# require PhantomX or poi-pool. Set POOL_SRC=/path/to/poi-pool to additionally
# run the real pool client against the same processes.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${BIN_DIR:-$ROOT/target/debug}"
CARGO_BUILD="${CARGO_BUILD:-1}"

AUDIT_PORT="${AUDIT_PORT:-18787}"
POLICY_PORT="${POLICY_PORT:-18788}"
STAKE_PORT="${STAKE_PORT:-18789}"
AUDIT_LISTEN="127.0.0.1:${AUDIT_PORT}"
POLICY_LISTEN="127.0.0.1:${POLICY_PORT}"
STAKE_LISTEN="127.0.0.1:${STAKE_PORT}"

if [[ -z "${POOL_SRC:-}" && -f "$ROOT/../poi-pool/lib/security-services.js" ]]; then
  POOL_SRC="$ROOT/../poi-pool"
fi

need_bins=(phantomx-audit-sink phantomx-policy-authority phantomx-stake-verifier)
missing=0
for bin in "${need_bins[@]}"; do
  [[ -x "$BIN_DIR/$bin" ]] || missing=1
done
if [[ "$CARGO_BUILD" == "1" ]]; then
  # Always rebuild (incrementally) so the smoke never runs stale binaries
  # against changed sources.
  echo "Building security services (cargo build --workspace)..."
  (cd "$ROOT" && cargo build --workspace)
elif [[ "$missing" == "1" ]]; then
  echo "Missing security service binaries in $BIN_DIR (CARGO_BUILD=0)" >&2
  exit 1
fi
for bin in "${need_bins[@]}"; do
  [[ -x "$BIN_DIR/$bin" ]] || { echo "Missing $BIN_DIR/$bin after build" >&2; exit 1; }
done
command -v node >/dev/null || { echo "node is required for the contract smoke" >&2; exit 1; }
command -v curl >/dev/null || { echo "curl is required to wait for health" >&2; exit 1; }
command -v openssl >/dev/null || { echo "openssl is required to create a temporary smoke token" >&2; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/phantomx-security-smoke.XXXXXX")"
mkdir -p "$WORK/audit" "$WORK/policy" "$WORK/stake"
PUBLISH_TOKEN="$(openssl rand -hex 32)"
printf '%s\n' "$PUBLISH_TOKEN" >"$WORK/policy/publish-token"
chmod 600 "$WORK/policy/publish-token"
pids=()

cleanup() {
  for pid in "${pids[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in "${pids[@]:-}"; do
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

start_service() {
  local name="$1"; shift
  "$@" >"$WORK/$name.log" 2>&1 &
  pids+=("$!")
}

wait_health() {
  local name="$1" base="$2" i
  for i in $(seq 1 100); do
    if curl -fsS "$base/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "Timed out waiting for $name; log follows:" >&2
  cat "$WORK/$name.log" >&2 || true
  return 1
}

start_service audit-sink "$BIN_DIR/phantomx-audit-sink" \
  --listen "$AUDIT_LISTEN" \
  --log-path "$WORK/audit/audit-log.jsonl" \
  --state-path "$WORK/audit/audit-state.json"
start_service policy-authority env POLICY_PUBLISH_TOKEN_FILE="$WORK/policy/publish-token" \
  "$BIN_DIR/phantomx-policy-authority" \
  --listen "$POLICY_LISTEN" \
  --state-path "$WORK/policy/policy-state.json" \
  --key-path "$WORK/policy/policy-signing.key"
start_service stake-verifier "$BIN_DIR/phantomx-stake-verifier" \
  --listen "$STAKE_LISTEN" \
  --backend unconfigured

wait_health audit-sink "http://$AUDIT_LISTEN"
wait_health policy-authority "http://$POLICY_LISTEN"
wait_health stake-verifier "http://$STAKE_LISTEN"

AUDIT_LISTEN="http://$AUDIT_LISTEN" \
POLICY_LISTEN="http://$POLICY_LISTEN" \
STAKE_LISTEN="http://$STAKE_LISTEN" \
POLICY_PUBLISH_TOKEN="$PUBLISH_TOKEN" \
POOL_SRC="${POOL_SRC:-}" \
node "$ROOT/scripts/smoke-loopback.js"

echo "SECURITY_SERVICES_SMOKE_SCRIPT_OK"
