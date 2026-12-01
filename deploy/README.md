# Running PhantomX Security Services on a separate host

This runbook prepares a **dedicated security host** (VPS B) that runs the three
PhantomX companion services, while the PhantomX node and `poi-pool` stay on a
different host (VPS A). The services are not consensus dependencies: the node
keeps producing and validating blocks if this host is down.

> **Current integration status — read before deploying**
>
> | Service | Wired today? | Effect when running |
> |---|---|---|
> | `policy-authority` | Yes, `poi-pool` fetches and verifies the signed policy at startup when `security_services.require_policy_authority=true`. | Fail-closed startup if the service or signature is unavailable. The policy is stored on the pool config but **not yet enforced** by admission logic. |
> | `stake-verifier` | Client helper exists in `poi-pool` (`verifyStake`), but no pool flow calls it yet. Core has its own `anti_sybil.stake_verifier_mode` record check and does **not** call HTTP services. | No production stake eligibility until a real backend exists; default backend returns `BLOCKED_BY_EXTERNAL_DEPENDENCY`. |
> | `audit-sink` | Client helper exists in `poi-pool` (`appendAudit`), but no pool flow calls it yet. | Accepts and hash-chains events, but nothing is delivered yet. Useful only after the producer is wired. |
>
> Deploy it now as **readiness infrastructure** with a clear change window for
> wiring enforcement later. Do not represent it as active protection yet.

## 1. Topology

```
        admin workstation
          │ SSH (publish policy, collect keys)
          ▼
┌──────────────────────────────┐        WireGuard 10.66.0.0/24        ┌──────────────────────────────┐
│ VPS A: phantomxd + poi-pool  │◄────────────────────────────────────►│ VPS B: phantomx-security-*   │
│ wg0: 10.66.0.11              │                                      │ wg0: 10.66.0.10              │
│ public: RPC/P2P/stratum only │                                      │ public: only UDP 51820       │
└──────────────────────────────┘                                      └──────────────────────────────┘
```

- `phantomxd` never calls these services. Only `poi-pool` has a client.
- Services bind to the WireGuard address only. Do not publish 8787–8789 on the
  public interface.
- The Rust services do **not** implement TLS or request authentication yet.
  Until that lands, the WireGuard tunnel plus firewall is the trust boundary.
  `pki-tools issue-cert` is still a placeholder, so do not advertise mTLS.

## 2. Build and stage

On a build machine (or directly on VPS B if it has a Rust toolchain):

```bash
git clone https://github.com/PhantomX-Labs/phantomx-security-services.git
cd phantomx-security-services
cargo build --release --workspace
cargo test --workspace
```

Install on VPS B as root:

```bash
sudo useradd --system --home /var/lib/phantomx-security --shell /usr/sbin/nologin phantomx-sec
sudo install -d -m 0755 /opt/phantomx-security/bin
sudo install -d -m 0750 -o phantomx-sec -g phantomx-sec /var/lib/phantomx-security
sudo install -d -m 0750 -o phantomx-sec -g phantomx-sec /etc/phantomx-security
sudo install -m 0755 target/release/phantomx-audit-sink \
  target/release/phantomx-policy-authority \
  target/release/phantomx-stake-verifier \
  target/release/phantomx-pki-tools \
  /opt/phantomx-security/bin/
```

Copy `deploy/systemd/*.service` to `/etc/systemd/system/`, and the env examples
to `/etc/phantomx-security/<service>.env` (remove the `.example` suffix):

```bash
sudo install -m 0644 deploy/systemd/phantomx-*.service /etc/systemd/system/
sudo install -m 0600 deploy/env/audit-sink.env.example /etc/phantomx-security/audit-sink.env
sudo install -m 0600 deploy/env/policy-authority.env.example /etc/phantomx-security/policy-authority.env
sudo install -m 0600 deploy/env/stake-verifier.env.example /etc/phantomx-security/stake-verifier.env
sudo systemctl daemon-reload
```

## 3. WireGuard between VPS A and VPS B

Install WireGuard on both hosts and generate one keypair per host:

```bash
sudo apt-get update && sudo apt-get install -y wireguard
umask 077
wg genkey | tee private.key | wg pubkey > public.key
```

Fill `deploy/wireguard/wg0-security.conf.example` on VPS B and
`deploy/wireguard/wg0-node.conf.example` on VPS A. Install as
`/etc/wireguard/wg0.conf` (mode 0600) and enable on both:

```bash
sudo systemctl enable --now wg-quick@wg0
sudo wg show
```

The systemd units use `wg-quick@wg0.service` in `Requires=`/`After=`. If you
name the tunnel differently, update those two directives in all three units.

Firewall on VPS B (UFW example):

```bash
sudo ufw default deny incoming
sudo ufw allow from <VPS_A_PUBLIC_IP> to any port 51820 proto udp
sudo ufw allow in on wg0 to 10.66.0.10 port 8787 proto tcp
sudo ufw allow in on wg0 to 10.66.0.10 port 8788 proto tcp
sudo ufw allow in on wg0 to 10.66.0.10 port 8789 proto tcp
sudo ufw enable
```

Do **not** add public rules for 8787–8789. Only the node/pool host should reach
them, and only over `wg0`.

## 4. Start the services

The units wait for `wg-quick@wg0.service`, run as `phantomx-sec`, and write only
under `/var/lib/phantomx-security/`.

```bash
sudo systemctl enable --now phantomx-audit-sink phantomx-policy-authority phantomx-stake-verifier
sudo systemctl status phantomx-audit-sink phantomx-policy-authority phantomx-stake-verifier --no-pager
```

Health checks from VPS A (over WireGuard):

```bash
curl -fsS http://10.66.0.10:8787/healthz   # audit-sink
curl -fsS http://10.66.0.10:8788/healthz   # policy-authority
curl -fsS http://10.66.0.10:8789/healthz   # stake-verifier (authoritative=false by design)
```

Expected health payloads are JSON envelopes with `"status":"ok"`.

### 4.1 Validate the wire contract before exposing anything

`scripts/smoke-loopback.sh` starts its own instances on `127.0.0.1:18787–18789`
(so it does not touch the systemd units bound to the WireGuard address) and
checks the real contract: health, signed policy publish/fetch/verify, rollback
and identity guards, fail-closed stake verification, and the audit hash chain.

```bash
cd phantomx-security-services
BIN_DIR=target/release bash scripts/smoke-loopback.sh
# On an installed host:
# BIN_DIR=/opt/phantomx-security/bin CARGO_BUILD=0 bash scripts/smoke-loopback.sh
```

Expected final line: `SECURITY_SERVICES_SMOKE_SCRIPT_OK`. If a `poi-pool`
checkout is available next to this repo (or `POOL_SRC=/path/to/poi-pool` is
set), the script also exercises the real pool client and prints
`POOL_CLIENT_CONTRACT_OK`.

This validates the services in isolation. It does **not** make the stake
backend authoritative, enable TLS, or wire audit producers; see section 8.

## 5. Publish the initial anti-sybil policy

`policy-authority` signs whatever valid policy is posted to
`/v1/policy/publish`; there is **no authentication on that route yet**. Publish
from the security host itself (or an admin-only tunnel peer), never expose the
publish route to workers.

1. Read the service public key (this is what `poi-pool` trusts):

```bash
curl -fsS http://10.66.0.10:8788/v1/policy/pubkey
# {"status":"ok","data":{"algorithm":"ed25519","public_key_hex":"..."},"error":null}
```

2. Publish a monotonic policy version:

```bash
NOW="$(date +%s)"
curl -fsS -X POST http://10.66.0.10:8788/v1/policy/publish \
  -H 'content-type: application/json' \
  -d "{
    \"policy_id\": \"anti-sybil-main\",
    \"version\": 1,
    \"issued_at\": ${NOW},
    \"expires_at\": $((NOW + 86400)),
    \"issuer\": \"phantomx-operator\",
    \"revoked\": false,
    \"anti_sybil\": {
      \"require_verified_identity_remote\": true,
      \"require_full_signed_identity_remote\": true,
      \"max_nodes_per_operator\": 5,
      \"max_nodes_per_wallet\": 1,
      \"max_nodes_per_endpoint_prefix\": 2
    }
  }"
```

Versions must increase; the service rejects rollback and `policy_id` changes.
Back up `policy-signing.key` and `policy-state.json` together — losing the key
invalidates the trusted pubkey configured on the pool.

## 6. Wire the node/pool host

On VPS A, use the sample in the PhantomX repository:
`deploy/security/pool.security.yaml.example`. Minimum steps:

1. Put the `security_services:` block into the active `poi-pool` config
   (for example `config/integration.yaml` or the production pool config).
2. Set `policy_authority_url: "http://10.66.0.10:8788"` and
   `policy_trusted_pubkey_hex` from step 5.1.
3. Keep `require_policy_authority: true` only after a policy is published;
   otherwise pool startup fails closed by design.
4. Restart the pool and confirm startup logs show the policy fetch/verify path.
5. Leave `require_stake_verifier` and `require_audit_sink` **false** until those
   producers are actually wired and tested.

## 7. Operations

- **Backups (VPS B):** `/var/lib/phantomx-security/` (audit log + state, policy
  state + signing key, stake records). Encrypt backups; the policy key is
  sensitive.
- **Audit durability:** `audit-log.jsonl` + `audit-state.json` are appended and
  atomically updated, but this is local disk, not WORM/SIEM. Ship copies to
  immutable storage before claiming production audit guarantees.
- **Health monitoring:** poll `/healthz` over `wg0`; alert if the tunnel or any
  unit is down. Node consensus must continue independently.
- **Upgrades:** build, stop one unit, replace its binary, start, verify
  `/healthz`, then move to the next unit. Never replace all binaries at once.
- **Key rotation:** `policy-authority` loads `policy-signing.key` at startup.
  Rotate by stopping the unit, replacing the key and state deliberately,
  restarting, then updating `policy_trusted_pubkey_hex` on the pool. Treat this
  as a coordinated change, not a hot reload.
- **Rollback:** keep the previous binaries and `/var/lib` snapshot. A policy
  version rollback is rejected by design; restore both state and key together.

## 8. Known limitations (do not skip)

- No TLS, no request authentication, no RBAC in the Rust services yet. Network
  isolation is mandatory; do not expose them to the internet.
- `phantomx-pki-tools issue-cert` is a placeholder. Use `openssl`/`step-ca` if
  you need certificates today.
- `stake-verifier` has no authoritative backend; default is fail-closed.
  `static-records` is explicitly non-authoritative and test-only.
- `policy-authority` publish route is unauthenticated and signs posted content.
  Restrict it to an admin-only path/tunnel peer.
- The signed policy is fetched/verified by `poi-pool` but not yet enforced by
  admission logic; `audit-sink`/`stake-verifier` producers are not wired yet.
