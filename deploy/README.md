# Running PhantomX Security Services on a separate host

This runbook prepares a **dedicated security host** (VPS B) that runs the three
PhantomX companion services, while the PhantomX node and `poi-pool` stay on a
different host (VPS A). The services are not consensus dependencies: the node
keeps producing and validating blocks if this host is down. The commands below
use WireGuard as the example private overlay; the same mTLS configuration works
over ZeroTier when services bind to their ZeroTier address and firewall rules
allow only the intended overlay peers.

> **Current integration status — read before deploying**
>
> | Service | Wired today? | Effect when running |
> |---|---|---|
> | `policy-authority` | Yes, `poi-pool` fetches and verifies the signed policy at startup and checks validity at admission when `security_services.require_policy_authority=true`. | Operator, wallet, and endpoint-prefix registration caps are enforced. Core-verified signed identities are bound to workers and rechecked for capacity changes and shares. |
> | `stake-verifier` | Client helper exists in `poi-pool` (`verifyStake`), but no pool flow calls it yet. Core has its own `anti_sybil.stake_verifier_mode` record check and does **not** call HTTP services. | No production stake eligibility until a real backend exists; default backend returns `BLOCKED_BY_EXTERNAL_DEPENDENCY`. |
> | `audit-sink` | Client helper exists in `poi-pool` (`appendAudit`), but no pool flow calls it yet. | Accepts and hash-chains events, but nothing is delivered yet. Useful only after the producer is wired. |
>
> Policy caps and the Core-verified identity handoff are implemented, but the
> overall external-services integration remains **partial**. Stake verification
> and external audit delivery are not active until their producers and
> authoritative backend are implemented and tested.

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
- Services bind only to the configured private-overlay address. Do not publish
  8787–8789 on the public interface.
- All three Rust services support native HTTPS with required client-certificate
  verification. A non-loopback bind refuses to start without a server
  certificate, private key, and client CA. Overlay isolation and host firewall
  rules remain additional controls.
- Provision certificates through the organization’s CA or an approved
  `step-ca`/OpenSSL process. `pki-tools issue-cert` is still a placeholder.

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

## 4. Provision mTLS and start the services

Obtain separate server certificates for each service with `10.66.0.10` in the
IP subject alternative name, plus a `poi-pool` client certificate. The client
certificate must chain to the CA configured as `SECURITY_TLS_CLIENT_CA_FILE`
on VPS B; server certificates must chain to the CA configured in the pool.
Install private keys readable only by the corresponding service account and
the pool service account, respectively. Do not place private keys in the
repository or environment variables.

The service env examples set `SECURITY_TLS_CERT_FILE`,
`SECURITY_TLS_KEY_FILE`, and `SECURITY_TLS_CLIENT_CA_FILE`. All three are
required together. Setting only part of the mTLS configuration is a startup
error. Loopback-only developer instances may omit all three and use HTTP.

The units wait for `wg-quick@wg0.service`, run as `phantomx-sec`, and write only
under `/var/lib/phantomx-security/`.

```bash
sudo systemctl enable --now phantomx-audit-sink phantomx-policy-authority phantomx-stake-verifier
sudo systemctl status phantomx-audit-sink phantomx-policy-authority phantomx-stake-verifier --no-pager
```

Health checks from VPS A (over the private overlay and mTLS; WireGuard example):

```bash
TLS_ARGS=(--cacert /etc/poi-pool/security-services/server-ca.crt \
  --cert /etc/poi-pool/security-services/poi-pool-client.crt \
  --key /etc/poi-pool/security-services/poi-pool-client.key)
curl -fsS "${TLS_ARGS[@]}" https://10.66.0.10:8787/healthz   # audit-sink
curl -fsS "${TLS_ARGS[@]}" https://10.66.0.10:8788/healthz   # policy-authority
curl -fsS "${TLS_ARGS[@]}" https://10.66.0.10:8789/healthz   # stake-verifier (authoritative=false by design)
```

Expected health payloads are JSON envelopes with `"status":"ok"`.

#### 4.1 Validate the wire contract before exposing anything

`scripts/smoke-loopback.sh` starts its own instances on `127.0.0.1:18787–18789`
(so it does not touch the systemd units bound to the private overlay address) and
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

This validates the local HTTP developer mode. It does **not** make the stake
backend authoritative, validate production certificates, or wire audit
producers; see section 8.

#### 4.2 Validate cross-host mTLS over a private overlay

From the pool host, check the deployed service address using the CA and
client credentials provisioned for `poi-pool`. Do not use `-k` or disable
certificate verification:

```bash
SECURITY_OVERLAY_IP="<security-host-overlay-ip>"
CA_FILE="/etc/poi-pool/security-services/server-ca.crt"
CLIENT_CERT="/etc/poi-pool/security-services/poi-pool-client.crt"
CLIENT_KEY="/etc/poi-pool/security-services/poi-pool-client.key"
TLS_ARGS=(--noproxy '*' --cacert "$CA_FILE" --cert "$CLIENT_CERT" --key "$CLIENT_KEY")

for port in 8787 8788 8789; do
  curl -fsS "${TLS_ARGS[@]}" "https://${SECURITY_OVERLAY_IP}:${port}/healthz"
done
```

If the optional Nginx mTLS test proxies are configured, also check ports
`9443–9445`. After confirming the authenticated request works, verify that a
client without its certificate is rejected:

```bash
if curl --noproxy '*' --cacert "$CA_FILE" --connect-timeout 4 --max-time 8 \
  -fsS "https://${SECURITY_OVERLAY_IP}:8788/healthz"; then
  echo "ERROR: policy-authority accepted a client without a certificate" >&2
  exit 1
else
  echo "mTLS correctly rejected a client without a certificate"
fi
```

**Deployment validation snapshot (2026-12-02):** all three native ZeroTier
endpoints and the configured `9443–9445` proxies returned HTTP 200 with strict
CA verification and the issued pool client certificate; the native
policy-authority rejected a client without a certificate. The actual
`poi-pool` client fetched and verified signed policy `anti-sybil-main` v1 over
the native mTLS endpoint. This confirms the current cross-host transport and
policy-client path only; it does not certify CA lifecycle, public-network
exposure, audit delivery, or authoritative stake verification.

## 5. Publish the initial anti-sybil policy

`policy-authority` requires an `Authorization: Bearer <token>` header for
`POST /v1/policy/publish`. The token is read from
`POLICY_PUBLISH_TOKEN_FILE`; it must contain at least 32 ASCII bytes and is
never logged. Provision it as a service-readable file with mode `0400`, keep
the token in an operator secret manager, and never expose the publish route to
workers.

The loopback example uses a temporary random publish token. For a deployed
service, create a unique token and place it in the configured file without
printing it to the terminal:

```bash
sudo sh -c 'umask 077; openssl rand -hex 32 > /etc/phantomx-security/policy-publish.token'
sudo chown phantomx-sec:phantomx-sec /etc/phantomx-security/policy-publish.token
sudo chmod 0400 /etc/phantomx-security/policy-publish.token
```

Provide the corresponding token to authorized policy operators through the
secret manager. Do not copy it into this repository, service logs, or worker
configuration.

For production, configure the policy signer to use the provisioned PKCS#11
token in `/etc/phantomx-security/policy-authority.env`:

```ini
POLICY_SIGNING_PROVIDER=pkcs11
POLICY_PKCS11_MODULE=/path/to/vendor-pkcs11-module.so
POLICY_PKCS11_SLOT_INDEX=0
POLICY_PKCS11_PIN_FILE=/etc/phantomx-security/policy-hsm.pin
POLICY_PKCS11_KEY_LABEL=anti-sybil-policy-signing
POLICY_PUBLISH_TOKEN_FILE=/etc/phantomx-security/policy-publish.token
```

The service checks the token key at startup, signs a self-test challenge, and
verifies the result before becoming available. Keep the PIN out of the
environment file; make the PIN file readable only by the service account.
`POLICY_KEY_PATH` is used only by the software-file provider. PKCS#11 mode
fails closed if the module, slot, key, PIN, or Ed25519 signing operation is
unavailable. The implementation was exercised against SoftHSM; this is not
evidence that a production HSM has been provisioned or validated.

1. Read the service public key (this is what `poi-pool` trusts):

```bash
curl --cacert /etc/poi-pool/security-services/server-ca.crt \
  --cert /etc/poi-pool/security-services/admin-client.crt \
  --key /etc/poi-pool/security-services/admin-client.key \
  -fsS https://10.66.0.10:8788/v1/policy/pubkey
# {"status":"ok","data":{"algorithm":"ed25519","public_key_hex":"..."},"error":null}
```

2. Publish a monotonic policy version. The operator client certificate must be
   issued by the CA trusted by `policy-authority`:

```bash
NOW="$(date +%s)"
curl --cacert /etc/poi-pool/security-services/server-ca.crt \
  --cert /etc/poi-pool/security-services/admin-client.crt \
  --key /etc/poi-pool/security-services/admin-client.key \
  -fsS -X POST https://10.66.0.10:8788/v1/policy/publish \
  -H "Authorization: Bearer ${POLICY_PUBLISH_TOKEN}" \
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
Back up `policy-state.json` and the selected signing key according to its
provider. Losing the software key or HSM token invalidates the trusted pubkey
configured on the pool.

## 6. Wire the node/pool host

On VPS A, use the sample in the PhantomX repository:
`deploy/security/pool.security.yaml.example`. Minimum steps:

1. Put the `security_services:` block into the active `poi-pool` config
   (for example `config/integration.yaml` or the production pool config).
2. Set `policy_authority_url: "https://10.66.0.10:8788"` and
   `policy_trusted_pubkey_hex` from step 5.1.
3. Configure `security_services.require_mtls: true` and the CA, client
   certificate, and client private-key paths shown in
   `deploy/security/pool.security.yaml.example`.
4. Keep `require_policy_authority: true` only after a policy is published;
   otherwise pool startup fails closed by design.
5. Restart the pool and confirm startup logs show the policy fetch/verify path.
6. Leave `require_stake_verifier` and `require_audit_sink` **false** until those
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
- **Key rotation:** stop the unit, rotate the software key or HSM key deliberately,
  restart, then update `policy_trusted_pubkey_hex` on the pool. Treat this as a
  coordinated change, not a hot reload.
- **Rollback:** keep the previous binaries and `/var/lib` snapshot. A policy
  version rollback is rejected by design; restore both state and key together.

## 8. Known limitations (do not skip)

- The Rust services enforce TLS client certificates on non-loopback binds, but
  certificate issuance, rotation, revocation, and production CA operations are
  external deployment responsibilities. Network isolation remains mandatory.
- mTLS authenticates the client certificate chain but does not implement
  per-role authorization. The policy publish bearer token remains required.
- `phantomx-pki-tools issue-cert` is a placeholder. Use an approved CA,
  `openssl`, or `step-ca` for certificate provisioning.
- `stake-verifier` has no authoritative backend; default is fail-closed.
  `static-records` is explicitly non-authoritative and test-only.
- `policy-authority` publish route requires a bearer token. Restrict its network
  access to admin-only paths/tunnel peers and rotate the token operationally.
- Signed policy validity and its configured registration caps are enforced by
  `poi-pool`; remote signed identities are verified by Core and bound to
  workers. `audit-sink`/`stake-verifier` producers are not wired yet.
