# PhantomX Security Services (Rust)

Repository-side external companion services for PhantomX security closure. These services are **not** consensus dependencies and must never be wired into block production, block validation, transaction validation, mempool, or P2P synchronization.

## Status

These components are implemented as standalone Rust services/tools with explicit interfaces. They are **PARTIAL/BLOCKED** until connected to real external infrastructure and PhantomX integration endpoints.

| Component | Purpose | External dependency |
|---|---|---|
| `audit-sink` | Append-only external audit receiver with hash-chain verification, fsync/recovery, duplicate-last-event idempotent ACK | WORM/external immutable storage, PhantomX Core delivery client integration, producer authz/rate limits |
| `policy-authority` | Signed POI/anti-sybil policy authority, versioning, revocation, distribution endpoint; `poi-pool` verifies validity and enforces registration caps; software and PKCS#11 Ed25519 signing backends; bearer-protected publishing | Provisioned HSM/token and protected PIN delivery, publish-token provisioning/rotation, Core-verifiable remote identity proof flow, durable anti-replay/revocation propagation |
| `stake-verifier` | Authoritative stake verification adapter/service interface; fails closed without real verifier backend | On-chain/escrow/indexer/contract data source, chain finality/reorg source |
| `pki-tools` | CA/cert issuance, rotation, revocation helper for admin/service mTLS | Secure key storage, operational CA process, RPC transport mTLS integration in PhantomX |

Native HTTPS/mTLS is implemented for all three services and the `poi-pool`
client. Cross-host ZeroTier handshakes for all three services, rejection of a
client without a certificate, and a real `poi-pool` signed-policy fetch were
validated on 2026-12-02. This does not validate production CA custody,
certificate rotation/revocation, WORM audit storage, Core audit delivery, or an
authoritative stake backend.

## Build

```bash
cargo build --workspace
cargo test --workspace
```

## Safety rules

- No fake on-chain verification. Stake verifier returns `BLOCKED`/`UNVERIFIABLE` when authoritative backend is not configured.
- No consensus dependency. Services are for admission/PoI/payout/admin security flows.
- Fail closed for security-sensitive operations when required verification is unavailable.
- Do not log secrets, private keys, or raw tokens.
- The policy authority supports a PKCS#11 Ed25519 key without exporting private key material; hardware provisioning and PIN-file permissions remain operator responsibilities.

## Crates

- `common`: shared types, canonical hashing, signed envelopes, audit events.
- `audit-sink`: HTTP append-only audit receiver.
- `policy-authority`: signed policy creation and distribution.
- `stake-verifier`: stake verification API and backend adapter trait.
- `pki-tools`: CLI for CA/cert lifecycle.
