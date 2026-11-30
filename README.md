# PhantomX Security Services (Rust)

Repository-side external companion services for PhantomX security closure. These services are **not** consensus dependencies and must never be wired into block production, block validation, transaction validation, mempool, or P2P synchronization.

## Status

These components are implemented as standalone Rust services/tools with explicit interfaces. They are **PARTIAL/BLOCKED** until connected to real external infrastructure and PhantomX integration endpoints.

| Component | Purpose | External dependency |
|---|---|---|
| `audit-sink` | Append-only external audit receiver with hash-chain verification, ACK, idempotency, durable spool format | Durable external storage/WORM/SIEM deployment, TLS/mTLS deployment, PhantomX delivery client integration |
| `policy-authority` | Signed POI/anti-sybil policy authority, versioning, revocation, distribution endpoint | Trusted signing key custody, node distribution/integration, revocation process |
| `stake-verifier` | Authoritative stake verification adapter/service interface; fails closed without real verifier backend | On-chain/escrow/indexer/contract data source, chain finality/reorg source |
| `pki-tools` | CA/cert issuance, rotation, revocation helper for admin/service mTLS | Secure key storage, operational CA process, RPC transport mTLS integration in PhantomX |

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

## Crates

- `common`: shared types, canonical hashing, signed envelopes, audit events.
- `audit-sink`: HTTP append-only audit receiver.
- `policy-authority`: signed policy creation and distribution.
- `stake-verifier`: stake verification API and backend adapter trait.
- `pki-tools`: CLI for CA/cert lifecycle.
