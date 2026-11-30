# PhantomX Integration Notes

## 1. External Audit Sink (`crates/audit-sink`)

- **Purpose**: receive append-only, hash-chained audit events from PhantomX or poi-pool.
- **Endpoint**: `POST /v1/audit/append`
- **Validation**: sequence monotonic, prev_hash matches sink state, event_hash matches canonical material.
- **Durability**: appends JSONL and updates state file atomically.
- **Blocked/remaining**: PhantomX delivery client/spool, mTLS/TLS deployment, WORM/external immutable storage, backpressure/retry policy on producer side, authn/authz.

## 2. Signed Policy Authority (`crates/policy-authority`)

- **Purpose**: publish signed anti-sybil/POI policy documents with monotonic version.
- **Endpoints**: `GET /v1/policy/latest`, `GET /v1/policy/pubkey`, `POST /v1/policy/publish`.
- **Validation**: monotonic version, policy_id consistency, expiry > issued_at, ed25519 signature.
- **Blocked/remaining**: trusted key custody/HSM, admin auth for publish, PhantomX policy verifier/sync, revocation distribution, last-known-good durable policy in PhantomX, anti-replay/rollback enforcement in node.

## 3. Stake Verifier (`crates/stake-verifier`)

- **Purpose**: authoritative stake verification interface.
- **Endpoint**: `POST /v1/stake/verify`.
- **Safety**: default `unconfigured` returns `BLOCKED_BY_EXTERNAL_DEPENDENCY`. `static-records` is explicitly **NON-AUTHORITATIVE** and returns `UNVERIFIABLE` for matching records; never use for production eligibility.
- **Blocked/remaining**: real on-chain/escrow/indexer backend, tx inclusion/canonical/finality/lock/withdrawal/slashing/reorg checks, PhantomX integration, revalidation on chain events.

## 4. PKI Tools (`crates/pki-tools`)

- **Purpose**: generate local CA and issue server/client certs for mTLS.
- **Commands**: `init-ca`, `issue-cert`.
- **Blocked/remaining**: secure CA key storage, rotation/revocation workflow, PhantomX RPC transport mTLS integration, cert identity binding to RBAC roles, deployment automation.

## Consensus Safety

None of these services may be called from block production, block validation, tx validation, mempool, or P2P sync. PhantomX must fail closed for security-sensitive admission/PoI/payout operations when required verifiers are unavailable, while consensus continues.
