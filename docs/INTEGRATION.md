# PhantomX Integration Notes

## 1. External Audit Sink (`crates/audit-sink`)

- **Purpose**: receive append-only, hash-chained audit events from PhantomX or poi-pool.
- **Endpoint**: `POST /v1/audit/append`
- **Validation**: sequence monotonic, prev_hash matches sink state, event_hash matches canonical material.
- **Durability**: appends JSONL with `fsync` and updates state file with temp-write/fsync/rename; on startup it recovers acknowledged log records missing from state and truncates an incomplete trailing write. Corrupt state/log fails closed.
- **Idempotency**: an exact retry of the last accepted event is acknowledged as a duplicate; a conflicting event with the same sequence is rejected as `BAD_SEQ`.
- **Producer spool**: `poi-pool` now has a durable local audit spool/producer (`lib/security-audit.js`) that fsyncs events before acknowledging security-sensitive admission actions, retries delivery, and can fail closed when `require_audit_sink=true`.
- **Blocked/remaining**: PhantomX Core delivery client/spool over the deployed mTLS transport, WORM/external immutable storage, backpressure/rate limits/authn/authz beyond mTLS, and end-to-end production sink operations.

## 2. Signed Policy Authority (`crates/policy-authority`)

- **Purpose**: publish signed anti-sybil/POI policy documents with monotonic version.
- **Endpoints**: `GET /v1/policy/latest`, `GET /v1/policy/pubkey`, `POST /v1/policy/publish`.
- **Validation**: monotonic version, policy_id consistency, expiry > issued_at, ed25519 signature.
- `poi-pool` now verifies policy validity at startup/admission and enforces operator, wallet, and endpoint-prefix registration caps.
- **Implemented**: software-file and PKCS#11 Ed25519 signing backends; PKCS#11 startup verifies access to the configured key and signs a self-test challenge.
- **Blocked/remaining**: provisioning/validating a production HSM and protected PIN delivery, publish-token provisioning/rotation, Core-verifiable remote identity proof flow, durable last-known-good policy, and revocation propagation to the node.

## 3. Stake Verifier (`crates/stake-verifier`)

- **Purpose**: authoritative stake verification interface.
- **Endpoint**: `POST /v1/stake/verify`.
- **Safety**: default `unconfigured` returns `BLOCKED_BY_EXTERNAL_DEPENDENCY`. `static-records` is explicitly **NON-AUTHORITATIVE** and returns `UNVERIFIABLE` for matching records; never use for production eligibility.
- **Pool integration**: `poi-pool` can now require stake verification on worker registration (`security_services.require_stake_verifier=true`) and fails closed if the verifier is unavailable or returns a non-authoritative/invalid decision.
- **Blocked/remaining**: real on-chain/escrow/indexer backend, tx inclusion/canonical/finality/lock/withdrawal/slashing/reorg checks, Core-side stake admission/enforcement, revalidation on chain events.

## 4. PKI Tools (`crates/pki-tools`)

- **Purpose**: generate local CA and issue server/client certs for mTLS.
- **Commands**: `init-ca`, `issue-cert`.
- **Blocked/remaining**: secure CA key storage, rotation/revocation workflow, PhantomX RPC transport mTLS integration, cert identity binding to RBAC roles, deployment automation.

## Consensus Safety

None of these services may be called from block production, block validation, tx validation, mempool, or P2P sync. PhantomX must fail closed for security-sensitive admission/PoI/payout operations when required verifiers are unavailable, while consensus continues.
