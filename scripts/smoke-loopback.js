#!/usr/bin/env node
'use strict';

// Real loopback contract smoke for the three PhantomX security services.
//
// Expects the binaries to already be running and their listen addresses in:
//   AUDIT_LISTEN, POLICY_LISTEN, STAKE_LISTEN
//
// Set POOL_SRC to a poi-pool checkout to additionally exercise the real pool
// client (lib/security-services.js) against these services. Without it, the
// built-in verifier below checks the same wire contract.

const crypto = require('crypto');
const http = require('http');
const path = require('path');

const POLICY_ID = 'anti-sybil-main';
const TRUSTED = {};

function fail(message) {
  throw new Error(message);
}

function assert(condition, message) {
  if (!condition) fail(message);
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function requestJson(base, route, {method = 'GET', body, headers = {}} = {}) {
  const url = new URL(base.replace(/\/$/, '') + route);
  const payload = body == null ? null : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = http.request(url, {
      method,
      timeout: 5000,
      headers: {
        ...(payload
          ? {'content-type': 'application/json', 'content-length': Buffer.byteLength(payload)}
          : {}),
        ...headers,
      },
    }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { text += chunk; });
      res.on('end', () => {
        let parsed;
        try { parsed = JSON.parse(text); } catch (_) {
          reject(new Error(`${url.pathname} returned invalid JSON: ${text.slice(0, 200)}`));
          return;
        }
        resolve({status: res.statusCode, body: parsed});
      });
    });
    req.on('timeout', () => req.destroy(new Error(`${url.pathname} timed out`)));
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function expectOk(response, label) {
  assert(response.status === 200, `${label}: HTTP ${response.status}`);
  assert(response.body.status === 'ok', `${label}: expected ok, got ${JSON.stringify(response.body)}`);
  return response.body.data;
}

function expectError(response, code, label) {
  assert(response.status === 200, `${label}: HTTP ${response.status}`);
  assert(response.body.status === 'error', `${label}: expected error, got ${JSON.stringify(response.body)}`);
  assert(response.body.error && response.body.error.code === code,
    `${label}: expected ${code}, got ${JSON.stringify(response.body.error)}`);
}

function publicKeyFromHex(hex) {
  assert(/^[0-9a-f]{64}$/i.test(String(hex || '')), 'invalid Ed25519 public key hex');
  const prefix = Buffer.from('302a300506032b6570032100', 'hex');
  return crypto.createPublicKey({
    key: Buffer.concat([prefix, Buffer.from(hex, 'hex')]),
    format: 'der',
    type: 'spki',
  });
}

// Must match poi-pool lib/security-services.js canonicalPolicyHash.
function canonicalPolicyHash(policy) {
  const material =
    `policy_id=${policy.policy_id}|version=${policy.version}|issued_at=${policy.issued_at}|` +
    `expires_at=${policy.expires_at}|issuer=${policy.issuer}|revoked=${policy.revoked}|` +
    `anti_sybil=${JSON.stringify(policy.anti_sybil)}`;
  return sha256Hex(Buffer.from(material, 'utf8'));
}

function verifyEnvelope(envelope, trustedPublicKeyHex) {
  assert(envelope && envelope.algorithm === 'ed25519', 'policy envelope algorithm mismatch');
  assert(String(envelope.public_key_hex).toLowerCase() === String(trustedPublicKeyHex).toLowerCase(),
    'policy envelope public key is not trusted');
  assert(!envelope.policy.revoked, 'policy is revoked');
  const expected = canonicalPolicyHash(envelope.policy);
  assert(envelope.canonical_hash === expected, 'policy canonical hash mismatch');
  const ok = crypto.verify(
    null,
    Buffer.from(expected, 'utf8'),
    publicKeyFromHex(trustedPublicKeyHex),
    Buffer.from(envelope.signature_hex, 'hex'),
  );
  assert(ok, 'policy signature verification failed');
  return envelope.policy;
}

// Must match phantomx-security-common canonical_event_material. The object is
// kept to one key so JSON key ordering cannot differ between Node and serde.
function canonicalEventMaterial(event, objectJson) {
  return `seq=${event.seq}|ts=${event.ts}|type=${event.event_type}|actor=${event.actor}|` +
    `action=${event.action}|result=${event.result}|object=${objectJson}|prev=${event.prev_hash}`;
}

function makeEvent(seq, prevHash, object = {source: 'smoke'}) {
  const event = {
    seq,
    ts: Math.floor(Date.now() / 1000),
    event_type: 'SECURITY_SERVICES_SMOKE',
    actor: 'loopback-smoke',
    action: 'append',
    result: 'OK',
    object,
    prev_hash: prevHash,
    event_hash: '',
  };
  event.event_hash = sha256Hex(Buffer.from(canonicalEventMaterial(event, JSON.stringify(object)), 'utf8'));
  return event;
}

function publishBody(overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    policy_id: POLICY_ID,
    version: 1,
    issued_at: now,
    expires_at: now + 3600,
    issuer: 'phantomx-security-smoke',
    revoked: false,
    anti_sybil: {
      require_verified_identity_remote: true,
      require_full_signed_identity_remote: true,
      max_nodes_per_operator: 5,
      max_nodes_per_wallet: 1,
      max_nodes_per_endpoint_prefix: 2,
    },
    ...overrides,
  };
}

async function main() {
  const audit = process.env.AUDIT_LISTEN;
  const policy = process.env.POLICY_LISTEN;
  const stake = process.env.STAKE_LISTEN;
  assert(audit && policy && stake, 'AUDIT_LISTEN, POLICY_LISTEN and STAKE_LISTEN are required');

  // 1. Health of every service.
  for (const [name, base] of [['audit-sink', audit], ['policy-authority', policy], ['stake-verifier', stake]]) {
    const health = expectOk(await requestJson(base, '/healthz'), `${name} healthz`);
    assert(health && health.status === 'ok', `${name} healthz payload missing status`);
  }
  console.log('HEALTH_OK');

  // 2. Public key and empty-state behaviour.
  const pubkey = expectOk(await requestJson(policy, '/v1/policy/pubkey'), 'policy pubkey');
  assert(pubkey.algorithm === 'ed25519' && /^[0-9a-f]{64}$/i.test(pubkey.public_key_hex),
    'policy pubkey payload invalid');
  TRUSTED.pubkey = pubkey.public_key_hex;
  assert(expectOk(await requestJson(policy, '/v1/policy/latest'), 'policy latest empty') === null,
    'policy latest must be null before the first publish');
  console.log('PUBKEY_OK');

  // 3. Publish, fetch and verify the signed policy.
  const publishToken = process.env.POLICY_PUBLISH_TOKEN || '';
  assert(publishToken.length >= 32, 'POLICY_PUBLISH_TOKEN must be configured for the smoke test');
  const unauthorized = await requestJson(policy, '/v1/policy/publish', {
    method: 'POST',
    body: publishBody(),
  });
  assert(unauthorized.status === 401, 'policy publish without bearer token must be unauthorized');
  const publishHeaders = {authorization: `Bearer ${publishToken}`};
  const first = expectOk(await requestJson(policy, '/v1/policy/publish', {
    method: 'POST',
    body: publishBody(),
    headers: publishHeaders,
  }), 'policy publish v1');
  const fetched = expectOk(await requestJson(policy, '/v1/policy/latest'), 'policy latest v1');
  const verified = verifyEnvelope(fetched, TRUSTED.pubkey);
  assert(verified.policy_id === POLICY_ID && verified.version === 1, 'published policy content mismatch');
  assert(first.policy.version === 1, 'publish response version mismatch');
  console.log('POLICY_PUBLISH_VERIFY_OK');

  // 4. Monotonic version and identity guards stay fail-closed.
  expectError(await requestJson(policy, '/v1/policy/publish', {
    method: 'POST',
    body: publishBody({version: 1}),
    headers: publishHeaders,
  }), 'ROLLBACK_REJECTED', 'policy rollback');
  expectError(await requestJson(policy, '/v1/policy/publish', {
    method: 'POST',
    body: publishBody({version: 2, policy_id: 'other-policy'}),
    headers: publishHeaders,
  }), 'POLICY_ID_MISMATCH', 'policy id change');
  const expired = publishBody({version: 2});
  expired.expires_at = expired.issued_at;
  expectError(await requestJson(policy, '/v1/policy/publish', {
    method: 'POST',
    body: expired,
    headers: publishHeaders,
  }), 'INVALID_EXPIRY', 'policy expiry');
  expectOk(await requestJson(policy, '/v1/policy/publish', {
    method: 'POST',
    body: publishBody({version: 2}),
    headers: publishHeaders,
  }), 'policy publish v2');
  assert(expectOk(await requestJson(policy, '/v1/policy/latest'), 'policy latest v2').policy.version === 2,
    'policy version did not advance');
  console.log('POLICY_GUARDS_OK');

  // 5. Stake verifier must stay non-authoritative with the default backend.
  const stakeRequest = {
    node_key: 'node-smoke',
    owner: 'owner-smoke',
    asset: 'PHX',
    amount_atoms: 1000,
    tx_ref: 'tx-smoke',
    locked_until: Math.floor(Date.now() / 1000) + 3600,
    expires_at: Math.floor(Date.now() / 1000) + 7200,
    required_min_atoms: 1,
  };
  const stakeResult = expectOk(await requestJson(stake, '/v1/stake/verify', {
    method: 'POST',
    body: stakeRequest,
  }), 'stake verify');
  assert(stakeResult.authoritative === false, 'stake verifier must not claim authority');
  assert(stakeResult.decision === 'BLOCKED_BY_EXTERNAL_DEPENDENCY',
    `unexpected stake decision ${stakeResult.decision}`);
  console.log('STAKE_FAIL_CLOSED_OK');

  // 6. Audit hash chain accepts valid appends and rejects breaks.
  const zero = '0'.repeat(64);
  const event1 = makeEvent(1, zero);
  const ack1 = expectOk(await requestJson(audit, '/v1/audit/append', {
    method: 'POST',
    body: {source: 'phantomx-security-smoke', event: event1},
  }), 'audit append seq1');
  assert(ack1.accepted === true && ack1.seq === 1, 'audit append seq1 not acknowledged');
  assert(expectOk(await requestJson(audit, '/healthz'), 'audit healthz').last_seq === 1,
    'audit last_seq did not advance');

  expectError(await requestJson(audit, '/v1/audit/append', {
    method: 'POST',
    body: {source: 'phantomx-security-smoke', event: makeEvent(2, 'f'.repeat(64))},
  }), 'BAD_PREV_HASH', 'audit bad prev hash');
  const tampered = makeEvent(2, event1.event_hash);
  tampered.event_hash = 'f'.repeat(64);
  expectError(await requestJson(audit, '/v1/audit/append', {
    method: 'POST',
    body: {source: 'phantomx-security-smoke', event: tampered},
  }), 'BAD_HASH', 'audit bad hash');
  // An exact retry of the last accepted event is acknowledged idempotently.
  const duplicate = expectOk(await requestJson(audit, '/v1/audit/append', {
    method: 'POST',
    body: {source: 'phantomx-security-smoke', event: event1},
  }), 'audit duplicate retry');
  assert(duplicate.accepted === true && duplicate.seq === 1 && duplicate.message === 'duplicate',
    'audit duplicate retry was not acknowledged idempotently');
  // A conflicting event with the same sequence is still rejected.
  expectError(await requestJson(audit, '/v1/audit/append', {
    method: 'POST',
    body: {source: 'phantomx-security-smoke', event: makeEvent(1, zero, {source: 'conflict'})},
  }), 'BAD_SEQ', 'audit conflicting duplicate seq');

  const event2 = makeEvent(2, event1.event_hash);
  const ack2 = expectOk(await requestJson(audit, '/v1/audit/append', {
    method: 'POST',
    body: {source: 'phantomx-security-smoke', event: event2},
  }), 'audit append seq2');
  assert(ack2.accepted === true && ack2.seq === 2, 'audit append seq2 not acknowledged');
  console.log('AUDIT_CHAIN_OK');

  // 7. Optional: exercise the real poi-pool client against these services.
  const poolSrc = process.env.POOL_SRC;
  if (poolSrc) {
    const pool = require(path.resolve(poolSrc, 'lib', 'security-services.js'));
    const poolCfg = {
      security_services: {
        enabled: true,
        policy_authority_url: policy,
        policy_trusted_pubkey_hex: TRUSTED.pubkey,
        stake_verifier_url: stake,
        audit_sink_url: audit,
        timeout_ms: 5000,
      },
    };
    const poolPolicy = await pool.fetchSignedPolicy(poolCfg);
    assert(poolPolicy.version === 2, 'poi-pool fetched the wrong policy version');

    let stakeRejected = false;
    try {
      await pool.verifyStake(poolCfg, stakeRequest);
    } catch (err) {
      stakeRejected = /fail-closed/.test(String(err && err.message));
    }
    assert(stakeRejected, 'poi-pool must fail closed on a non-authoritative stake result');

    const event3 = makeEvent(3, event2.event_hash);
    const poolAck = await pool.appendAudit(poolCfg, event3);
    assert(poolAck.accepted === true && poolAck.seq === 3, 'poi-pool audit append not acknowledged');
    console.log('POOL_CLIENT_CONTRACT_OK');
  } else {
    console.log('POOL_CLIENT_CONTRACT_SKIPPED (set POOL_SRC to enable)');
  }

  console.log('SECURITY_SERVICES_LOOPBACK_OK');
}

main().catch((err) => {
  console.error('SECURITY_SERVICES_LOOPBACK_FAIL: ' + (err && err.message ? err.message : String(err)));
  process.exit(1);
});
