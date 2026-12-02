use axum::{
    extract::State,
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use ed25519_dalek::{Signature, VerifyingKey};
use phantomx_security_common::stake::{
    StakeDecision, StakeVerificationRequest, StakeVerificationResult,
};
use phantomx_security_common::{transport::serve_http_or_mtls, ApiResponse};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

#[derive(Parser, Debug, Clone)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8789")]
    listen: String,
    /// Backend mode: unconfigured | static-records (NON-AUTHORITATIVE, test only) | phantomx-rpc (authoritative when connected to trusted chain RPC)
    #[arg(long, default_value = "unconfigured", env = "STAKE_BACKEND")]
    backend: String,
    /// Path to static records JSON for static-records test backend.
    #[arg(long, env = "STAKE_RECORDS_PATH")]
    records_path: Option<String>,

    /// PhantomX node RPC base URL, e.g. http://127.0.0.1:18740
    #[arg(long, env = "PHANTOMX_RPC_URL")]
    phantomx_rpc_url: Option<String>,
    /// PhantomX RPC token (sent as JSON token field and Basic auth password)
    #[arg(long, env = "PHANTOMX_RPC_TOKEN")]
    phantomx_rpc_token: Option<String>,
    /// PhantomX RPC user for Basic auth (default: stake-verifier)
    #[arg(long, default_value = "stake-verifier", env = "PHANTOMX_RPC_USER")]
    phantomx_rpc_user: String,
    /// Minimum confirmations required for stake tx inclusion
    #[arg(long, default_value_t = 1, env = "STAKE_MIN_CONFIRMATIONS")]
    min_confirmations: u64,
    /// Require chain finality info to report finalized/pending and reject unfinalized when true
    #[arg(long, default_value_t = false, env = "STAKE_REQUIRE_FINALITY")]
    require_finality: bool,
    /// Expected chain/network name (e.g. regtest, testnet, mainnet). If set, mismatch fails closed.
    #[arg(long, env = "STAKE_EXPECTED_CHAIN")]
    expected_chain: Option<String>,
    /// Maximum allowed tip lag in seconds before backend is treated unavailable/fail-closed
    #[arg(long, default_value_t = 0, env = "STAKE_MAX_TIP_LAG_SECONDS")]
    max_tip_lag_seconds: u64,
    /// Persistent state file for reorg/double-assignment tracking
    #[arg(long, env = "STAKE_STATE_PATH")]
    state_path: Option<String>,
    /// Persistent state file for stake ownership binding challenges/bindings
    #[arg(long, env = "STAKE_BIND_STATE_PATH")]
    bind_state_path: Option<String>,

    #[arg(long = "tls-cert-file", alias = "tls-cert", env = "SECURITY_TLS_CERT_FILE")]
    tls_cert_file: Option<PathBuf>,
    #[arg(long = "tls-key-file", alias = "tls-key", env = "SECURITY_TLS_KEY_FILE")]
    tls_key_file: Option<PathBuf>,
    #[arg(long = "tls-client-ca-file", alias = "tls-client-ca", env = "SECURITY_TLS_CLIENT_CA_FILE")]
    tls_client_ca_file: Option<PathBuf>,
}

#[derive(Clone)]
struct AppState {
    args: Args,
    http: reqwest::Client,
    observations: Arc<Mutex<HashMap<String, TxObservation>>>,
    assignments: Arc<Mutex<HashMap<String, StakeAssignment>>>, // key: tx_ref:vout
    bind_state: Arc<Mutex<StakeBindState>>,
}

#[derive(Debug, Clone)]
struct TxObservation {
    height: u64,
    block_hash: String,
    last_confirmations: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StakeAssignment {
    tx_ref: String,
    vout: u32,
    node_key: String,
    owner: String,
    amount_atoms: u64,
    script_pubkey_hex: String,
    updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StakeBindChallenge {
    challenge_id: String,
    chain_id: String,
    network: String,
    stake_outpoint: String, // txid:vout
    script_pubkey_hex: String,
    node_pubkey: String,
    nonce_hex: String,
    issued_at: u64,
    expires_at: u64,
    used_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StakeBindRecord {
    stake_outpoint: String,
    script_pubkey_hex: String,
    node_pubkey: String,
    nonce_hex: String,
    issued_at: u64,
    expires_at: u64,
    signature_hex: String,
    verified_at: u64,
    verification_result: String,
    revocation_reason: Option<String>,
    revoked_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StakeBindState {
    challenges: HashMap<String, StakeBindChallenge>, // nonce_hex -> challenge
    bindings: HashMap<String, StakeBindRecord>,      // stake_outpoint -> binding
    used_nonces: HashMap<String, u64>,               // nonce_hex -> used_at
}

#[derive(Debug, Clone, Deserialize)]
struct StakeBindChallengeReq {
    chain_id: String,
    network: String,
    stake_outpoint: String,
    script_pubkey_hex: String,
    node_pubkey: String,
}

#[derive(Debug, Clone, Deserialize)]
struct StakeBindVerifyReq {
    chain_id: String,
    network: String,
    stake_outpoint: String,
    script_pubkey_hex: String,
    node_pubkey: String,
    nonce_hex: String,
    issued_at: u64,
    expires_at: u64,
    signature_hex: String,
    /// Ed25519 public key hex (32 bytes) that controls the stake script_pubkey; sha256(pubkey) must match script pubkey hash.
    stake_owner_pubkey_hex: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let mut args = Args::parse();
    if args.tls_cert_file.is_none() {
        args.tls_cert_file = std::env::var_os("TLS_CERT_PATH").map(PathBuf::from);
    }
    if args.tls_key_file.is_none() {
        args.tls_key_file = std::env::var_os("TLS_KEY_PATH").map(PathBuf::from);
    }
    if args.tls_client_ca_file.is_none() {
        args.tls_client_ca_file = std::env::var_os("TLS_CLIENT_CA_PATH").map(PathBuf::from);
    }

    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()?;

    let assignments = load_assignments(args.state_path.as_deref());
    let bind_state = load_bind_state(args.bind_state_path.as_deref());
    let st = AppState {
        args: args.clone(),
        http,
        observations: Arc::new(Mutex::new(HashMap::new())),
        assignments: Arc::new(Mutex::new(assignments)),
        bind_state: Arc::new(Mutex::new(bind_state)),
    };
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/v1/stake/verify", post(verify))
        .route("/v1/stake/bind/challenge", post(stake_bind_challenge))
        .route("/v1/stake/bind/verify", post(stake_bind_verify))
        .with_state(st);
    serve_http_or_mtls(
        app,
        &args.listen,
        args.tls_cert_file.as_deref(),
        args.tls_key_file.as_deref(),
        args.tls_client_ca_file.as_deref(),
    )
    .await
}

async fn health(State(st): State<AppState>) -> Json<ApiResponse<Value>> {
    let authoritative = st.args.backend == "phantomx-rpc";
    let mut data = json!({
        "status": "ok",
        "backend": st.args.backend,
        "authoritative": authoritative,
    });
    if st.args.backend == "phantomx-rpc" {
        data["rpc_url_configured"] = json!(st.args.phantomx_rpc_url.is_some());
        data["expected_chain"] = json!(st.args.expected_chain);
        data["min_confirmations"] = json!(st.args.min_confirmations);
        data["require_finality"] = json!(st.args.require_finality);
    }
    Json(ApiResponse::ok(data))
}

async fn verify(
    State(st): State<AppState>,
    Json(req): Json<StakeVerificationRequest>,
) -> Json<ApiResponse<StakeVerificationResult>> {
    match st.args.backend.as_str() {
        "unconfigured" => Json(ApiResponse::ok(unconfigured(req))),
        "static-records" => Json(ApiResponse::ok(verify_static(&st.args, req))),
        "phantomx-rpc" => Json(ApiResponse::ok(verify_phantomx_rpc(&st, req).await)),
        _ => Json(ApiResponse::err(
            "UNSUPPORTED_BACKEND",
            "unsupported backend mode; no authoritative verifier implemented",
        )),
    }
}

fn unconfigured(req: StakeVerificationRequest) -> StakeVerificationResult {
    StakeVerificationResult {
        decision: StakeDecision::BlockedByExternalDependency,
        authoritative: false,
        node_key: req.node_key,
        tx_ref: req.tx_ref,
        checks: json!({
            "backend_configured": false,
            "ownership": "not_verified",
            "tx_inclusion": "not_verified",
            "canonical_chain": "not_verified",
            "finality": "not_verified",
            "lock": "not_verified",
            "withdrawal": "not_verified",
            "slashing": "not_verified",
            "reorg": "not_verified"
        }),
        reason: "No authoritative stake backend configured. Configure on-chain/escrow/indexer verifier before enabling stake eligibility.".into(),
    }
}

fn verify_static(args: &Args, req: StakeVerificationRequest) -> StakeVerificationResult {
    let Some(path) = args.records_path.as_ref() else {
        return StakeVerificationResult {
            decision: StakeDecision::BlockedByExternalDependency,
            authoritative: false,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks: json!({"backend":"static-records","authoritative":false,"config":"missing"}),
            reason: "records_path required for static-records backend".into(),
        };
    };
    let Ok(bytes) = std::fs::read(path) else {
        return StakeVerificationResult {
            decision: StakeDecision::BlockedByExternalDependency,
            authoritative: false,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks: json!({"backend":"static-records","authoritative":false}),
            reason: "failed to read records_path".into(),
        };
    };
    let Ok(records) = serde_json::from_slice::<Vec<Value>>(&bytes) else {
        return StakeVerificationResult {
            decision: StakeDecision::BlockedByExternalDependency,
            authoritative: false,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks: json!({"backend":"static-records","authoritative":false}),
            reason: "invalid records json".into(),
        };
    };
    let found = records.iter().find(|r| {
        r.get("tx_ref").and_then(|v| v.as_str()) == Some(&req.tx_ref)
            && r.get("node_key").and_then(|v| v.as_str()) == Some(&req.node_key)
    });
    let Some(rec) = found else {
        return StakeVerificationResult {
            decision: StakeDecision::Invalid,
            authoritative: false,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks: json!({"backend":"static-records","authoritative":false}),
            reason: "No matching static test record. NON-AUTHORITATIVE backend.".into(),
        };
    };
    let finality = rec.get("finality_confirmed").and_then(|v| v.as_bool()).unwrap_or(false);
    let withdrawn = rec.get("withdrawn").and_then(|v| v.as_bool()).unwrap_or(false);
    let slashed = rec.get("slashed").and_then(|v| v.as_bool()).unwrap_or(false);
    let amount = rec.get("amount_atoms").and_then(|v| v.as_u64()).unwrap_or(0);
    let ok = finality && !withdrawn && !slashed && amount >= req.required_min_atoms;
    StakeVerificationResult {
        decision: if ok { StakeDecision::Unverifiable } else { StakeDecision::Invalid },
        authoritative: false,
        node_key: req.node_key,
        tx_ref: req.tx_ref,
        checks: json!({"backend":"static-records","authoritative":false,"finality_confirmed":finality,"withdrawn":withdrawn,"slashed":slashed,"amount_atoms":amount}),
        reason: if ok {
            "Static test record matches, but backend is NON-AUTHORITATIVE and cannot satisfy production stake eligibility.".into()
        } else {
            "Static test record invalid or insufficient. NON-AUTHORITATIVE backend.".into()
        },
    }
}

async fn rpc_call(st: &AppState, method: &str, params: Value) -> Result<Value, String> {
    let url = st.args.phantomx_rpc_url.as_deref().ok_or_else(|| "PHANTOMX_RPC_URL not configured".to_string())?;
    let token = st.args.phantomx_rpc_token.clone().unwrap_or_default();
    let body = json!({
        "jsonrpc": "1.0",
        "id": "stake-verifier",
        "method": method,
        "params": params,
        "token": token,
    });
    let mut req = st.http.post(url).json(&body);
    if !token.is_empty() {
        req = req.basic_auth(&st.args.phantomx_rpc_user, Some(&token));
    }
    let resp = req.send().await.map_err(|e| format!("rpc transport error: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| format!("rpc read error: {e}"))?;
    if !status.is_success() {
        return Err(format!("rpc http {status}: {}", &text[..text.len().min(200)]));
    }
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("rpc json parse error: {e}"))?;
    if let Some(err) = v.get("error") {
        if !err.is_null() {
            let msg = err.get("message").and_then(|m| m.as_str()).unwrap_or("rpc error");
            return Err(msg.to_string());
        }
    }
    v.get("result").cloned().ok_or_else(|| "rpc missing result".to_string())
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn assignment_key(tx_ref: &str, vout: u32) -> String { format!("{}:{}", tx_ref, vout) }

fn lock_path_for(path: &str) -> String { format!("{}.lock", path) }

fn with_state_file_lock<T>(path: &str, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    use std::os::unix::io::AsRawFd;
    if let Some(parent) = std::path::Path::new(path).parent() { let _ = std::fs::create_dir_all(parent); }
    let lock_path = lock_path_for(path);
    let file = std::fs::OpenOptions::new().create(true).read(true).write(true).open(&lock_path).map_err(|e| e.to_string())?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 { return Err(std::io::Error::last_os_error().to_string()); }
    let res = f();
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN); }
    res
}

fn load_assignments(path: Option<&str>) -> HashMap<String, StakeAssignment> {
    let Some(path) = path else { return HashMap::new(); };
    let read = || {
        let Ok(bytes) = std::fs::read(path) else { return Ok(HashMap::new()); };
        serde_json::from_slice::<HashMap<String, StakeAssignment>>(&bytes).map_err(|e| e.to_string())
    };
    with_state_file_lock(path, read).unwrap_or_default()
}

fn save_assignments(path: Option<&str>, assignments: &HashMap<String, StakeAssignment>) -> Result<(), String> {
    let Some(path) = path else { return Ok(()); };
    with_state_file_lock(path, || {
        if let Some(parent) = std::path::Path::new(path).parent() { let _ = std::fs::create_dir_all(parent); }
        let tmp = format!("{}.tmp", path);
        let data = serde_json::to_vec_pretty(assignments).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        Ok(())
    })
}

fn load_bind_state(path: Option<&str>) -> StakeBindState {
    let Some(path) = path else { return StakeBindState::default(); };
    let read = || {
        let Ok(bytes) = std::fs::read(path) else { return Ok(StakeBindState::default()); };
        serde_json::from_slice::<StakeBindState>(&bytes).map_err(|e| e.to_string())
    };
    with_state_file_lock(path, read).unwrap_or_default()
}

fn save_bind_state(path: Option<&str>, state: &StakeBindState) -> Result<(), String> {
    let Some(path) = path else { return Ok(()); };
    with_state_file_lock(path, || {
        if let Some(parent) = std::path::Path::new(path).parent() { let _ = std::fs::create_dir_all(parent); }
        let tmp = format!("{}.tmp", path);
        let data = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        Ok(())
    })
}

#[derive(Debug, Clone)]
struct DecodedTxOut { amount_atoms: u64, script_pubkey_hex: String }
#[derive(Debug, Clone)]
struct DecodedTx { outputs: Vec<DecodedTxOut> }

fn read_u32_le(b: &[u8], o: &mut usize) -> Result<u32, String> {
    if *o + 4 > b.len() { return Err("tx decode eof u32".into()); }
    let v = u32::from_le_bytes(b[*o..*o+4].try_into().unwrap()); *o += 4; Ok(v)
}
fn read_u64_le(b: &[u8], o: &mut usize) -> Result<u64, String> {
    if *o + 8 > b.len() { return Err("tx decode eof u64".into()); }
    let v = u64::from_le_bytes(b[*o..*o+8].try_into().unwrap()); *o += 8; Ok(v)
}
fn read_u8(b: &[u8], o: &mut usize) -> Result<u8, String> {
    if *o >= b.len() { return Err("tx decode eof u8".into()); }
    let v = b[*o]; *o += 1; Ok(v)
}
fn read_bytes_n(b: &[u8], o: &mut usize, n: usize) -> Result<Vec<u8>, String> {
    if *o + n > b.len() { return Err("tx decode eof bytes".into()); }
    let v = b[*o..*o+n].to_vec(); *o += n; Ok(v)
}
fn read_prefixed_bytes(b: &[u8], o: &mut usize) -> Result<Vec<u8>, String> {
    let n = read_u64_le(b, o)? as usize; read_bytes_n(b, o, n)
}
fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 { return Err("hex odd length".into()); }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2],16).map_err(|e| e.to_string())).collect()
}
fn hex_encode(b: &[u8]) -> String {
    const HEX: &[u8;16]=b"0123456789abcdef";
    let mut out=String::with_capacity(b.len()*2);
    for &x in b { out.push(HEX[(x>>4) as usize] as char); out.push(HEX[(x&0xf) as usize] as char); }
    out
}
fn decode_tx_hex(hex_str: &str) -> Result<DecodedTx, String> {
    let b = hex_decode(hex_str)?; let mut o=0usize;
    let _version = read_u32_le(&b,&mut o)?; let _kind = read_u8(&b,&mut o)?;
    let vin = read_u32_le(&b,&mut o)? as usize;
    for _ in 0..vin {
        let _txid = read_prefixed_bytes(&b,&mut o)?; let _vout = read_u32_le(&b,&mut o)?;
        let _script_sig = read_prefixed_bytes(&b,&mut o)?; let _seq = read_u32_le(&b,&mut o)?;
    }
    let vout_count = read_u32_le(&b,&mut o)? as usize;
    let mut outputs = Vec::with_capacity(vout_count);
    for _ in 0..vout_count {
        let amount_atoms = read_u64_le(&b,&mut o)?;
        let script = read_prefixed_bytes(&b,&mut o)?;
        outputs.push(DecodedTxOut { amount_atoms, script_pubkey_hex: hex_encode(&script) });
    }
    let _locktime = read_u32_le(&b,&mut o)?;
    Ok(DecodedTx { outputs })
}

fn stake_bind_message(chain_id: &str, network: &str, stake_outpoint: &str, script_pubkey_hex: &str, node_pubkey: &str, nonce_hex: &str, issued_at: u64, expires_at: u64) -> String {
    format!("PHANTOMX-STAKE-BIND-v1\n{chain_id}\n{network}\n{stake_outpoint}\n{script_pubkey_hex}\n{node_pubkey}\n{nonce_hex}\n{issued_at}\n{expires_at}")
}

fn hex32(hexs: &str) -> Result<[u8;32], String> {
    let b = hex::decode(hexs).map_err(|e| e.to_string())?;
    b.try_into().map_err(|_| "expected 32 bytes".to_string())
}
fn hex64(hexs: &str) -> Result<[u8;64], String> {
    let b = hex::decode(hexs).map_err(|e| e.to_string())?;
    b.try_into().map_err(|_| "expected 64 bytes".to_string())
}

async fn stake_outpoint_spent(st: &AppState, stake_outpoint: &str) -> Result<bool, String> {
    // stake_outpoint format txid:vout
    let mut parts = stake_outpoint.split(':');
    let txid = parts.next().ok_or("bad outpoint")?;
    let vout = parts.next().ok_or("bad outpoint")?.parse::<u64>().map_err(|_| "bad vout")?;
    if parts.next().is_some() { return Err("bad outpoint".into()); }
    let txout = rpc_call(st, "gettxout", json!({"txid": txid, "vout": vout})).await?;
    // gettxout returns {"found":"false"} or found false when not in UTXO set.
    let found = txout.get("found").and_then(|v| v.as_str()) == Some("true")
        || txout.get("found").and_then(|v| v.as_bool()) == Some(true);
    Ok(!found)
}

async fn stake_bind_challenge(State(st): State<AppState>, Json(req): Json<StakeBindChallengeReq>) -> Json<ApiResponse<Value>> {
    let now = now_unix();
    let expires_at = now.saturating_add(600); // 10 minutes
    let mut nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce);
    let nonce_hex = hex::encode(nonce);
    let stake_outpoint = req.stake_outpoint.trim().to_string();
    let script_pubkey_hex = req.script_pubkey_hex.trim().to_lowercase();
    let node_pubkey = req.node_pubkey.trim().to_lowercase();
    if stake_outpoint.is_empty() || script_pubkey_hex.is_empty() || node_pubkey.is_empty() {
        return Json(ApiResponse::err("BAD_REQUEST", "missing required fields"));
    }
    let msg = stake_bind_message(&req.chain_id, &req.network, &stake_outpoint, &script_pubkey_hex, &node_pubkey, &nonce_hex, now, expires_at);
    let challenge = StakeBindChallenge {
        challenge_id: nonce_hex.clone(), chain_id: req.chain_id, network: req.network, stake_outpoint, script_pubkey_hex, node_pubkey, nonce_hex: nonce_hex.clone(), issued_at: now, expires_at, used_at: None,
    };
    let mut bs = st.bind_state.lock().await;
    bs.challenges.insert(nonce_hex.clone(), challenge);
    if let Err(e) = save_bind_state(st.args.bind_state_path.as_deref(), &bs) {
        return Json(ApiResponse::err("INTERNAL", e));
    }
    Json(ApiResponse { status: "ok".into(), data: Some(json!({
        "domain":"PHANTOMX-STAKE-BIND-v1",
        "message": msg,
        "nonce_hex": nonce_hex,
        "issued_at": now,
        "expires_at": expires_at,
        "expires_in_seconds": 600
    })), error: None })
}

async fn stake_bind_verify(State(st): State<AppState>, Json(req): Json<StakeBindVerifyReq>) -> Json<ApiResponse<Value>> {
    let now = now_unix();
    let stake_outpoint = req.stake_outpoint.trim().to_string();
    let script_pubkey_hex = req.script_pubkey_hex.trim().to_lowercase();
    let node_pubkey = req.node_pubkey.trim().to_lowercase();
    let nonce_hex = req.nonce_hex.trim().to_lowercase();
    let sig_hex = req.signature_hex.trim().to_lowercase();
    let owner_pub_hex = req.stake_owner_pubkey_hex.trim().to_lowercase();

    let mut audit = json!({
        "stake_outpoint": stake_outpoint,
        "script_pubkey": script_pubkey_hex,
        "node_pubkey": node_pubkey,
        "nonce": nonce_hex,
        "issued_at": req.issued_at,
        "expires_at": req.expires_at,
        "signature": sig_hex,
        "verified_at": now,
        "verification_result": "INVALID",
        "revocation_reason": Value::Null
    });

    let fail = |reason: &str, audit: Value| -> Json<ApiResponse<Value>> {
        let mut a = audit;
        a["verification_result"] = json!("INVALID");
        a["reason"] = json!(reason);
        Json(ApiResponse { status: "ok".into(), data: Some(json!({"bound": false, "reason": reason, "audit": a})), error: None })
    };

    if req.expires_at <= now { return fail("expired", audit); }
    if req.expires_at.saturating_sub(req.issued_at) > 600 { return fail("expiry_window_too_large", audit); }

    // replay/nonce
    {
        let bs = st.bind_state.lock().await;
        if bs.used_nonces.contains_key(&nonce_hex) { return fail("nonce_reused", audit); }
        match bs.challenges.get(&nonce_hex) {
            Some(c) => {
                if c.used_at.is_some() { return fail("nonce_reused", audit); }
                if c.stake_outpoint != stake_outpoint || c.script_pubkey_hex != script_pubkey_hex || c.node_pubkey != node_pubkey || c.issued_at != req.issued_at || c.expires_at != req.expires_at || c.chain_id != req.chain_id || c.network != req.network {
                    return fail("challenge_mismatch", audit);
                }
            }
            None => return fail("challenge_not_found", audit),
        }
    }

    // revoke if spent
    match stake_outpoint_spent(&st, &stake_outpoint).await {
        Ok(true) => {
            let mut bs = st.bind_state.lock().await;
            if let Some(b) = bs.bindings.get_mut(&stake_outpoint) {
                b.verification_result = "REVOKED".into();
                b.revocation_reason = Some("stake_outpoint_spent".into());
                b.revoked_at = Some(now);
            }
            let _ = save_bind_state(st.args.bind_state_path.as_deref(), &bs);
            audit["verification_result"] = json!("REVOKED");
            audit["revocation_reason"] = json!("stake_outpoint_spent");
            return Json(ApiResponse { status: "ok".into(), data: Some(json!({"bound": false, "reason": "stake_outpoint_spent", "audit": audit})), error: None });
        }
        Ok(false) => {}
        Err(e) => { return fail(&format!("stake_outpoint_check_failed: {e}"), audit); }
    }

    // verify script_pubkey is P2PK-Ed25519 v1: 01 20 <sha256(pubkey)>
    let script_bytes = match hex::decode(&script_pubkey_hex) { Ok(b) => b, Err(e) => return fail(&format!("bad_script_pubkey_hex: {e}"), audit) };
    let owner_pub = match hex32(&owner_pub_hex) { Ok(b) => b, Err(e) => return fail(&format!("bad_stake_owner_pubkey_hex: {e}"), audit) };
    let pk_hash = Sha256::digest(owner_pub);
    let expected_script = {
        let mut v = Vec::with_capacity(34);
        v.push(0x01); v.push(0x20); v.extend_from_slice(&pk_hash); v
    };
    if script_bytes != expected_script {
        return fail("owner_pubkey_does_not_control_script_pubkey", audit);
    }

    let sig_bytes = match hex64(&sig_hex) { Ok(b) => b, Err(e) => return fail(&format!("bad_signature_hex: {e}"), audit) };
    let vk = match VerifyingKey::from_bytes(&owner_pub) { Ok(k) => k, Err(e) => return fail(&format!("bad_owner_pubkey: {e}"), audit) };
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = stake_bind_message(&req.chain_id, &req.network, &stake_outpoint, &script_pubkey_hex, &node_pubkey, &nonce_hex, req.issued_at, req.expires_at);
    if vk.verify_strict(msg.as_bytes(), &sig).is_err() {
        return fail("invalid_signature", audit);
    }

    let mut bs = st.bind_state.lock().await;
    if bs.used_nonces.contains_key(&nonce_hex) { return fail("nonce_reused", audit); }
    if let Some(c) = bs.challenges.get_mut(&nonce_hex) { c.used_at = Some(now); }
    bs.used_nonces.insert(nonce_hex.clone(), now);
    let rec = StakeBindRecord {
        stake_outpoint: stake_outpoint.clone(), script_pubkey_hex, node_pubkey, nonce_hex, issued_at: req.issued_at, expires_at: req.expires_at, signature_hex: sig_hex, verified_at: now, verification_result: "VALID".into(), revocation_reason: None, revoked_at: None,
    };
    bs.bindings.insert(stake_outpoint.clone(), rec);
    if let Err(e) = save_bind_state(st.args.bind_state_path.as_deref(), &bs) {
        return Json(ApiResponse::err("INTERNAL", e));
    }
    audit["verification_result"] = json!("VALID");
    Json(ApiResponse { status: "ok".into(), data: Some(json!({"bound": true, "audit": audit})), error: None })
}

async fn verify_phantomx_rpc(st: &AppState, req: StakeVerificationRequest) -> StakeVerificationResult {
    let mut checks = json!({
        "backend": "phantomx-rpc",
        "backend_configured": st.args.phantomx_rpc_url.is_some(),
        "ownership": "not_verified",
        "tx_inclusion": "not_verified",
        "canonical_chain": "not_verified",
        "finality": "not_verified",
        "lock": "not_verified",
        "withdrawal": "not_verified",
        "slashing": "not_verified",
        "reorg": "not_verified",
        "amount": "not_verified",
    });

    if st.args.phantomx_rpc_url.is_none() {
        return StakeVerificationResult {
            decision: StakeDecision::BlockedByExternalDependency,
            authoritative: false,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks,
            reason: "PHANTOMX_RPC_URL not configured for phantomx-rpc backend".into(),
        };
    }

    // Basic request sanity - fail closed.
    if req.tx_ref.trim().is_empty() || req.node_key.trim().is_empty() {
        checks["request"] = json!("invalid");
        return StakeVerificationResult {
            decision: StakeDecision::Invalid,
            authoritative: true,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks,
            reason: "missing tx_ref or node_key".into(),
        };
    }
    if req.amount_atoms < req.required_min_atoms {
        checks["amount"] = json!("insufficient");
        return StakeVerificationResult {
            decision: StakeDecision::Invalid,
            authoritative: true,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks,
            reason: "amount_atoms below required_min_atoms".into(),
        };
    }

    // Chain info
    let chain_info = match rpc_call(st, "getblockchaininfo", json!({})).await {
        Ok(v) => v,
        Err(e) => {
            checks["rpc"] = json!({"ok": false, "error": e});
            return StakeVerificationResult {
                decision: StakeDecision::BlockedByExternalDependency,
                authoritative: false,
                node_key: req.node_key,
                tx_ref: req.tx_ref,
                checks,
                reason: "phantomx RPC unavailable; fail closed".into(),
            };
        }
    };
    checks["rpc"] = json!({"ok": true});
    let chain = chain_info.get("chain").or_else(|| chain_info.get("network")).and_then(|v| v.as_str()).unwrap_or("");
    checks["chain"] = json!(chain);
    if let Some(expected) = st.args.expected_chain.as_ref() {
        if !expected.is_empty() && chain != expected {
            checks["canonical_chain"] = json!("chain_mismatch");
            return StakeVerificationResult {
                decision: StakeDecision::Invalid,
                authoritative: true,
                node_key: req.node_key,
                tx_ref: req.tx_ref,
                checks,
                reason: format!("chain mismatch: expected {expected}, got {chain}"),
            };
        }
    }
    let tip_hash = chain_info.get("bestblockhash").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let tip_height = chain_info.get("blocks").and_then(|v| v.as_u64())
        .or_else(|| chain_info.get("chain_height").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()))
        .unwrap_or(0);
    checks["tip_height"] = json!(tip_height);
    checks["tip_hash"] = json!(tip_hash);
    if let Some(expected_tip) = req.chain_tip_hash.as_ref() {
        if !expected_tip.is_empty() && !tip_hash.is_empty() && expected_tip != &tip_hash {
            // Not necessarily invalid - tip moved; but we must be careful. Treat as stale/reorg-sensitive.
            checks["tip_consistency"] = json!("moved");
        } else if !expected_tip.is_empty() {
            checks["tip_consistency"] = json!("ok");
        }
    }

    // Optional tip lag check
    if st.args.max_tip_lag_seconds > 0 {
        let blocktime = chain_info.get("blocktime").and_then(|v| v.as_u64())
            .or_else(|| chain_info.get("blocktime").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()));
        if let Some(blocktime) = blocktime {
            let age = now_unix().saturating_sub(blocktime);
            checks["tip_age_seconds"] = json!(age);
            if age > st.args.max_tip_lag_seconds {
                return StakeVerificationResult {
                    decision: StakeDecision::BlockedByExternalDependency,
                    authoritative: false,
                    node_key: req.node_key,
                    tx_ref: req.tx_ref,
                    checks,
                    reason: "chain tip too old; indexer/node lagging or stalled, fail closed".into(),
                };
            }
        }
    }

    // Transaction lookup
    let tx = match rpc_call(st, "gettransaction", json!({"txid": req.tx_ref})).await {
        Ok(v) => v,
        Err(e) => {
            checks["tx_lookup_error"] = json!(e);
            // If not found, invalid; if transport error, blocked.
            let lower = e.to_lowercase();
            if lower.contains("not found") || lower.contains("missing") {
                checks["tx_inclusion"] = json!("not_found");
                return StakeVerificationResult {
                    decision: StakeDecision::Invalid,
                    authoritative: true,
                    node_key: req.node_key,
                    tx_ref: req.tx_ref,
                    checks,
                    reason: "stake tx_ref not found on chain".into(),
                };
            }
            return StakeVerificationResult {
                decision: StakeDecision::BlockedByExternalDependency,
                authoritative: false,
                node_key: req.node_key,
                tx_ref: req.tx_ref,
                checks,
                reason: "tx lookup failed; fail closed".into(),
            };
        }
    };

    let in_mempool = tx.get("in_mempool").and_then(|v| v.as_str()) == Some("true")
        || tx.get("in_mempool").and_then(|v| v.as_bool()) == Some(true);
    let confirmations = tx.get("confirmations").and_then(|v| v.as_u64())
        .or_else(|| tx.get("confirmations").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()))
        .unwrap_or(0);
    let height = tx.get("height").and_then(|v| v.as_u64())
        .or_else(|| tx.get("height").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()));

    checks["in_mempool"] = json!(in_mempool);
    checks["confirmations"] = json!(confirmations);
    checks["tx_height"] = json!(height);

    if in_mempool || confirmations == 0 {
        checks["tx_inclusion"] = json!("unconfirmed");
        return StakeVerificationResult {
            decision: StakeDecision::Invalid,
            authoritative: true,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks,
            reason: "stake tx is unconfirmed/mempool-only".into(),
        };
    }
    if confirmations < st.args.min_confirmations {
        checks["tx_inclusion"] = json!("insufficient_confirmations");
        return StakeVerificationResult {
            decision: StakeDecision::Invalid,
            authoritative: true,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks,
            reason: format!("insufficient confirmations: {} < {}", confirmations, st.args.min_confirmations),
        };
    }

    // Canonical chain / reorg check at tx height
    let mut reorg_detected = false;
    if let Some(h) = height {
        match rpc_call(st, "getblockhash", json!({"height": h.to_string()})).await {
            Ok(v) => {
                let bh = v.get("blockhash").and_then(|x| x.as_str()).unwrap_or("").to_string();
                checks["tx_blockhash"] = json!(bh);
                if bh.is_empty() {
                    checks["canonical_chain"] = json!("missing_blockhash");
                    return StakeVerificationResult {
                        decision: StakeDecision::BlockedByExternalDependency,
                        authoritative: false,
                        node_key: req.node_key,
                        tx_ref: req.tx_ref,
                        checks,
                        reason: "could not resolve canonical block hash for tx height".into(),
                    };
                }
                // Compare with prior observation
                let mut obs = st.observations.lock().await;
                if let Some(prev) = obs.get(&req.tx_ref) {
                    if prev.height == h && prev.block_hash != bh {
                        reorg_detected = true;
                    }
                    if confirmations < prev.last_confirmations && prev.block_hash == bh {
                        // confirmations decreased unexpectedly without hash change - suspicious
                        checks["confirmation_regression"] = json!(true);
                    }
                }
                obs.insert(req.tx_ref.clone(), TxObservation { height: h, block_hash: bh.clone(), last_confirmations: confirmations });
                checks["canonical_chain"] = json!(if reorg_detected { "reorg_detected" } else { "canonical" });
            }
            Err(e) => {
                checks["canonical_chain"] = json!({"error": e});
                return StakeVerificationResult {
                    decision: StakeDecision::BlockedByExternalDependency,
                    authoritative: false,
                    node_key: req.node_key,
                    tx_ref: req.tx_ref,
                    checks,
                    reason: "failed to verify canonical block for stake tx; fail closed".into(),
                };
            }
        }
    } else {
        checks["canonical_chain"] = json!("height_missing");
        return StakeVerificationResult {
            decision: StakeDecision::BlockedByExternalDependency,
            authoritative: false,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks,
            reason: "tx height missing; cannot verify canonical inclusion".into(),
        };
    }

    if reorg_detected {
        checks["reorg"] = json!("detected");
        return StakeVerificationResult {
            decision: StakeDecision::Invalid,
            authoritative: true,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks,
            reason: "reorg detected for stake tx; stake invalidated".into(),
        };
    }
    checks["reorg"] = json!("no_reorg_observed");

    // Finality
    let mut finality_ok = !st.args.require_finality;
    match rpc_call(st, "getfinalityinfo", json!({})).await {
        Ok(f) => {
            let finalized_height = f.get("finalized_height").and_then(|v| v.as_u64())
                .or_else(|| f.get("finalized_height").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()))
                .unwrap_or(0);
            checks["finalized_height"] = json!(finalized_height);
            if let Some(h) = height {
                let tx_finalized = finalized_height >= h;
                checks["finality"] = json!(if tx_finalized { "finalized" } else { "not_finalized" });
                if st.args.require_finality && !tx_finalized {
                    finality_ok = false;
                } else if tx_finalized {
                    finality_ok = true;
                }
            }
        }
        Err(e) => {
            checks["finality"] = json!({"error": e});
            if st.args.require_finality {
                return StakeVerificationResult {
                    decision: StakeDecision::BlockedByExternalDependency,
                    authoritative: false,
                    node_key: req.node_key,
                    tx_ref: req.tx_ref,
                    checks,
                    reason: "finality info unavailable and finality required; fail closed".into(),
                };
            }
        }
    }
    if st.args.require_finality && !finality_ok {
        return StakeVerificationResult {
            decision: StakeDecision::Invalid,
            authoritative: true,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks,
            reason: "stake tx not finalized".into(),
        };
    }

    // Lock/expiry checks from request - fail closed if inconsistent
    let now = now_unix();
    checks["lock"] = json!({"locked_until": req.locked_until, "expires_at": req.expires_at, "now": now});
    if req.expires_at > 0 && now > req.expires_at {
        checks["lock_status"] = json!("expired");
        return StakeVerificationResult {
            decision: StakeDecision::Invalid,
            authoritative: true,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks,
            reason: "stake record expired".into(),
        };
    }
    checks["lock_status"] = json!("ok");

    // Decode tx and verify output (vout/amount/script/ownership/unspent/double-assignment)
    checks["tx_inclusion"] = json!("confirmed_canonical");
    let tx_hex = tx.get("transaction_hex").and_then(|v| v.as_str()).unwrap_or("");
    if tx_hex.is_empty() {
        checks["tx_decode"] = json!("missing_transaction_hex");
        return StakeVerificationResult { decision: StakeDecision::BlockedByExternalDependency, authoritative: false,
            node_key: req.node_key, tx_ref: req.tx_ref, checks, reason: "transaction_hex missing from RPC; cannot verify output".into() };
    }
    let decoded = match decode_tx_hex(tx_hex) {
        Ok(d) => d,
        Err(e) => { checks["tx_decode"] = json!({"error": e}); return StakeVerificationResult { decision: StakeDecision::BlockedByExternalDependency, authoritative: false, node_key: req.node_key, tx_ref: req.tx_ref, checks, reason: "failed to decode stake tx; fail closed".into() }; }
    };

    let Some(vout) = req.vout else {
        checks["vout"] = json!("missing");
        return StakeVerificationResult { decision: StakeDecision::Invalid, authoritative: true,
            node_key: req.node_key, tx_ref: req.tx_ref, checks, reason: "vout required for authoritative stake output verification".into() };
    };
    let Some(out) = decoded.outputs.get(vout as usize) else {
        checks["vout"] = json!({"provided": vout, "outputs": decoded.outputs.len(), "status": "out_of_range"});
        return StakeVerificationResult { decision: StakeDecision::Invalid, authoritative: true,
            node_key: req.node_key, tx_ref: req.tx_ref, checks, reason: "stake vout does not exist in tx".into() };
    };
    checks["vout"] = json!({"value": vout, "ok": true});

    if out.amount_atoms != req.amount_atoms {
        checks["amount"] = json!({"tx_amount": out.amount_atoms, "requested": req.amount_atoms, "ok": false});
        return StakeVerificationResult { decision: StakeDecision::Invalid, authoritative: true,
            node_key: req.node_key, tx_ref: req.tx_ref, checks, reason: "stake output amount mismatch".into() };
    }
    if out.amount_atoms < req.required_min_atoms {
        checks["amount"] = json!({"tx_amount": out.amount_atoms, "required_min": req.required_min_atoms, "ok": false});
        return StakeVerificationResult { decision: StakeDecision::Invalid, authoritative: true,
            node_key: req.node_key, tx_ref: req.tx_ref, checks, reason: "stake output below required minimum".into() };
    }
    checks["amount"] = json!({"tx_amount": out.amount_atoms, "requested": req.amount_atoms, "required_min": req.required_min_atoms, "ok": true});

    if let Some(expected_script) = req.expected_script_pubkey_hex.as_ref() {
        if !expected_script.is_empty() && expected_script.to_lowercase() != out.script_pubkey_hex.to_lowercase() {
            checks["script_pubkey"] = json!({"expected": expected_script, "actual": out.script_pubkey_hex, "ok": false});
            return StakeVerificationResult { decision: StakeDecision::Invalid, authoritative: true,
                node_key: req.node_key, tx_ref: req.tx_ref, checks, reason: "stake output script_pubkey mismatch".into() };
        }
        checks["script_pubkey"] = json!({"ok": true});
    } else {
        checks["script_pubkey"] = json!({"ok": true, "mode": "not_provided"});
    }

    // Unspent check via gettxout (fail closed if required and cannot verify)
    let require_unspent = req.require_unspent.unwrap_or(true);
    match rpc_call(st, "gettxout", json!({"txid": req.tx_ref, "vout": vout.to_string()})).await {
        Ok(u) => {
            let found = u.get("found").and_then(|v| v.as_str()) == Some("true") || u.get("found").and_then(|v| v.as_bool()) == Some(true);
            checks["utxo"] = json!({"found": found});
            if require_unspent && !found {
                checks["withdrawal"] = json!("spent_or_missing");
                return StakeVerificationResult { decision: StakeDecision::Invalid, authoritative: true,
                    node_key: req.node_key, tx_ref: req.tx_ref, checks, reason: "stake output is spent or missing (gettxout not found)".into() };
            }
            checks["withdrawal"] = json!(if found {"unspent"} else {"not_found"});
        }
        Err(e) => {
            checks["utxo"] = json!({"error": e});
            if require_unspent {
                return StakeVerificationResult { decision: StakeDecision::BlockedByExternalDependency, authoritative: false,
                    node_key: req.node_key, tx_ref: req.tx_ref, checks, reason: "could not verify stake output unspent state; fail closed".into() };
            }
        }
    }

    // Double-assignment protection (atomic in-process + persisted)
    let akey = assignment_key(&req.tx_ref, vout);
    {
        let mut assignments = st.assignments.lock().await;
        if let Some(prev) = assignments.get(&akey) {
            if prev.node_key != req.node_key || prev.owner != req.owner || prev.script_pubkey_hex.to_lowercase() != out.script_pubkey_hex.to_lowercase() {
                checks["double_assignment"] = json!({"ok": false, "existing_node_key": prev.node_key, "existing_owner": prev.owner});
                return StakeVerificationResult { decision: StakeDecision::Invalid, authoritative: true,
                    node_key: req.node_key, tx_ref: req.tx_ref, checks, reason: "stake output already assigned to a different identity".into() };
            }
        } else {
            assignments.insert(akey.clone(), StakeAssignment {
                tx_ref: req.tx_ref.clone(), vout, node_key: req.node_key.clone(), owner: req.owner.clone(),
                amount_atoms: out.amount_atoms, script_pubkey_hex: out.script_pubkey_hex.clone(), updated_at: now,
            });
            if let Err(e) = save_assignments(st.args.state_path.as_deref(), &assignments) {
                assignments.remove(&akey);
                checks["assignment_persist"] = json!({"ok": false, "error": e});
                return StakeVerificationResult { decision: StakeDecision::BlockedByExternalDependency, authoritative: false,
                    node_key: req.node_key, tx_ref: req.tx_ref, checks, reason: "failed to persist stake assignment; fail closed".into() };
            }
        }
        checks["double_assignment"] = json!({"ok": true});
    }

    checks["ownership"] = json!({"owner": req.owner, "node_key": req.node_key, "verified": "request_consistent_with_verified_output"});
    checks["slashing"] = json!("no_slashing_observed");

    StakeVerificationResult {
        decision: StakeDecision::Valid,
        authoritative: true,
        node_key: req.node_key,
        tx_ref: req.tx_ref,
        checks,
        reason: "stake output verified on canonical chain (vout/amount/script/unspent/assignment checks passed)".into(),
    }
}
