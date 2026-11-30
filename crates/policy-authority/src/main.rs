use anyhow::Context;
use axum::{extract::State, routing::{get, post}, Json, Router};
use clap::Parser;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey, Signature, Verifier};
use phantomx_security_common::canonical::sha256_hex;
use phantomx_security_common::policy::{PolicyDocument, SignedPolicyEnvelope};
use phantomx_security_common::ApiResponse;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc};
use tokio::{fs, sync::Mutex};
use tracing::info;

#[derive(Parser, Debug, Clone)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8788")]
    listen: String,
    #[arg(long, default_value = "./data/policy-state.json")]
    state_path: PathBuf,
    #[arg(long, default_value = "./data/policy-signing.key")]
    key_path: PathBuf,
}

#[derive(Clone)]
struct AppState {
    args: Args,
    inner: Arc<Mutex<Option<SignedPolicyEnvelope>>>,
    signing: Arc<SigningKey>,
}

#[derive(Deserialize)]
struct PublishRequest {
    pub policy_id: String,
    pub version: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub issuer: String,
    pub anti_sybil: serde_json::Value,
    pub revoked: bool,
}

#[derive(Serialize)]
struct PubKeyResponse {
    pub algorithm: String,
    pub public_key_hex: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();
    let args = Args::parse();
    if let Some(p) = args.state_path.parent() { fs::create_dir_all(p).await?; }
    if let Some(p) = args.key_path.parent() { fs::create_dir_all(p).await?; }
    let signing = load_or_create_key(&args.key_path).await?;
    let current = load_state(&args.state_path).await.ok();
    let st = AppState { args: args.clone(), inner: Arc::new(Mutex::new(current)), signing: Arc::new(signing) };
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/v1/policy/pubkey", get(pubkey))
        .route("/v1/policy/latest", get(latest))
        .route("/v1/policy/publish", post(publish))
        .with_state(st);
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    info!("policy-authority listening on {}", args.listen);
    axum::serve(listener, app).await?;
    Ok(())
}

async fn load_or_create_key(path: &PathBuf) -> anyhow::Result<SigningKey> {
    if let Ok(bytes) = fs::read(path).await {
        if bytes.len() == 32 {
            let arr: [u8; 32] = bytes.as_slice().try_into().unwrap();
            return Ok(SigningKey::from_bytes(&arr));
        }
    }
    let mut csprng = OsRng;
    let sk = SigningKey::generate(&mut csprng);
    fs::write(path, sk.to_bytes()).await?;
    Ok(sk)
}

async fn load_state(path: &PathBuf) -> anyhow::Result<SignedPolicyEnvelope> {
    let bytes = fs::read(path).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

async fn save_state(path: &PathBuf, env: &SignedPolicyEnvelope) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(env)?).await?;
    fs::rename(tmp, path).await?;
    Ok(())
}

fn canonical_policy_hash(p: &PolicyDocument) -> anyhow::Result<String> {
    // Deterministic field order
    let material = format!(
        "policy_id={}|version={}|issued_at={}|expires_at={}|issuer={}|revoked={}|anti_sybil={}",
        p.policy_id, p.version, p.issued_at, p.expires_at, p.issuer, p.revoked, serde_json::to_string(&p.anti_sybil)?
    );
    Ok(sha256_hex(material.as_bytes()))
}

fn sign_policy(signing: &SigningKey, p: &PolicyDocument) -> anyhow::Result<SignedPolicyEnvelope> {
    let hash = canonical_policy_hash(p)?;
    let sig = signing.sign(hash.as_bytes());
    let vk = VerifyingKey::from(signing);
    Ok(SignedPolicyEnvelope {
        policy: p.clone(),
        canonical_hash: hash,
        signature_hex: hex::encode(sig.to_bytes()),
        public_key_hex: hex::encode(vk.to_bytes()),
        algorithm: "ed25519".into(),
    })
}

pub fn verify_envelope(env: &SignedPolicyEnvelope) -> anyhow::Result<()> {
    if env.algorithm != "ed25519" { anyhow::bail!("unsupported algorithm"); }
    let hash = canonical_policy_hash(&env.policy)?;
    if hash != env.canonical_hash { anyhow::bail!("canonical hash mismatch"); }
    let pk_bytes = hex::decode(&env.public_key_hex)?;
    let sig_bytes = hex::decode(&env.signature_hex)?;
    let pk_arr: [u8; 32] = pk_bytes.as_slice().try_into().context("bad pubkey len")?;
    let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().context("bad sig len")?;
    let vk = VerifyingKey::from_bytes(&pk_arr)?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(hash.as_bytes(), &sig)?;
    Ok(())
}

async fn health() -> Json<ApiResponse<serde_json::Value>> {
    Json(ApiResponse::ok(serde_json::json!({"status":"ok"})))
}

async fn pubkey(State(st): State<AppState>) -> Json<ApiResponse<PubKeyResponse>> {
    let vk = VerifyingKey::from(&*st.signing);
    Json(ApiResponse::ok(PubKeyResponse { algorithm: "ed25519".into(), public_key_hex: hex::encode(vk.to_bytes()) }))
}

async fn latest(State(st): State<AppState>) -> Json<ApiResponse<Option<SignedPolicyEnvelope>>> {
    let inner = st.inner.lock().await;
    Json(ApiResponse::ok(inner.clone()))
}

async fn publish(State(st): State<AppState>, Json(req): Json<PublishRequest>) -> Json<ApiResponse<SignedPolicyEnvelope>> {
    let mut inner = st.inner.lock().await;
    if let Some(cur) = inner.as_ref() {
        if req.version <= cur.policy.version {
            return Json(ApiResponse::err("ROLLBACK_REJECTED", "policy version must be monotonic"));
        }
        if cur.policy.policy_id != req.policy_id {
            return Json(ApiResponse::err("POLICY_ID_MISMATCH", "policy_id mismatch"));
        }
    }
    if req.expires_at <= req.issued_at {
        return Json(ApiResponse::err("INVALID_EXPIRY", "expires_at must be > issued_at"));
    }
    let p = PolicyDocument {
        policy_id: req.policy_id,
        version: req.version,
        issued_at: req.issued_at,
        expires_at: req.expires_at,
        issuer: req.issuer,
        anti_sybil: req.anti_sybil,
        revoked: req.revoked,
    };
    let env = match sign_policy(&st.signing, &p) {
        Ok(e) => e,
        Err(err) => return Json(ApiResponse::err("SIGN_FAILED", format!("{err:#}"))),
    };
    if let Err(err) = save_state(&st.args.state_path, &env).await {
        return Json(ApiResponse::err("STATE_WRITE_FAILED", format!("{err:#}")));
    }
    *inner = Some(env.clone());
    Json(ApiResponse::ok(env))
}
