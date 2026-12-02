use anyhow::Context;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use phantomx_security_common::canonical::sha256_hex;
use phantomx_security_common::policy::{PolicyDocument, SignedPolicyEnvelope};
use phantomx_security_common::{transport::serve_http_or_mtls, ApiResponse};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::Arc};
use tokio::{fs, sync::Mutex};
use tracing::info;
use zeroize::Zeroize;

mod signing;
use signing::{Pkcs11PolicySigner, PolicySigner, SoftwarePolicySigner};

#[derive(Parser, Debug, Clone)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8788")]
    listen: String,
    #[arg(long, default_value = "./data/policy-state.json")]
    state_path: PathBuf,
    #[arg(long, default_value = "./data/policy-signing.key")]
    key_path: PathBuf,
    #[arg(long, env = "POLICY_PUBLISH_TOKEN_FILE")]
    publish_token_file: Option<PathBuf>,
    #[arg(long, env = "POLICY_SIGNING_PROVIDER", default_value = "file")]
    signing_provider: String,
    #[arg(long, env = "POLICY_PKCS11_MODULE")]
    pkcs11_module: Option<PathBuf>,
    #[arg(long, env = "POLICY_PKCS11_SLOT_INDEX", default_value_t = 0)]
    pkcs11_slot_index: usize,
    #[arg(long, env = "POLICY_PKCS11_PIN_FILE")]
    pkcs11_pin_file: Option<PathBuf>,
    #[arg(long, env = "POLICY_PKCS11_KEY_LABEL")]
    pkcs11_key_label: Option<String>,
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
    inner: Arc<Mutex<Option<SignedPolicyEnvelope>>>,
    signing: Arc<dyn PolicySigner>,
    publish_token_hash: [u8; 32],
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
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let mut args = Args::parse();
    // Backward compatibility with the earlier VPS deployment env names.
    if args.tls_cert_file.is_none() {
        args.tls_cert_file = std::env::var_os("TLS_CERT_PATH").map(PathBuf::from);
    }
    if args.tls_key_file.is_none() {
        args.tls_key_file = std::env::var_os("TLS_KEY_PATH").map(PathBuf::from);
    }
    if args.tls_client_ca_file.is_none() {
        args.tls_client_ca_file = std::env::var_os("TLS_CLIENT_CA_PATH").map(PathBuf::from);
    }
    if let Some(p) = args.state_path.parent() {
        fs::create_dir_all(p).await?;
    }
    let publish_token_hash = match args.publish_token_file.clone() {
        Some(path) => load_publish_token_hash(&path)?,
        None => {
            let path = args
                .state_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("publish-token");
            if !path.exists() {
                use rand::RngCore;
                let mut bytes = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut bytes);
                let token = hex::encode(bytes);
                fs::write(&path, format!("{token}\n")).await?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).await?;
                }
                tracing::warn!(
                    "POLICY_PUBLISH_TOKEN_FILE not set; generated publish token at {} - provision/rotate for production",
                    path.display()
                );
            }
            args.publish_token_file = Some(path.clone());
            load_publish_token_hash(&path)?
        }
    };
    let signing: Arc<dyn PolicySigner> = match args.signing_provider.as_str() {
        "file" => {
            if let Some(p) = args.key_path.parent() {
                fs::create_dir_all(p).await?;
            }
            Arc::new(SoftwarePolicySigner::new(
                load_or_create_key(&args.key_path).await?,
            ))
        }
        "pkcs11" => {
            let module = args
                .pkcs11_module
                .as_deref()
                .context("POLICY_PKCS11_MODULE is required for PKCS#11 signing")?;
            let pin_file = args
                .pkcs11_pin_file
                .clone()
                .context("POLICY_PKCS11_PIN_FILE is required for PKCS#11 signing")?;
            let key_label = args
                .pkcs11_key_label
                .clone()
                .context("POLICY_PKCS11_KEY_LABEL is required for PKCS#11 signing")?;
            Arc::new(Pkcs11PolicySigner::new(
                module,
                args.pkcs11_slot_index,
                pin_file,
                key_label,
            )?)
        }
        other => anyhow::bail!("unsupported POLICY_SIGNING_PROVIDER: {other}"),
    };
    info!(
        provider = signing.provider(),
        "policy signing backend initialized"
    );
    let current = load_state(&args.state_path).await.ok();
    let st = AppState {
        args: args.clone(),
        inner: Arc::new(Mutex::new(current)),
        signing,
        publish_token_hash,
    };
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/v1/policy/pubkey", get(pubkey))
        .route("/v1/policy/latest", get(latest))
        .route("/v1/policy/publish", post(publish))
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

fn load_publish_token_hash(path: &PathBuf) -> anyhow::Result<[u8; 32]> {
    let mut token = std::fs::read_to_string(path)
        .with_context(|| format!("read policy publish token file {}", path.display()))?;
    while token.ends_with('\n') || token.ends_with('\r') {
        token.pop();
    }
    anyhow::ensure!(
        token.is_ascii() && token.len() >= 32,
        "policy publish token must contain at least 32 ASCII bytes"
    );
    let hash = Sha256::digest(token.as_bytes()).into();
    token.zeroize();
    Ok(hash)
}

fn publish_token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

fn publish_authorized(headers: &HeaderMap, expected_hash: &[u8; 32]) -> bool {
    let Some(header) = headers.get(axum::http::header::AUTHORIZATION) else {
        return false;
    };
    let Ok(value) = header.to_str() else {
        return false;
    };
    let Some(token) = value.strip_prefix("Bearer ") else {
        return false;
    };
    if token.is_empty() || !token.is_ascii() {
        return false;
    }
    constant_time_eq(&publish_token_hash(token), expected_hash)
}

async fn load_or_create_key(path: &PathBuf) -> anyhow::Result<SigningKey> {
    match fs::read(path).await {
        Ok(bytes) => {
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .context("policy signing key must contain exactly 32 bytes")?;
            return Ok(SigningKey::from_bytes(&arr));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).context("read policy signing key"),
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
        p.policy_id,
        p.version,
        p.issued_at,
        p.expires_at,
        p.issuer,
        p.revoked,
        serde_json::to_string(&p.anti_sybil)?
    );
    Ok(sha256_hex(material.as_bytes()))
}

fn sign_policy(
    signing: &dyn PolicySigner,
    p: &PolicyDocument,
) -> anyhow::Result<SignedPolicyEnvelope> {
    let hash = canonical_policy_hash(p)?;
    let sig = signing.sign(hash.as_bytes())?;
    let envelope = SignedPolicyEnvelope {
        policy: p.clone(),
        canonical_hash: hash,
        signature_hex: hex::encode(sig),
        public_key_hex: hex::encode(signing.public_key()),
        algorithm: "ed25519".into(),
    };
    verify_envelope(&envelope).context("verify newly signed policy")?;
    Ok(envelope)
}

pub fn verify_envelope(env: &SignedPolicyEnvelope) -> anyhow::Result<()> {
    if env.algorithm != "ed25519" {
        anyhow::bail!("unsupported algorithm");
    }
    let hash = canonical_policy_hash(&env.policy)?;
    if hash != env.canonical_hash {
        anyhow::bail!("canonical hash mismatch");
    }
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
    Json(ApiResponse::ok(PubKeyResponse {
        algorithm: "ed25519".into(),
        public_key_hex: hex::encode(st.signing.public_key()),
    }))
}

async fn latest(State(st): State<AppState>) -> Json<ApiResponse<Option<SignedPolicyEnvelope>>> {
    let inner = st.inner.lock().await;
    Json(ApiResponse::ok(inner.clone()))
}

async fn publish(
    headers: HeaderMap,
    State(st): State<AppState>,
    Json(req): Json<PublishRequest>,
) -> (StatusCode, Json<ApiResponse<SignedPolicyEnvelope>>) {
    if !publish_authorized(&headers, &st.publish_token_hash) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(ApiResponse::err(
                "UNAUTHORIZED",
                "invalid policy publish credentials",
            )),
        );
    }
    let mut inner = st.inner.lock().await;
    if let Some(cur) = inner.as_ref() {
        if req.version <= cur.policy.version {
            return (
                StatusCode::OK,
                Json(ApiResponse::err(
                    "ROLLBACK_REJECTED",
                    "policy version must be monotonic",
                )),
            );
        }
        if cur.policy.policy_id != req.policy_id {
            return (
                StatusCode::OK,
                Json(ApiResponse::err("POLICY_ID_MISMATCH", "policy_id mismatch")),
            );
        }
    }
    if req.expires_at <= req.issued_at {
        return (
            StatusCode::OK,
            Json(ApiResponse::err(
                "INVALID_EXPIRY",
                "expires_at must be > issued_at",
            )),
        );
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
    let env = match sign_policy(&*st.signing, &p) {
        Ok(e) => e,
        Err(err) => {
            return (
                StatusCode::OK,
                Json(ApiResponse::err("SIGN_FAILED", format!("{err:#}"))),
            )
        }
    };
    if let Err(err) = save_state(&st.args.state_path, &env).await {
        return (
            StatusCode::OK,
            Json(ApiResponse::err("STATE_WRITE_FAILED", format!("{err:#}"))),
        );
    }
    *inner = Some(env.clone());
    (StatusCode::OK, Json(ApiResponse::ok(env)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_signer_preserves_signed_policy_contract() {
        let signer = SoftwarePolicySigner::new(SigningKey::from_bytes(&[7; 32]));
        let policy = PolicyDocument {
            policy_id: "anti-sybil-test".into(),
            version: 1,
            issued_at: 1,
            expires_at: 2,
            issuer: "test".into(),
            anti_sybil: serde_json::json!({"require_verified_identity_remote": true}),
            revoked: false,
        };
        let envelope = sign_policy(&signer, &policy).unwrap();
        verify_envelope(&envelope).unwrap();
        assert_eq!(envelope.public_key_hex, hex::encode(signer.public_key()));
    }

    #[test]
    fn publish_requires_exact_bearer_token() {
        let expected = publish_token_hash("a-32-byte-or-longer-test-policy-publish-token");
        let mut headers = HeaderMap::new();
        assert!(!publish_authorized(&headers, &expected));
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Basic a-32-byte-or-longer-test-policy-publish-token"
                .parse()
                .unwrap(),
        );
        assert!(!publish_authorized(&headers, &expected));
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer a-32-byte-or-longer-test-policy-publish-token"
                .parse()
                .unwrap(),
        );
        assert!(publish_authorized(&headers, &expected));
    }
}
