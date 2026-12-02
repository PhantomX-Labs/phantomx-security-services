use axum::{
    extract::State,
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use phantomx_security_common::stake::{
    StakeDecision, StakeVerificationRequest, StakeVerificationResult,
};
use phantomx_security_common::{transport::serve_http_or_mtls, ApiResponse};
use serde_json::json;
use std::path::PathBuf;

#[derive(Parser, Debug, Clone)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8789")]
    listen: String,
    /// Backend mode: unconfigured | static-records (NON-AUTHORITATIVE, test only)
    #[arg(long, default_value = "unconfigured")]
    backend: String,
    /// Path to static records JSON for static-records test backend.
    #[arg(long)]
    records_path: Option<String>,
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
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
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
    let st = AppState { args: args.clone() };
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/v1/stake/verify", post(verify))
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

async fn health(State(st): State<AppState>) -> Json<ApiResponse<serde_json::Value>> {
    Json(ApiResponse::ok(
        json!({"status":"ok","backend":st.args.backend,"authoritative":false}),
    ))
}

async fn verify(
    State(st): State<AppState>,
    Json(req): Json<StakeVerificationRequest>,
) -> Json<ApiResponse<StakeVerificationResult>> {
    // Default fail-closed: no authoritative on-chain/escrow backend configured.
    if st.args.backend == "unconfigured" {
        return Json(ApiResponse::ok(StakeVerificationResult {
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
        }));
    }

    if st.args.backend == "static-records" {
        // Explicitly NON-AUTHORITATIVE test backend. Never use for production stake eligibility.
        let Some(path) = st.args.records_path.as_ref() else {
            return Json(ApiResponse::err(
                "CONFIG",
                "records_path required for static-records backend",
            ));
        };
        let Ok(bytes) = std::fs::read(path) else {
            return Json(ApiResponse::err("IO", "failed to read records_path"));
        };
        let Ok(records) = serde_json::from_slice::<Vec<serde_json::Value>>(&bytes) else {
            return Json(ApiResponse::err("PARSE", "invalid records json"));
        };
        let found = records.iter().find(|r| {
            r.get("tx_ref").and_then(|v| v.as_str()) == Some(&req.tx_ref)
                && r.get("node_key").and_then(|v| v.as_str()) == Some(&req.node_key)
        });
        let Some(rec) = found else {
            return Json(ApiResponse::ok(StakeVerificationResult {
                decision: StakeDecision::Invalid,
                authoritative: false,
                node_key: req.node_key,
                tx_ref: req.tx_ref,
                checks: json!({"backend":"static-records","authoritative":false}),
                reason: "No matching static test record. NON-AUTHORITATIVE backend.".into(),
            }));
        };
        let finality = rec
            .get("finality_confirmed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let withdrawn = rec
            .get("withdrawn")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let slashed = rec
            .get("slashed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let amount = rec
            .get("amount_atoms")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let ok = finality && !withdrawn && !slashed && amount >= req.required_min_atoms;
        return Json(ApiResponse::ok(StakeVerificationResult {
            decision: if ok {
                StakeDecision::Unverifiable
            } else {
                StakeDecision::Invalid
            },
            authoritative: false,
            node_key: req.node_key,
            tx_ref: req.tx_ref,
            checks: json!({"backend":"static-records","authoritative":false,"finality_confirmed":finality,"withdrawn":withdrawn,"slashed":slashed,"amount_atoms":amount}),
            reason: if ok {
                "Static test record matches, but backend is NON-AUTHORITATIVE and cannot satisfy production stake eligibility.".into()
            } else {
                "Static test record invalid or insufficient. NON-AUTHORITATIVE backend.".into()
            },
        }));
    }

    Json(ApiResponse::err(
        "UNSUPPORTED_BACKEND",
        "unsupported backend mode; no authoritative verifier implemented",
    ))
}
