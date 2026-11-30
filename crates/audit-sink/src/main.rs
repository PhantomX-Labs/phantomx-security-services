use axum::{extract::State, routing::{get, post}, Json, Router};
use clap::Parser;
use phantomx_security_common::audit::{AuditAppendRequest, AuditAppendResponse, AuditState};
use phantomx_security_common::canonical::{canonical_event_material, sha256_hex};
use phantomx_security_common::ApiResponse;
use serde::Serialize;
use std::{path::PathBuf, sync::Arc};
use tokio::{fs, sync::Mutex};
use tracing::{info, warn};

#[derive(Parser, Debug, Clone)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: String,
    #[arg(long, default_value = "./data/audit-log.jsonl")]
    log_path: PathBuf,
    #[arg(long, default_value = "./data/audit-state.json")]
    state_path: PathBuf,
}

#[derive(Clone)]
struct AppState {
    args: Args,
    inner: Arc<Mutex<AuditState>>,
}

#[derive(Serialize)]
struct Health {
    status: String,
    last_seq: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();
    let args = Args::parse();
    if let Some(parent) = args.log_path.parent() { fs::create_dir_all(parent).await?; }
    if let Some(parent) = args.state_path.parent() { fs::create_dir_all(parent).await?; }
    let state = load_state(&args.state_path).await.unwrap_or_default();
    let app_state = AppState { args: args.clone(), inner: Arc::new(Mutex::new(state)) };
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/v1/audit/append", post(append))
        .with_state(app_state);
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    info!("audit-sink listening on {}", args.listen);
    axum::serve(listener, app).await?;
    Ok(())
}

async fn load_state(path: &PathBuf) -> anyhow::Result<AuditState> {
    let bytes = fs::read(path).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

async fn save_state(path: &PathBuf, state: &AuditState) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    let bytes = serde_json::to_vec_pretty(state)?;
    fs::write(&tmp, bytes).await?;
    fs::rename(tmp, path).await?;
    Ok(())
}

async fn health(State(st): State<AppState>) -> Json<ApiResponse<Health>> {
    let inner = st.inner.lock().await;
    Json(ApiResponse::ok(Health { status: "ok".into(), last_seq: inner.last_seq }))
}

async fn append(State(st): State<AppState>, Json(req): Json<AuditAppendRequest>) -> Json<ApiResponse<AuditAppendResponse>> {
    let mut inner = st.inner.lock().await;
    let e = &req.event;
    let expected_seq = inner.last_seq + 1;
    if e.seq != expected_seq {
        return Json(ApiResponse::err("BAD_SEQ", format!("expected seq {expected_seq}, got {}", e.seq)));
    }
    if e.prev_hash != inner.last_hash {
        return Json(ApiResponse::err("BAD_PREV_HASH", "prev_hash does not match sink state"));
    }
    let object_json = match serde_json::to_string(&e.object) {
        Ok(s) => s,
        Err(err) => return Json(ApiResponse::err("BAD_OBJECT", err.to_string())),
    };
    let material = canonical_event_material(e.seq, e.ts, &e.event_type, &e.actor, &e.action, &e.result, &object_json, &e.prev_hash);
    let expected_hash = sha256_hex(material.as_bytes());
    if e.event_hash != expected_hash {
        warn!("audit hash mismatch for seq {}", e.seq);
        return Json(ApiResponse::err("BAD_HASH", "event_hash mismatch"));
    }
    let line = match serde_json::to_string(&req) {
        Ok(s) => s + "\n",
        Err(err) => return Json(ApiResponse::err("SERIALIZE", err.to_string())),
    };
    let write_res: anyhow::Result<()> = async {
        use tokio::io::AsyncWriteExt;
        let mut f = fs::OpenOptions::new().create(true).append(true).open(&st.args.log_path).await?;
        f.write_all(line.as_bytes()).await?;
        f.flush().await?;
        Ok(())
    }.await;
    if let Err(err) = write_res {
        return Json(ApiResponse::err("DURABLE_WRITE_FAILED", format!("{err:#}")));
    }
    inner.last_seq = e.seq;
    inner.last_hash = e.event_hash.clone();
    if let Err(err) = save_state(&st.args.state_path, &inner).await {
        return Json(ApiResponse::err("STATE_WRITE_FAILED", format!("{err:#}")));
    }
    Json(ApiResponse::ok(AuditAppendResponse {
        accepted: true,
        seq: e.seq,
        event_hash: e.event_hash.clone(),
        message: "appended".into(),
    }))
}
