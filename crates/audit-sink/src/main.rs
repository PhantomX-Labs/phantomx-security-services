use axum::{
    extract::State,
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use phantomx_security_common::audit::{AuditAppendRequest, AuditAppendResponse, AuditState};
use phantomx_security_common::canonical::{canonical_event_material, sha256_hex};
use phantomx_security_common::{transport::serve_http_or_mtls, ApiResponse};
use serde::Serialize;
use std::{
    io::{ErrorKind, SeekFrom},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    fs,
    io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader},
    sync::Mutex,
};
use tracing::warn;

#[derive(Parser, Debug, Clone)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: String,
    #[arg(long, default_value = "./data/audit-log.jsonl")]
    log_path: PathBuf,
    #[arg(long, default_value = "./data/audit-state.json")]
    state_path: PathBuf,
    #[arg(long = "tls-cert-file", alias = "tls-cert", env = "SECURITY_TLS_CERT_FILE")]
    tls_cert_file: Option<PathBuf>,
    #[arg(long = "tls-key-file", alias = "tls-key", env = "SECURITY_TLS_KEY_FILE")]
    tls_key_file: Option<PathBuf>,
    #[arg(long = "tls-client-ca-file", alias = "tls-client-ca", env = "SECURITY_TLS_CLIENT_CA_FILE")]
    tls_client_ca_file: Option<PathBuf>,

    /// Archive backend: none | command. "s3-object-lock" is reserved; fails closed until configured with real provider credentials.
    #[arg(long, default_value = "none", env = "AUDIT_ARCHIVE_MODE")]
    archive_mode: String,
    /// Command executed for archive_mode=command. Receives JSON line on stdin. Must exit 0 on success.
    #[arg(long, env = "AUDIT_ARCHIVE_COMMAND")]
    archive_command: Option<String>,
    /// If true, append fails closed when archival fails.
    #[arg(long, default_value_t = false, env = "AUDIT_ARCHIVE_REQUIRED", num_args = 0..=1, default_missing_value = "true", value_parser = clap::builder::BoolishValueParser::new())]
    archive_required: bool,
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
    if let Some(parent) = args.log_path.parent() {
        fs::create_dir_all(parent).await?;
    }
    if let Some(parent) = args.state_path.parent() {
        fs::create_dir_all(parent).await?;
    }
    // A corrupt state or audit log must stop the sink instead of silently
    // resetting the hash chain. A missing state file is a fresh sink and is
    // recovered from the audit log when one exists.
    let state = load_state(&args.state_path, &args.log_path).await?;
    let app_state = AppState {
        args: args.clone(),
        inner: Arc::new(Mutex::new(state)),
    };
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/v1/audit/append", post(append))
        .with_state(app_state);
    serve_http_or_mtls(
        app,
        &args.listen,
        args.tls_cert_file.as_deref(),
        args.tls_key_file.as_deref(),
        args.tls_client_ca_file.as_deref(),
    )
    .await
}

fn genesis_hash() -> String {
    "0".repeat(64)
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_state(state: &AuditState) -> anyhow::Result<()> {
    if !is_lower_hex_64(&state.last_hash) {
        anyhow::bail!("audit state last_hash is not 64 lowercase hex characters");
    }
    if state.last_seq == 0 && state.last_hash != genesis_hash() {
        anyhow::bail!("audit state seq 0 must use the genesis hash");
    }
    Ok(())
}

fn event_hash(e: &phantomx_security_common::audit::AuditEvent) -> Result<String, serde_json::Error> {
    let object_json = serde_json::to_string(&e.object)?;
    let material = canonical_event_material(
        e.seq,
        e.ts,
        &e.event_type,
        &e.actor,
        &e.action,
        &e.result,
        &object_json,
        &e.prev_hash,
    );
    Ok(sha256_hex(material.as_bytes()))
}

async fn sync_parent_dir(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let parent = parent.to_path_buf();
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            std::fs::File::open(&parent)?.sync_all()?;
            Ok(())
        })
        .await??;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

async fn load_state(state_path: &Path, log_path: &Path) -> anyhow::Result<AuditState> {
    let mut state = match fs::read(state_path).await {
        Ok(bytes) => {
            let parsed: AuditState = serde_json::from_slice(&bytes).map_err(|err| {
                anyhow::anyhow!("invalid audit state {}: {err}", state_path.display())
            })?;
            validate_state(&parsed)?;
            parsed
        }
        Err(err) if err.kind() == ErrorKind::NotFound => AuditState::default(),
        Err(err) => return Err(err.into()),
    };

    let log_len = match fs::metadata(log_path).await {
        Ok(meta) => meta.len(),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if state.last_seq != 0 {
                anyhow::bail!(
                    "audit log {} is missing while state records seq {}",
                    log_path.display(),
                    state.last_seq
                );
            }
            return Ok(state);
        }
        Err(err) => return Err(err.into()),
    };
    if log_len == 0 {
        if state.last_seq != 0 {
            anyhow::bail!(
                "audit log {} is empty while state records seq {}",
                log_path.display(),
                state.last_seq
            );
        }
        return Ok(state);
    }

    // Recover complete records that were appended to the log but not yet
    // reflected in the state file (for example, a crash between log fsync and
    // state fsync). A partial trailing write is truncated first.
    truncate_incomplete_tail(log_path).await?;
    replay_log(log_path, &mut state).await?;
    Ok(state)
}

async fn truncate_incomplete_tail(path: &Path) -> anyhow::Result<()> {
    let len = fs::metadata(path).await?.len();
    if len == 0 {
        return Ok(());
    }
    const TAIL: u64 = 64 * 1024;
    let read_len = len.min(TAIL);
    let mut f = fs::File::open(path).await?;
    f.seek(SeekFrom::End(-(read_len as i64))).await?;
    let mut buf = vec![0u8; read_len as usize];
    f.read_exact(&mut buf).await?;
    if buf.last() == Some(&b'\n') {
        return Ok(());
    }
    let complete_len = match buf.iter().rposition(|b| *b == b'\n') {
        Some(pos) => len - read_len + pos as u64 + 1,
        None if read_len < len => {
            anyhow::bail!("audit log has an incomplete record larger than {TAIL} bytes")
        }
        None => 0,
    };
    let f = fs::OpenOptions::new().write(true).open(path).await?;
    f.set_len(complete_len).await?;
    f.sync_all().await?;
    drop(f);
    sync_parent_dir(path).await?;
    warn!("truncated incomplete trailing audit record to {complete_len} bytes");
    Ok(())
}

async fn replay_log(path: &Path, state: &mut AuditState) -> anyhow::Result<()> {
    let file = fs::File::open(path).await?;
    let mut lines = BufReader::new(file).lines();
    let mut line_no = 0usize;
    let mut max_seen = 0u64;
    while let Some(line) = lines.next_line().await? {
        line_no += 1;
        if line.trim().is_empty() {
            continue;
        }
        let req: AuditAppendRequest = serde_json::from_str(&line)
            .map_err(|err| anyhow::anyhow!("invalid audit log line {line_no}: {err}"))?;
        let e = &req.event;
        max_seen = max_seen.max(e.seq);
        if e.seq <= state.last_seq {
            continue;
        }
        if e.seq != state.last_seq + 1 {
            anyhow::bail!(
                "audit log sequence gap at line {line_no}: expected {}, got {}",
                state.last_seq + 1,
                e.seq
            );
        }
        if e.prev_hash != state.last_hash {
            anyhow::bail!("audit log prev_hash mismatch at line {line_no}");
        }
        let expected = event_hash(e)
            .map_err(|err| anyhow::anyhow!("invalid audit log object at line {line_no}: {err}"))?;
        if e.event_hash != expected {
            anyhow::bail!("audit log event_hash mismatch at line {line_no}");
        }
        state.last_seq = e.seq;
        state.last_hash = e.event_hash.clone();
    }
    if max_seen < state.last_seq {
        anyhow::bail!(
            "audit state records seq {} but the audit log ends at seq {}",
            state.last_seq,
            max_seen
        );
    }
    Ok(())
}

async fn save_state(path: &Path, state: &AuditState) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    let bytes = serde_json::to_vec_pretty(state)?;
    let mut f = fs::File::create(&tmp).await?;
    f.write_all(&bytes).await?;
    f.sync_all().await?;
    drop(f);
    fs::rename(&tmp, path).await?;
    sync_parent_dir(path).await?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppendKind {
    New,
    Duplicate,
}

fn validate_append(
    state: &AuditState,
    req: &AuditAppendRequest,
) -> Result<AppendKind, (String, String)> {
    let e = &req.event;
    let expected_hash = event_hash(e)
        .map_err(|err| ("BAD_OBJECT".to_string(), err.to_string()))?;

    // An exact retry of the last accepted event is acknowledged idempotently.
    // The recomputed hash must match both the claimed hash and the sink state,
    // so a conflicting event with the same sequence is still rejected.
    if e.seq == state.last_seq {
        if e.event_hash == expected_hash && e.event_hash == state.last_hash {
            return Ok(AppendKind::Duplicate);
        }
        return Err((
            "BAD_SEQ".to_string(),
            format!("sequence {} already accepted with different content", e.seq),
        ));
    }
    let expected_seq = state
        .last_seq
        .checked_add(1)
        .ok_or_else(|| ("BAD_SEQ".to_string(), "audit sequence overflow".to_string()))?;
    if e.seq != expected_seq {
        return Err((
            "BAD_SEQ".to_string(),
            format!("expected seq {expected_seq}, got {}", e.seq),
        ));
    }
    if e.prev_hash != state.last_hash {
        return Err((
            "BAD_PREV_HASH".to_string(),
            "prev_hash does not match sink state".to_string(),
        ));
    }
    if e.event_hash != expected_hash {
        return Err(("BAD_HASH".to_string(), "event_hash mismatch".to_string()));
    }
    Ok(AppendKind::New)
}

async fn health(State(st): State<AppState>) -> Json<ApiResponse<Health>> {
    let inner = st.inner.lock().await;
    Json(ApiResponse::ok(Health {
        status: "ok".into(),
        last_seq: inner.last_seq,
    }))
}

async fn archive_event(st: &AppState, line: &str) -> anyhow::Result<()> {
    match st.args.archive_mode.as_str() {
        "none" => Ok(()),
        "command" => {
            let cmd = st.args.archive_command.as_deref().ok_or_else(|| anyhow::anyhow!("AUDIT_ARCHIVE_COMMAND required for archive_mode=command"))?;
            let mut child = tokio::process::Command::new("sh")
                .arg("-lc")
                .arg(cmd)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(line.as_bytes()).await?;
                stdin.shutdown().await?;
            }
            let out = child.wait_with_output().await?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                anyhow::bail!("archive command failed: {}", stderr.chars().take(300).collect::<String>());
            }
            Ok(())
        }
        "s3-object-lock" => {
            anyhow::bail!("archive_mode=s3-object-lock is not configured: requires WORM-capable object storage credentials and Object Lock configuration (BLOCKED_EXTERNAL)")
        }
        other => anyhow::bail!("unsupported archive_mode={other}"),
    }
}

async fn append(
    State(st): State<AppState>,
    Json(req): Json<AuditAppendRequest>,
) -> Json<ApiResponse<AuditAppendResponse>> {
    let mut inner = st.inner.lock().await;
    let kind = match validate_append(&inner, &req) {
        Ok(kind) => kind,
        Err((code, message)) => {
            if code == "BAD_HASH" {
                warn!("audit hash mismatch for seq {}", req.event.seq);
            }
            return Json(ApiResponse::err(code, message));
        }
    };
    let e = &req.event;
    if kind == AppendKind::Duplicate {
        return Json(ApiResponse::ok(AuditAppendResponse {
            accepted: true,
            seq: e.seq,
            event_hash: e.event_hash.clone(),
            message: "duplicate".into(),
        }));
    }
    let line = match serde_json::to_string(&req) {
        Ok(s) => s + "\n",
        Err(err) => return Json(ApiResponse::err("SERIALIZE", err.to_string())),
    };
    let write_res: anyhow::Result<()> = async {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&st.args.log_path)
            .await?;
        f.write_all(line.as_bytes()).await?;
        f.sync_all().await?;
        Ok(())
    }
    .await;
    if let Err(err) = write_res {
        return Json(ApiResponse::err("DURABLE_WRITE_FAILED", format!("{err:#}")));
    }
    if let Err(err) = sync_parent_dir(&st.args.log_path).await {
        return Json(ApiResponse::err("DURABLE_WRITE_FAILED", format!("{err:#}")));
    }
    // Archive before advancing durable state. If archive_required is true and
    // archival fails, fail closed (no state advance). The log line may exist;
    // restart recovery and operators must reconcile archive/log continuity.
    if st.args.archive_mode != "none" {
        if let Err(err) = archive_event(&st, &line).await {
            warn!("audit archive failed seq={} err={err:#}", e.seq);
            if st.args.archive_required {
                return Json(ApiResponse::err("ARCHIVE_FAILED", format!("{err:#}")));
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use phantomx_security_common::audit::AuditEvent;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "phantomx-audit-sink-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_event(seq: u64, prev: &str) -> AuditEvent {
        let mut e = AuditEvent {
            seq,
            ts: 100 + seq,
            event_type: "AUDIT".into(),
            actor: "actor".into(),
            action: "append".into(),
            result: "OK".into(),
            object: serde_json::json!({"k": "v"}),
            prev_hash: prev.into(),
            event_hash: String::new(),
        };
        e.event_hash = event_hash(&e).unwrap();
        e
    }

    fn req(e: AuditEvent) -> AuditAppendRequest {
        AuditAppendRequest {
            source: "test".into(),
            event: e,
        }
    }

    fn write_line(path: &Path, e: &AuditEvent) {
        let mut line = serde_json::to_string(&req(e.clone())).unwrap();
        line.push('\n');
        let mut existing = std::fs::read_to_string(path).unwrap_or_default();
        existing.push_str(&line);
        std::fs::write(path, existing).unwrap();
    }

    #[test]
    fn duplicate_last_event_is_idempotent() {
        let state = AuditState::default();
        let e = make_event(1, &state.last_hash);
        assert_eq!(
            validate_append(&state, &req(e.clone())).unwrap(),
            AppendKind::New
        );
        let advanced = AuditState {
            last_seq: 1,
            last_hash: e.event_hash.clone(),
        };
        assert_eq!(
            validate_append(&advanced, &req(e)).unwrap(),
            AppendKind::Duplicate
        );
    }

    #[test]
    fn conflicting_duplicate_and_bad_chain_are_rejected() {
        let e1 = make_event(1, &genesis_hash());
        let state = AuditState {
            last_seq: 1,
            last_hash: e1.event_hash.clone(),
        };

        let mut conflicting = e1.clone();
        conflicting.event_hash = "a".repeat(64);
        assert_eq!(
            validate_append(&state, &req(conflicting)).unwrap_err().0,
            "BAD_SEQ"
        );

        let wrong_prev = make_event(2, &"f".repeat(64));
        assert_eq!(
            validate_append(&state, &req(wrong_prev)).unwrap_err().0,
            "BAD_PREV_HASH"
        );

        let mut tampered = make_event(2, &state.last_hash);
        tampered.event_hash = "b".repeat(64);
        assert_eq!(
            validate_append(&state, &req(tampered)).unwrap_err().0,
            "BAD_HASH"
        );
    }

    #[tokio::test]
    async fn load_state_recovers_log_after_state_write_gap() {
        let dir = tmp_dir("recover");
        let state_path = dir.join("state.json");
        let log_path = dir.join("log.jsonl");
        let e1 = make_event(1, &genesis_hash());
        let e2 = make_event(2, &e1.event_hash);
        write_line(&log_path, &e1);
        write_line(&log_path, &e2);
        std::fs::write(
            &state_path,
            serde_json::to_vec(&AuditState {
                last_seq: 1,
                last_hash: e1.event_hash.clone(),
            })
            .unwrap(),
        )
        .unwrap();

        let loaded = load_state(&state_path, &log_path).await.unwrap();
        assert_eq!(loaded.last_seq, 2);
        assert_eq!(loaded.last_hash, e2.event_hash);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn load_state_truncates_partial_tail() {
        let dir = tmp_dir("partial");
        let state_path = dir.join("state.json");
        let log_path = dir.join("log.jsonl");
        let e1 = make_event(1, &genesis_hash());
        write_line(&log_path, &e1);
        let partial = "{\"source\":\"test\",\"event\":{\"seq\":2";
        let mut existing = std::fs::read_to_string(&log_path).unwrap();
        existing.push_str(partial);
        std::fs::write(&log_path, existing).unwrap();

        let loaded = load_state(&state_path, &log_path).await.unwrap();
        assert_eq!(loaded.last_seq, 1);
        let data = std::fs::read_to_string(&log_path).unwrap();
        assert!(data.ends_with('\n'));
        assert_eq!(data.lines().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn corrupt_state_fails_closed() {
        let dir = tmp_dir("corrupt");
        let state_path = dir.join("state.json");
        let log_path = dir.join("log.jsonl");
        std::fs::write(&state_path, b"{not-json").unwrap();
        std::fs::write(&log_path, b"").unwrap();
        assert!(load_state(&state_path, &log_path).await.is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn state_ahead_of_log_fails_closed() {
        let dir = tmp_dir("ahead");
        let state_path = dir.join("state.json");
        let log_path = dir.join("log.jsonl");
        let e1 = make_event(1, &genesis_hash());
        write_line(&log_path, &e1);
        std::fs::write(
            &state_path,
            serde_json::to_vec(&AuditState {
                last_seq: 2,
                last_hash: e1.event_hash.clone(),
            })
            .unwrap(),
        )
        .unwrap();
        assert!(load_state(&state_path, &log_path).await.is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
