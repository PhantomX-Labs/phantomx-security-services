use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub ts: u64,
    pub event_type: String,
    pub actor: String,
    pub action: String,
    pub result: String,
    pub object: serde_json::Value,
    pub prev_hash: String,
    pub event_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditAppendRequest {
    pub source: String,
    pub event: AuditEvent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditAppendResponse {
    pub accepted: bool,
    pub seq: u64,
    pub event_hash: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditState {
    pub last_seq: u64,
    pub last_hash: String,
}

impl Default for AuditState {
    fn default() -> Self {
        Self { last_seq: 0, last_hash: "0".repeat(64) }
    }
}
