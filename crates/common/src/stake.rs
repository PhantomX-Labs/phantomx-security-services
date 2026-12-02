use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StakeDecision {
    Valid,
    Invalid,
    Unverifiable,
    BlockedByExternalDependency,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StakeVerificationRequest {
    pub node_key: String,
    pub owner: String,
    pub asset: String,
    pub amount_atoms: u64,
    pub tx_ref: String,
    #[serde(default)]
    pub vout: Option<u32>,
    #[serde(default)]
    pub expected_script_pubkey_hex: Option<String>,
    #[serde(default)]
    pub require_unspent: Option<bool>,
    pub locked_until: u64,
    pub expires_at: u64,
    pub required_min_atoms: u64,
    pub chain_tip_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StakeVerificationResult {
    pub decision: StakeDecision,
    pub authoritative: bool,
    pub node_key: String,
    pub tx_ref: String,
    pub checks: serde_json::Value,
    pub reason: String,
}
