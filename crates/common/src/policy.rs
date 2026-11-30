use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDocument {
    pub policy_id: String,
    pub version: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub issuer: String,
    pub anti_sybil: serde_json::Value,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPolicyEnvelope {
    pub policy: PolicyDocument,
    pub canonical_hash: String,
    pub signature_hex: String,
    pub public_key_hex: String,
    pub algorithm: String, // ed25519
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyState {
    pub last_accepted_version: u64,
    pub last_known_good_hash: Option<String>,
}
