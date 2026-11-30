use sha2::{Digest, Sha256};

/// Canonical JSON-like hashing: caller must provide deterministic serialization.
/// For production, use a canonical JSON serializer; here we hash explicit field order.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn hash_chain(prev_hex: &str, material: &[u8]) -> anyhow::Result<String> {
    let prev = hex::decode(prev_hex)?;
    let mut h = Sha256::new();
    h.update(&prev);
    h.update(material);
    Ok(hex::encode(h.finalize()))
}

pub fn canonical_event_material(
    seq: u64,
    ts: u64,
    event_type: &str,
    actor: &str,
    action: &str,
    result: &str,
    object_json: &str,
    prev_hash: &str,
) -> String {
    // Deterministic, field-ordered material. Not general JSON canonicalization.
    format!(
        "seq={seq}|ts={ts}|type={event_type}|actor={actor}|action={action}|result={result}|object={object_json}|prev={prev_hash}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hash_chain_is_deterministic() {
        let prev = "00".repeat(32);
        let a = hash_chain(&prev, b"abc").unwrap();
        let b = hash_chain(&prev, b"abc").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, prev);
    }
    #[test]
    fn canonical_material_stable() {
        let m1 = canonical_event_material(1, 10, "AUDIT", "actor", "act", "OK", "{}", &"00".repeat(32));
        let m2 = canonical_event_material(1, 10, "AUDIT", "actor", "act", "OK", "{}", &"00".repeat(32));
        assert_eq!(m1, m2);
    }
}
