use anyhow::{bail, ensure, Context, Result};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    mechanism::{
        eddsa::{EddsaParams, EddsaSignatureScheme},
        Mechanism,
    },
    object::{Attribute, AttributeType, ObjectClass},
    session::UserType,
    types::AuthPin,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
};

pub trait PolicySigner: Send + Sync {
    fn public_key(&self) -> [u8; 32];
    fn sign(&self, message: &[u8]) -> Result<[u8; 64]>;
    fn provider(&self) -> &'static str;
}

pub struct SoftwarePolicySigner {
    key: SigningKey,
}

impl SoftwarePolicySigner {
    pub fn new(key: SigningKey) -> Self {
        Self { key }
    }
}

impl PolicySigner for SoftwarePolicySigner {
    fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        Ok(self.key.sign(message).to_bytes())
    }

    fn provider(&self) -> &'static str {
        "file"
    }
}

pub struct Pkcs11PolicySigner {
    context: Mutex<Pkcs11>,
    slot: cryptoki::slot::Slot,
    pin_file: PathBuf,
    key_label: String,
    public_key: [u8; 32],
}

impl Pkcs11PolicySigner {
    pub fn new(
        module_path: &Path,
        slot_index: usize,
        pin_file: PathBuf,
        key_label: String,
    ) -> Result<Self> {
        ensure!(
            !key_label.trim().is_empty(),
            "PKCS#11 key label is required"
        );
        let pkcs11 = Pkcs11::new(module_path).context("load PKCS#11 module")?;
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .context("initialize PKCS#11 module")?;
        let slots = pkcs11
            .get_slots_with_token()
            .context("list PKCS#11 token slots")?;
        let slot = *slots
            .get(slot_index)
            .context("PKCS#11 slot index is unavailable")?;
        let signer = Self {
            context: Mutex::new(pkcs11),
            slot,
            pin_file,
            key_label,
            public_key: [0; 32],
        };
        let public_key = signer.read_public_key()?;
        let signer = Self {
            public_key,
            ..signer
        };
        let challenge = b"PHX/policy-authority/hsm-self-test/v1";
        let signature = signer.sign_unchecked(challenge)?;
        let key = VerifyingKey::from_bytes(&signer.public_key)
            .context("invalid Ed25519 public key from PKCS#11 token")?;
        key.verify(challenge, &Signature::from_bytes(&signature))
            .context("PKCS#11 private key does not match the public key")?;
        Ok(signer)
    }

    fn read_pin(&self) -> Result<AuthPin> {
        let mut pin = fs::read_to_string(&self.pin_file)
            .with_context(|| format!("read PKCS#11 PIN file {}", self.pin_file.display()))?;
        while pin.ends_with('\n') || pin.ends_with('\r') {
            pin.pop();
        }
        ensure!(!pin.is_empty(), "PKCS#11 PIN file is empty");
        Ok(AuthPin::new(std::mem::take(&mut pin).into()))
    }

    fn open_session(
        &self,
    ) -> Result<(
        std::sync::MutexGuard<'_, Pkcs11>,
        cryptoki::session::Session,
    )> {
        let context = self
            .context
            .lock()
            .map_err(|_| anyhow::anyhow!("PKCS#11 context lock poisoned"))?;
        let session = context
            .open_ro_session(self.slot)
            .context("open PKCS#11 session")?;
        let pin = self.read_pin()?;
        session
            .login(UserType::User, Some(&pin))
            .context("authenticate to PKCS#11 token")?;
        Ok((context, session))
    }

    fn find_key(
        &self,
        session: &cryptoki::session::Session,
        class: ObjectClass,
    ) -> Result<cryptoki::object::ObjectHandle> {
        let template = [
            Attribute::Class(class),
            Attribute::Label(self.key_label.as_bytes().to_vec()),
        ];
        let matches = session
            .find_objects(&template)
            .context("search PKCS#11 key objects")?;
        ensure!(
            matches.len() == 1,
            "expected one PKCS#11 key object labelled {:?}, found {}",
            self.key_label,
            matches.len()
        );
        Ok(matches[0])
    }

    fn read_public_key(&self) -> Result<[u8; 32]> {
        let (_context, session) = self.open_session()?;
        let public = self.find_key(&session, ObjectClass::PUBLIC_KEY)?;
        let attributes = session
            .get_attributes(public, &[AttributeType::EcPoint])
            .context("read PKCS#11 Ed25519 public key")?;
        let encoded = attributes
            .into_iter()
            .find_map(|attribute| match attribute {
                Attribute::EcPoint(value) => Some(value),
                _ => None,
            })
            .context("PKCS#11 public key has no EC point")?;
        ed25519_public_key(&encoded)
    }

    fn sign_unchecked(&self, message: &[u8]) -> Result<[u8; 64]> {
        let (_context, session) = self.open_session()?;
        let private = self.find_key(&session, ObjectClass::PRIVATE_KEY)?;
        let mechanism = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Ed25519));
        let signature = session
            .sign(&mechanism, private, message)
            .context("PKCS#11 Ed25519 signing failed")?;
        signature
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("PKCS#11 returned a signature with invalid length"))
    }
}

impl PolicySigner for Pkcs11PolicySigner {
    fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        let signature = self.sign_unchecked(message)?;
        let key = VerifyingKey::from_bytes(&self.public_key)
            .context("invalid configured PKCS#11 Ed25519 public key")?;
        key.verify(message, &Signature::from_bytes(&signature))
            .context("PKCS#11 signature failed local verification")?;
        Ok(signature)
    }

    fn provider(&self) -> &'static str {
        "pkcs11"
    }
}

fn ed25519_public_key(encoded: &[u8]) -> Result<[u8; 32]> {
    let raw = match encoded {
        bytes if bytes.len() == 32 => bytes,
        [0x04, 0x20, bytes @ ..] if bytes.len() == 32 => bytes,
        _ => bail!("PKCS#11 EC point is not a supported Ed25519 encoding"),
    };
    raw.try_into()
        .map_err(|_| anyhow::anyhow!("PKCS#11 Ed25519 public key has invalid length"))
}

#[cfg(test)]
mod tests {
    use super::ed25519_public_key;

    #[test]
    fn accepts_raw_and_der_wrapped_ed25519_points() {
        let raw = [7u8; 32];
        assert_eq!(ed25519_public_key(&raw).unwrap(), raw);
        let mut der = vec![0x04, 0x20];
        der.extend_from_slice(&raw);
        assert_eq!(ed25519_public_key(&der).unwrap(), raw);
    }

    #[test]
    fn rejects_non_ed25519_points() {
        assert!(ed25519_public_key(&[0x04, 0x41]).is_err());
        assert!(ed25519_public_key(&[1u8; 31]).is_err());
    }
}
