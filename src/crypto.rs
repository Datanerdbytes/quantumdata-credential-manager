use std::env;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};

pub const KEY_LEN: usize = 32;
pub type Key = [u8; KEY_LEN];

const VERSION_PREFIX: &str = "enc:v1:";
const AAD: &[u8] = b"quantumdata:sqlite:v1";
#[cfg(target_os = "macos")]
const KEYCHAIN_SERVICE: &str = "com.quantumdata.credentials";
#[cfg(target_os = "macos")]
const KEYCHAIN_ACCOUNT: &str = "master-key";
#[cfg(target_os = "macos")]
const KEYCHAIN_BACKUP_ACCOUNT: &str = "master-key-previous";
const MASTER_KEY_ENV: &str = "QUANTUMDATA_MASTER_KEY";

pub struct Cipher {
    cipher: Aes256Gcm,
}

impl Cipher {
    pub fn new(key: &Key) -> Self {
        Self {
            cipher: Aes256Gcm::new_from_slice(key).expect("AES-256 keys are always 32 bytes"),
        }
    }

    pub fn encrypt(&self, plaintext: &str) -> Result<String> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: AAD,
                },
            )
            .map_err(|_| anyhow!("Failed to encrypt the value"))?;

        let mut blob = nonce.to_vec();
        blob.extend(ciphertext);
        Ok(format!("{VERSION_PREFIX}{}", STANDARD.encode(blob)))
    }

    pub fn decrypt(&self, stored: &str) -> Result<String> {
        let encoded = stored
            .strip_prefix(VERSION_PREFIX)
            .ok_or_else(|| anyhow!("Value is not encrypted"))?;
        let blob = STANDARD
            .decode(encoded)
            .context("Failed to decode an encrypted value")?;

        if blob.len() <= 12 {
            bail!("Encrypted value is truncated");
        }

        let (nonce, ciphertext) = blob.split_at(12);
        let plaintext = self
            .cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: AAD,
                },
            )
            .map_err(|_| anyhow!("Failed to decrypt the value; the master key may have changed"))?;

        String::from_utf8(plaintext).context("Decrypted value is not valid UTF-8")
    }
}

pub fn is_encrypted(value: &str) -> bool {
    value.starts_with(VERSION_PREFIX)
}

pub fn load_master_key() -> Result<Key> {
    if let Some(key) = key_from_env()? {
        return Ok(key);
    }

    #[cfg(target_os = "macos")]
    {
        load_keychain_key()
    }

    #[cfg(not(target_os = "macos"))]
    {
        bail!("No encryption key available. Set {MASTER_KEY_ENV} to a base64-encoded 32-byte key.")
    }
}

/// Generates a fresh 32-byte master key.
pub fn generate_master_key() -> Key {
    Aes256Gcm::generate_key(&mut OsRng).into()
}

/// True when the master key comes from {MASTER_KEY_ENV} rather than the
/// system keystore; such keys cannot be rotated in-app.
pub fn master_key_is_from_env() -> bool {
    env::var(MASTER_KEY_ENV)
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false)
}

/// Persists a master key so the app can load it again on the next launch.
/// Supported only where a system keystore exists (macOS Keychain); elsewhere
/// the key must be supplied through {MASTER_KEY_ENV}.
///
/// This REPLACES any key already stored for this service and account. Callers
/// must hold the previous key in memory before overwriting it, or a failed
/// subsequent step leaves the stored key unable to open the database.
pub fn store_master_key(key: &Key) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        store_keychain_account(KEYCHAIN_ACCOUNT, key)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = key;
        bail!(
            "Storing a master key requires the macOS Keychain. \
             On this platform the key must be provided via {MASTER_KEY_ENV}."
        )
    }
}

/// Saves the previous master key in a separate Keychain slot before rotating
/// the primary key, so a crash or SIGKILL between overwriting the primary slot
/// and committing the SQLite re-encryption never leaves the old key lost.
pub fn store_backup_master_key(key: &Key) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        store_keychain_account(KEYCHAIN_BACKUP_ACCOUNT, key)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = key;
        bail!(
            "Storing a master key backup requires the macOS Keychain. \
             On this platform the key must be provided via {MASTER_KEY_ENV}."
        )
    }
}

/// Removes the temporary rotation backup slot once primary Keychain and
/// database are verified to be in sync. Missing items are ignored.
pub fn delete_backup_master_key() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        match security_framework::passwords::delete_generic_password(
            KEYCHAIN_SERVICE,
            KEYCHAIN_BACKUP_ACCOUNT,
        ) {
            Ok(()) => Ok(()),
            Err(error) if error.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(()),
            Err(error) => Err(anyhow!(
                "Failed to remove the backup master key from the macOS Keychain: {error}."
            )),
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        Ok(())
    }
}

/// Reads the backup master key saved during an interrupted rotation, if any.
#[allow(dead_code)]
pub fn load_backup_master_key() -> Result<Option<Key>> {
    #[cfg(target_os = "macos")]
    {
        read_keychain_account(KEYCHAIN_BACKUP_ACCOUNT)
    }

    #[cfg(not(target_os = "macos"))]
    {
        Ok(None)
    }
}

fn key_from_env() -> Result<Option<Key>> {
    match env::var(MASTER_KEY_ENV) {
        Ok(value) if !value.trim().is_empty() => decode_key(value.trim()).map(Some),
        Ok(_) => Ok(None),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error).context("Failed to read QUANTUMDATA_MASTER_KEY"),
    }
}

fn decode_key(encoded: &str) -> Result<Key> {
    let bytes = STANDARD
        .decode(encoded.trim())
        .with_context(|| format!("{MASTER_KEY_ENV} must be base64-encoded"))?;
    let length = bytes.len();

    bytes.try_into().map_err(|_| {
        anyhow!("{MASTER_KEY_ENV} must decode to exactly {KEY_LEN} bytes (got {length})")
    })
}

/// The keychain item stores the base64-encoded key, so keychain bytes are
/// decoded as UTF-8 before the base64 layer.
#[cfg(target_os = "macos")]
fn decode_key_bytes(bytes: &[u8]) -> Result<Key> {
    let encoded = String::from_utf8(bytes.to_vec())
        .context("Keychain returned a non UTF-8 encryption key")?;
    decode_key(encoded.trim())
}

#[cfg(target_os = "macos")]
fn load_keychain_key() -> Result<Key> {
    if let Some(key) = read_keychain_account(KEYCHAIN_ACCOUNT)? {
        return Ok(key);
    }

    let key = generate_master_key();
    store_keychain_account(KEYCHAIN_ACCOUNT, &key)?;
    Ok(key)
}

// Keychain access goes through the Security framework instead of the
// `security` CLI so the key never appears in a process argument list.
#[cfg(target_os = "macos")]
fn store_keychain_account(account: &str, key: &Key) -> Result<()> {
    let encoded = STANDARD.encode(key);
    security_framework::passwords::set_generic_password(
        KEYCHAIN_SERVICE,
        account,
        encoded.as_bytes(),
    )
    .map_err(|error| {
        anyhow!(
            "Failed to store the encryption key in the macOS Keychain: {error}. \
             Grant the terminal access or set {MASTER_KEY_ENV}."
        )
    })
}

// errSecItemNotFound from security-framework-sys; kept as a literal so this
// crate does not need security-framework-sys as a direct dependency.
#[cfg(target_os = "macos")]
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

#[cfg(target_os = "macos")]
fn read_keychain_account(account: &str) -> Result<Option<Key>> {
    match security_framework::passwords::get_generic_password(KEYCHAIN_SERVICE, account) {
        Ok(bytes) => decode_key_bytes(&bytes).map(Some),
        // Only a genuinely missing item may take the generate-and-store path.
        // Any other failure (locked keychain, denied access) must surface:
        // treating it as "no key" would generate a fresh key and overwrite
        // the stored one before any decryption is ever attempted.
        Err(error) if error.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
        Err(error) => Err(anyhow!(
            "Failed to read the encryption key from the macOS Keychain: {error}. \
             Unlock the keychain or set {MASTER_KEY_ENV}."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_round_trip() {
        let cipher = Cipher::new(&[7u8; KEY_LEN]);
        let encrypted = cipher
            .encrypt("sk-test-123")
            .expect("failed to encrypt value");

        assert!(encrypted.starts_with(VERSION_PREFIX));
        assert!(!encrypted.contains("sk-test-123"));
        assert_eq!(
            cipher.decrypt(&encrypted).expect("failed to decrypt value"),
            "sk-test-123"
        );
    }

    #[test]
    fn ciphertexts_are_not_stable() {
        let cipher = Cipher::new(&[7u8; KEY_LEN]);
        let first = cipher.encrypt("same").expect("failed to encrypt");
        let second = cipher.encrypt("same").expect("failed to encrypt");

        assert_ne!(first, second);
    }

    #[test]
    fn wrong_key_is_rejected() {
        let encrypted = Cipher::new(&[1u8; KEY_LEN])
            .encrypt("secret")
            .expect("failed to encrypt");

        let error = Cipher::new(&[2u8; KEY_LEN])
            .decrypt(&encrypted)
            .expect_err("decryption should fail");

        assert!(error.to_string().contains("Failed to decrypt"));
    }

    #[test]
    fn tampering_is_rejected() {
        let cipher = Cipher::new(&[7u8; KEY_LEN]);
        let encrypted = cipher.encrypt("secret").expect("failed to encrypt");
        let mut blob = STANDARD
            .decode(encrypted.trim_start_matches(VERSION_PREFIX))
            .expect("failed to decode");
        let last = blob.len() - 1;
        blob[last] ^= 0b0000_0001;
        let tampered = format!("{VERSION_PREFIX}{}", STANDARD.encode(blob));

        let error = cipher
            .decrypt(&tampered)
            .expect_err("tampered value should fail");

        assert!(error.to_string().contains("Failed to decrypt"));
    }

    #[test]
    fn key_decoding_requires_32_bytes() {
        assert!(decode_key(&STANDARD.encode([9u8; KEY_LEN])).is_ok());
        assert!(decode_key(&STANDARD.encode([9u8; KEY_LEN - 1])).is_err());
        assert!(decode_key("not base64!").is_err());
    }
}
