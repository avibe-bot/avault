//! Avibe's runtime is the consumer of these credentials. Neither user-record AAD nor the
//! legacy empty-AAD compatibility path belongs in this domain.

use super::{
    decode_nonce, decrypt_with_key, seal_with_aads, slice_to_key, unb64, unwrap_dek_with_aad,
    Sealed, KEY_BYTES, WRAP_META_VERSION, WRAP_SCHEME,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// A persisted system credential, never a User Vault `Sealed` input.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemSecretEnvelope {
    v: u8,
    domain: String,
    key: String,
    scheme: String,
    ciphertext: String,
    nonce: String,
    wrap_meta: String,
}

// No P0 default version, protected record metadata, or other format extensions.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SystemWrapMeta {
    v: u8,
    scheme: String,
    wrapped_dek: String,
    dek_nonce: String,
}

/// Secret-free errors shared by CLI and per-item socket results.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SystemSecretError {
    InvalidKey,
    KeyMismatch,
    InvalidDomain,
    CorruptEnvelope,
}

impl SystemSecretError {
    /// Stable wire code. No error includes caller-supplied data.
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidKey => "invalid_key",
            Self::KeyMismatch => "key_mismatch",
            Self::InvalidDomain => "invalid_domain",
            Self::CorruptEnvelope => "corrupt_envelope",
        }
    }
}
impl std::fmt::Display for SystemSecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidKey => "invalid system credential key",
            Self::KeyMismatch => "credential key does not match the envelope",
            Self::InvalidDomain => "not a system credential envelope",
            Self::CorruptEnvelope => "invalid or unauthenticated system credential envelope",
        })
    }
}
impl std::error::Error for SystemSecretError {}

/// Require `sys.<domain>.<provider>.<instance>.<field>` (ASCII; no escaping or normalization).
pub fn validate_system_key(key: &str) -> Result<(), SystemSecretError> {
    let valid_segment = |s: &str| {
        (1..=64).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    };
    if key.len() > 256 {
        return Err(SystemSecretError::InvalidKey);
    }
    let mut parts = key.split('.');
    if parts.next() != Some("sys")
        || !(0..4).all(|_| parts.next().is_some_and(valid_segment))
        || parts.next().is_some()
    {
        return Err(SystemSecretError::InvalidKey);
    }
    Ok(())
}

fn system_aad(key: &str) -> Vec<u8> {
    // Validated keys have no JSON metacharacters. Field order and punctuation are wire format.
    format!(r#"{{"domain":"avault:system-secret:aad:v1","key":"{key}","scheme":"{WRAP_SCHEME}","version":{WRAP_META_VERSION}}}"#).into_bytes()
}

/// Seal one nonempty credential using independent value/DEK nonces and a fresh random DEK.
pub fn seal_system_secret(
    master: &[u8; KEY_BYTES],
    key: &str,
    value: &[u8],
) -> anyhow::Result<SystemSecretEnvelope> {
    validate_system_key(key)?;
    anyhow::ensure!(!value.is_empty(), "system credential is empty");
    let aad = system_aad(key);
    let Sealed {
        ciphertext,
        nonce,
        wrap_meta,
    } = seal_with_aads(master, value, WRAP_SCHEME, &aad, &aad)?;
    Ok(SystemSecretEnvelope {
        v: WRAP_META_VERSION,
        domain: "system".into(),
        key: key.into(),
        scheme: WRAP_SCHEME.into(),
        ciphertext,
        nonce,
        wrap_meta,
    })
}

/// Authenticate the requested identity at both AEAD layers, with no alternative AAD.
pub fn open_system_secret(
    master: &[u8; KEY_BYTES],
    key: &str,
    envelope: &SystemSecretEnvelope,
) -> Result<Zeroizing<Vec<u8>>, SystemSecretError> {
    use SystemSecretError::*;
    validate_system_key(key)?;
    if envelope.domain != "system" {
        return Err(InvalidDomain);
    }
    if envelope.key != key {
        return Err(KeyMismatch);
    }
    if envelope.v != WRAP_META_VERSION || envelope.scheme != WRAP_SCHEME {
        return Err(CorruptEnvelope);
    }
    let meta: SystemWrapMeta =
        serde_json::from_str(&envelope.wrap_meta).map_err(|_| CorruptEnvelope)?;
    if meta.v != envelope.v || meta.scheme != envelope.scheme {
        return Err(CorruptEnvelope);
    }
    let aad = system_aad(key);
    let dek = unwrap_dek_with_aad(master, &meta.dek_nonce, &meta.wrapped_dek, &aad)
        .map_err(|_| CorruptEnvelope)?;
    let nonce = decode_nonce(&envelope.nonce, "nonce").map_err(|_| CorruptEnvelope)?;
    let ciphertext = unb64(&envelope.ciphertext, "ciphertext").map_err(|_| CorruptEnvelope)?;
    decrypt_with_key(
        slice_to_key(&dek).map_err(|_| CorruptEnvelope)?,
        &nonce,
        &ciphertext,
        &aad,
    )
    .map(Zeroizing::new)
    .map_err(|_| CorruptEnvelope)
}

#[cfg(test)]
mod tests;
