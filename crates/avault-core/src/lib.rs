#![forbid(unsafe_code)]

//! avault-core — the pure crypto heart of avault.
//!
//! No I/O, no platform dependencies, no logging of secret material. This crate owns the
//! standard-tier value path: envelope encryption (AES-256-GCM with AAD), per-record DEK
//! wrapping, and passphrase-wrapped master-key export. Storage, transport, policy, and
//! the resident agent live in sibling crates.
//!
//! Design: see `docs/DESIGN.md` (§10 envelope, §11 memory hygiene, Appendix B).
//!
//! User Vault plaintext is returned only in `Zeroizing` buffers for delivery, never to the
//! orchestrator. Only the separate system-secret and mail domains (DESIGN §§10.1, 10.3)
//! can be opened for the local service itself.
//!
//! `verifying` is the one keyless path: it checks a public signature against a public key
//! and digest and returns only whether it verifies.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

mod blind_box;
pub mod browser_channel;
mod ed25519;
pub mod external_source;
mod generate_secret;
mod hd;
pub mod mail;
mod secp256k1;
mod signing;
pub mod system_secret;
mod totp;
mod verifying;

pub use blind_box::{
    derive_blind_box_keypair_from_master, generate_blind_box_keypair, parse_blind_box_public_key,
    rebox_standard_hd_seed, rebox_standard_keypair_ed25519, rebox_standard_keypair_secp256k1,
    seal_blind_box, BlindBox, BlindBoxContext, BlindBoxKeypair, BLIND_BOX_AAD_DOMAIN,
    BLIND_BOX_HPKE_INFO, BLIND_BOX_PURPOSE_STANDARD_REVEAL,
    BLIND_BOX_PURPOSE_STANDARD_UPGRADE_HD_SEED, BLIND_BOX_PURPOSE_STANDARD_UPGRADE_KEYPAIR,
    BLIND_BOX_SCHEME,
};
pub use ed25519::{
    ed25519_public_key, generate_ed25519_keypair, import_solana_base58, import_solana_cli_json,
    import_solana_secret_key, sign_ed25519, solana_address, Ed25519Keypair,
    ED25519_PUBLIC_KEY_BYTES, ED25519_SEED_BYTES, MAX_ED25519_MESSAGE_BYTES,
    MAX_SOLANA_CLI_JSON_BYTES, MAX_SOLANA_SECRET_BASE58_BYTES, SOLANA_SECRET_KEY_BYTES,
};
pub use generate_secret::{generate_sealed_secret, SecretGeneration};
pub use hd::{
    derive_hd_account, derive_hd_accounts, derive_hd_bitcoin_public_key, derive_hd_private_key,
    derive_hd_private_key_with_address_type, validate_account, BitcoinAddressType,
    HdAccountPublicKeys, HdChain, BIP39_SEED_BYTES, HD_ACCOUNT_COUNT,
};
pub use secp256k1::{
    generate_sealed_secp256k1_keypair, secp256k1_public_key,
    validate_secp256k1_compressed_public_key,
};
pub use signing::{
    LocalSignerProvider, SignatureResult, SignatureScheme, SignerProvider,
    SIGN_SCHEME_ECDSA_SECP256K1_DER, SIGN_SCHEME_ECDSA_SECP256K1_RECOVERABLE, SIGN_SCHEME_ED25519,
    SIGN_SCHEME_SCHNORR_SECP256K1_BIP340, SIGN_SCHEME_SCHNORR_SECP256K1_BIP341_KEYPATH,
};
pub use totp::{
    generate_totp_at, TotpAlgorithm, TotpCode, TotpSpec, DEFAULT_TOTP_DIGITS,
    DEFAULT_TOTP_PERIOD_SECS, MAX_TOTP_PERIOD_SECS,
};
pub use verifying::verify_ecdsa_secp256k1_der;

/// Distinct, AAD-authenticated type tag for standard-tier 64-byte HD seeds.
/// Legacy versions and generic value/protected opens reject this scheme.
pub const HD_SEED_WRAP_SCHEME: &str = "machine-hd-seed-aesgcm-v1";

/// The semantic type of an envelope, as selected by its wrap scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeKind {
    /// An existing untagged avault record.
    Legacy,
    /// A typed 64-byte BIP39 seed.
    HdSeed,
}

/// Wrap-meta scheme tag used by the P0 Python standard-tier envelope.
pub const WRAP_SCHEME: &str = "machine-aesgcm-v1";
/// P1 envelope version stored in `wrap_meta.v`.
pub const WRAP_META_VERSION: u8 = 1;
/// AES-256 key length.
pub const KEY_BYTES: usize = 32;
/// AES-GCM nonce length.
pub const NONCE_BYTES: usize = 12;
/// Passphrase-wrapped master-key export scheme used by P0 Python.
pub const EXPORT_SCHEME: &str = "machine-key-export-v1";
/// scrypt N parameter used by P0 Python exports.
pub const SCRYPT_N: u32 = 1 << 15;
/// scrypt r parameter used by P0 Python exports.
pub const SCRYPT_R: u32 = 8;
/// scrypt p parameter used by P0 Python exports.
pub const SCRYPT_P: u32 = 1;

/// An envelope-encrypted value, ready to persist as `vault_secrets` columns.
///
/// The fields are base64/JSON text to match the P0 Python `vault_crypto.py`
/// dataclass and SQLite columns exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "UserEnvelopeWire")]
pub struct Sealed {
    pub ciphertext: String,
    pub nonce: String,
    pub wrap_meta: String,
}

// Legacy readers ignored unrelated extra columns. Preserve that behavior but never silently
// discard a custody-domain declaration on the way into a user delivery/signing path.
#[derive(Deserialize)]
struct UserEnvelopeWire {
    ciphertext: String,
    nonce: String,
    wrap_meta: String,
    domain: Option<String>,
}

impl TryFrom<UserEnvelopeWire> for Sealed {
    type Error = &'static str;
    fn try_from(wire: UserEnvelopeWire) -> Result<Self, Self::Error> {
        if wire.domain.as_deref() == Some(external_source::DOMAIN) {
            return Err("external source envelope is not a User Vault record");
        }
        if wire.domain.as_deref() == Some("system") {
            return Err("system envelope is not a User Vault record");
        }
        Ok(Self {
            ciphertext: wire.ciphertext,
            nonce: wire.nonce,
            wrap_meta: wire.wrap_meta,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WrapMeta {
    #[serde(default = "default_wrap_meta_version")]
    v: u8,
    scheme: String,
    wrapped_dek: String,
    dek_nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    record_meta: Option<ProtectedRecordMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
enum ProtectedRecordMeta {
    #[serde(rename = "static")]
    Static,
    #[serde(rename = "keypair")]
    Keypair { public_key: String },
}

/// Passphrase-wrapped machine-key export blob.
///
/// This shape is intentionally the same as P0 Python's
/// `export_machine_key()` output so existing exports can import here and vice versa.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportBlob {
    pub scheme: String,
    pub kdf: String,
    pub n: u32,
    pub r: u32,
    pub p: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// Seal `value` under a fresh random DEK, wrapping the DEK with `master_key`.
///
/// AAD binds `name + scheme + version` so a ciphertext cannot be transplanted
/// between records. `value` is borrowed because CLI stdin and browser blind-box
/// opens own the plaintext; callers should hold it in a zeroizing buffer.
pub fn seal(master_key: &[u8; KEY_BYTES], name: &str, value: &[u8]) -> anyhow::Result<Sealed> {
    seal_with_scheme(master_key, name, value, WRAP_SCHEME)
}

/// Seal a 64-byte browser-derived BIP39 seed with its distinct envelope type tag.
///
/// The tag is required by the HD signing path; an untagged private-key envelope
/// cannot be used as a seed and a seed envelope cannot enter legacy signing.
pub fn seal_hd_seed(
    master_key: &[u8; KEY_BYTES],
    name: &str,
    seed: &[u8],
) -> anyhow::Result<Sealed> {
    if seed.len() != crate::BIP39_SEED_BYTES {
        bail!("HD seed must be exactly 64 bytes");
    }
    seal_with_scheme(master_key, name, seed, HD_SEED_WRAP_SCHEME)
}

fn seal_with_scheme(
    master_key: &[u8; KEY_BYTES],
    name: &str,
    value: &[u8],
    scheme: &str,
) -> anyhow::Result<Sealed> {
    seal_with_aads(
        master_key,
        value,
        scheme,
        &aad_for_scheme(name, scheme),
        &[],
    )
}

fn seal_with_aads(
    master_key: &[u8; KEY_BYTES],
    value: &[u8],
    scheme: &str,
    value_aad: &[u8],
    wrap_aad: &[u8],
) -> anyhow::Result<Sealed> {
    let mut dek = Zeroizing::new([0u8; KEY_BYTES]);
    OsRng.fill_bytes(dek.as_mut());

    let mut value_nonce = [0u8; NONCE_BYTES];
    OsRng.fill_bytes(&mut value_nonce);
    let ciphertext = encrypt_with_key(&dek, &value_nonce, value, value_aad)?;

    let mut dek_nonce = [0u8; NONCE_BYTES];
    OsRng.fill_bytes(&mut dek_nonce);
    let wrapped_dek = encrypt_with_key(master_key, &dek_nonce, dek.as_ref(), wrap_aad)?;

    let wrap_meta = WrapMeta {
        v: WRAP_META_VERSION,
        scheme: scheme.to_string(),
        wrapped_dek: b64(&wrapped_dek),
        dek_nonce: b64(&dek_nonce),
        record_meta: None,
    };

    Ok(Sealed {
        ciphertext: b64(&ciphertext),
        nonce: b64(&value_nonce),
        wrap_meta: serde_json::to_string(&wrap_meta).context("failed to encode wrap_meta")?,
    })
}

/// Return the semantic type tag without opening the envelope.
pub fn envelope_kind(sealed: &Sealed) -> anyhow::Result<EnvelopeKind> {
    let meta: WrapMeta =
        serde_json::from_str(&sealed.wrap_meta).context("wrap_meta is not valid JSON")?;
    match meta.scheme.as_str() {
        WRAP_SCHEME => Ok(EnvelopeKind::Legacy),
        HD_SEED_WRAP_SCHEME => Ok(EnvelopeKind::HdSeed),
        _ => bail!("unsupported wrap scheme"),
    }
}

/// Open a typed HD-seed envelope without allowing an untagged key envelope through.
pub fn open_hd_seed(
    master_key: &[u8; KEY_BYTES],
    name: &str,
    sealed: &Sealed,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let meta: WrapMeta =
        serde_json::from_str(&sealed.wrap_meta).context("wrap_meta is not valid JSON")?;
    if meta.scheme != HD_SEED_WRAP_SCHEME {
        bail!("envelope is not an HD seed");
    }
    if meta.v != WRAP_META_VERSION || meta.record_meta.is_some() {
        bail!("unsupported HD seed envelope metadata");
    }
    let dek = unwrap_dek(master_key, &meta)?;
    let nonce = decode_nonce(&sealed.nonce, "nonce")?;
    let ciphertext = unb64(&sealed.ciphertext, "ciphertext")?;
    let value = Zeroizing::new(
        decrypt_with_key(
            slice_to_key(&dek)?,
            &nonce,
            &ciphertext,
            &aad_for_scheme(name, HD_SEED_WRAP_SCHEME),
        )
        .context("HD seed decrypt failed")?,
    );
    if value.len() != BIP39_SEED_BYTES {
        bail!("HD seed envelope has invalid length");
    }
    Ok(value)
}

/// Strictly validate that `wrap_meta` JSON is a v1 Standard machine-key envelope
/// with no unknown fields, no `record_meta` (Protected marker), and no conflicting scheme.
pub fn validate_standard_wrap_meta(wrap_meta_json: &str) -> anyhow::Result<()> {
    parse_strict_wrap_meta(wrap_meta_json, WRAP_SCHEME)?;
    Ok(())
}

/// Strictly validate that `wrap_meta` JSON is a v1 Standard HD-seed machine-key envelope
/// with exact map-only fields, no `record_meta`, and `HD_SEED_WRAP_SCHEME`.
pub fn validate_hd_seed_wrap_meta(wrap_meta_json: &str) -> anyhow::Result<()> {
    parse_strict_wrap_meta(wrap_meta_json, HD_SEED_WRAP_SCHEME)?;
    Ok(())
}

struct StrictStandardWrapMeta {
    v: u8,
    scheme: String,
    wrapped_dek: String,
    dek_nonce: String,
}

impl<'de> Deserialize<'de> for StrictStandardWrapMeta {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = StrictStandardWrapMeta;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a standard wrap_meta JSON object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut v = None;
                let mut scheme = None;
                let mut wrapped_dek = None;
                let mut dek_nonce = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "v" => {
                            if v.is_some() {
                                return Err(serde::de::Error::duplicate_field("v"));
                            }
                            v = Some(map.next_value()?);
                        }
                        "scheme" => {
                            if scheme.is_some() {
                                return Err(serde::de::Error::duplicate_field("scheme"));
                            }
                            scheme = Some(map.next_value()?);
                        }
                        "wrapped_dek" => {
                            if wrapped_dek.is_some() {
                                return Err(serde::de::Error::duplicate_field("wrapped_dek"));
                            }
                            wrapped_dek = Some(map.next_value()?);
                        }
                        "dek_nonce" => {
                            if dek_nonce.is_some() {
                                return Err(serde::de::Error::duplicate_field("dek_nonce"));
                            }
                            dek_nonce = Some(map.next_value()?);
                        }
                        _ => {
                            return Err(serde::de::Error::custom("unknown wrap_meta field"));
                        }
                    }
                }
                Ok(StrictStandardWrapMeta {
                    v: v.ok_or_else(|| serde::de::Error::missing_field("v"))?,
                    scheme: scheme.ok_or_else(|| serde::de::Error::missing_field("scheme"))?,
                    wrapped_dek: wrapped_dek
                        .ok_or_else(|| serde::de::Error::missing_field("wrapped_dek"))?,
                    dek_nonce: dek_nonce
                        .ok_or_else(|| serde::de::Error::missing_field("dek_nonce"))?,
                })
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

fn parse_strict_wrap_meta(
    wrap_meta_json: &str,
    expected_scheme: &str,
) -> anyhow::Result<StrictStandardWrapMeta> {
    let meta: StrictStandardWrapMeta =
        serde_json::from_str(wrap_meta_json).map_err(|_| anyhow!("wrap_meta is not valid JSON"))?;
    if meta.scheme != expected_scheme {
        bail!("unsupported wrap scheme");
    }
    if meta.v != WRAP_META_VERSION {
        bail!("unsupported wrap_meta version");
    }
    Ok(meta)
}

/// Open a Standard-tier envelope with strict name-authenticated AAD only.
///
/// Unlike [`open`], this refuses P0 empty-AAD fallback envelopes and rejects
/// `wrap_meta` with unknown fields, `record_meta`, or non-Standard schemes.
pub fn open_strict_name(
    master_key: &[u8; KEY_BYTES],
    name: &str,
    sealed: &Sealed,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let meta = parse_strict_wrap_meta(&sealed.wrap_meta, WRAP_SCHEME)?;
    let dek = unwrap_dek_with_aad(master_key, &meta.dek_nonce, &meta.wrapped_dek, &[])?;
    let value_nonce = decode_nonce(&sealed.nonce, "nonce")?;
    let ciphertext = unb64(&sealed.ciphertext, "ciphertext")?;
    decrypt_with_key(slice_to_key(&dek)?, &value_nonce, &ciphertext, &aad(name))
        .map(Zeroizing::new)
        .context("value decrypt failed")
}

/// Open a Standard-tier 64-byte HD seed envelope using strict map-only `wrap_meta`
/// parsing and exact `HD_SEED_WRAP_SCHEME` name-bound AAD.
pub fn open_hd_seed_strict(
    master_key: &[u8; KEY_BYTES],
    name: &str,
    sealed: &Sealed,
) -> anyhow::Result<Zeroizing<[u8; BIP39_SEED_BYTES]>> {
    let meta = parse_strict_wrap_meta(&sealed.wrap_meta, HD_SEED_WRAP_SCHEME)?;
    let dek = unwrap_dek_with_aad(master_key, &meta.dek_nonce, &meta.wrapped_dek, &[])?;
    let value_nonce = decode_nonce(&sealed.nonce, "nonce")?;
    let ciphertext = unb64(&sealed.ciphertext, "ciphertext")?;
    let value = Zeroizing::new(
        decrypt_with_key(
            slice_to_key(&dek)?,
            &value_nonce,
            &ciphertext,
            &aad_for_scheme(name, HD_SEED_WRAP_SCHEME),
        )
        .context("HD seed decrypt failed")?,
    );
    if value.len() != BIP39_SEED_BYTES {
        bail!("HD seed envelope has invalid length");
    }
    let mut seed = Zeroizing::new([0u8; BIP39_SEED_BYTES]);
    seed.copy_from_slice(value.as_slice());
    drop(value);
    Ok(seed)
}

/// Reverse [`seal`]. Returns plaintext in a zeroizing buffer; the caller must
/// deliver it (child env / file / HTTP) and never return it to Python.
///
/// New P1 envelopes must authenticate with AAD. To avoid breaking P0 standard-tier
/// rows already written before AAD existed, `open` retries value decryption with
/// empty AAD only after the P1 AAD check fails. New writes never use that fallback.
pub fn open(
    master_key: &[u8; KEY_BYTES],
    name: &str,
    sealed: &Sealed,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let meta: WrapMeta =
        serde_json::from_str(&sealed.wrap_meta).context("wrap_meta is not valid JSON")?;
    if meta.scheme != WRAP_SCHEME {
        bail!("unsupported wrap scheme");
    }
    if meta.v != WRAP_META_VERSION {
        bail!("unsupported wrap_meta version");
    }

    let dek = unwrap_dek(master_key, &meta)?;
    open_value_with_dek(slice_to_key(&dek)?, name, sealed)
}

fn unwrap_dek(master_key: &[u8; KEY_BYTES], meta: &WrapMeta) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    unwrap_dek_with_aad(master_key, &meta.dek_nonce, &meta.wrapped_dek, &[])
}

fn unwrap_dek_with_aad(
    master_key: &[u8; KEY_BYTES],
    nonce: &str,
    wrapped: &str,
    aad: &[u8],
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let dek_nonce = decode_nonce(nonce, "dek_nonce")?;
    let wrapped_dek = unb64(wrapped, "wrapped_dek")?;
    let dek = Zeroizing::new(
        decrypt_with_key(master_key, &dek_nonce, &wrapped_dek, aad).context("DEK unwrap failed")?,
    );
    if dek.len() != KEY_BYTES {
        bail!("DEK unwrap produced invalid length");
    }
    Ok(dek)
}

/// Open an envelope when the per-record DEK was released through a blind box.
///
/// This is the protected-tier companion to [`open`]: the master key is not used,
/// and the browser-sealed protected value is authenticated with the v2 record AAD
/// derived from `wrap_meta.record_meta`.
pub fn open_with_dek(
    dek: &[u8; KEY_BYTES],
    name: &str,
    sealed: &Sealed,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let meta: WrapMeta =
        serde_json::from_str(&sealed.wrap_meta).context("wrap_meta is not valid JSON")?;
    if meta.scheme != WRAP_SCHEME {
        bail!("unsupported wrap scheme");
    }
    if meta.v != WRAP_META_VERSION {
        bail!("unsupported wrap_meta version");
    }
    open_protected_value_with_dek(dek, name, sealed, &meta)
}

/// Export an existing master key as a P0-compatible scrypt + AES-256-GCM blob.
pub fn export_master_key(
    master_key: &[u8; KEY_BYTES],
    passphrase: &[u8],
) -> anyhow::Result<ExportBlob> {
    if passphrase.is_empty() {
        bail!("a non-empty passphrase is required");
    }

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let kek = derive_kek_scrypt(passphrase, &salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)?;

    let mut nonce = [0u8; NONCE_BYTES];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = encrypt_with_key(&kek, &nonce, master_key, &[])?;

    Ok(ExportBlob {
        scheme: EXPORT_SCHEME.to_string(),
        kdf: "scrypt".to_string(),
        n: SCRYPT_N,
        r: SCRYPT_R,
        p: SCRYPT_P,
        salt: b64(&salt),
        nonce: b64(&nonce),
        ciphertext: b64(&ciphertext),
    })
}

/// Import a P0-compatible scrypt + AES-256-GCM master-key export blob.
pub fn import_master_key(
    blob: &ExportBlob,
    passphrase: &[u8],
) -> anyhow::Result<Zeroizing<[u8; KEY_BYTES]>> {
    if passphrase.is_empty() {
        bail!("a non-empty passphrase is required");
    }
    if blob.scheme != EXPORT_SCHEME || blob.kdf != "scrypt" {
        bail!("unrecognized machine-key export blob");
    }
    validate_scrypt_params(blob.n, blob.r, blob.p)?;

    let salt = unb64(&blob.salt, "salt")?;
    let nonce = decode_nonce(&blob.nonce, "nonce")?;
    let ciphertext = unb64(&blob.ciphertext, "ciphertext")?;
    let kek = derive_kek_scrypt(passphrase, &salt, blob.n, blob.r, blob.p)?;
    let key = Zeroizing::new(
        decrypt_with_key(&kek, &nonce, &ciphertext, &[])
            .context("import failed (wrong passphrase or corrupt export)")?,
    );
    if key.len() != KEY_BYTES {
        bail!("imported key has invalid length");
    }

    let mut out = Zeroizing::new([0u8; KEY_BYTES]);
    out.as_mut().copy_from_slice(&key);
    Ok(out)
}

fn encrypt_with_key(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    plaintext: &[u8],
    aad: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            aes_gcm::aead::Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("encryption failed"))
}

fn decrypt_with_key(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    ciphertext: &[u8],
    aad: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            aes_gcm::aead::Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("authentication failed"))
}

fn open_value_with_dek(
    dek: &[u8; KEY_BYTES],
    name: &str,
    sealed: &Sealed,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let value_nonce = decode_nonce(&sealed.nonce, "nonce")?;
    let ciphertext = unb64(&sealed.ciphertext, "ciphertext")?;
    match decrypt_with_key(dek, &value_nonce, &ciphertext, &aad(name)) {
        Ok(plaintext) => Ok(Zeroizing::new(plaintext)),
        Err(p1_err) => decrypt_with_key(dek, &value_nonce, &ciphertext, &[])
            .map(Zeroizing::new)
            .map_err(|_| p1_err)
            .context("value decrypt failed"),
    }
}

fn open_protected_value_with_dek(
    dek: &[u8; KEY_BYTES],
    name: &str,
    sealed: &Sealed,
    meta: &WrapMeta,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let value_nonce = decode_nonce(&sealed.nonce, "nonce")?;
    let ciphertext = unb64(&sealed.ciphertext, "ciphertext")?;
    let protected_aad = protected_record_aad(name, meta);
    match decrypt_with_key(dek, &value_nonce, &ciphertext, &protected_aad) {
        Ok(plaintext) => Ok(Zeroizing::new(plaintext)),
        Err(v2_err) => decrypt_with_key(dek, &value_nonce, &ciphertext, &aad(name))
            .map(Zeroizing::new)
            .map_err(|_| v2_err)
            .context("value decrypt failed"),
    }
}

fn derive_kek_scrypt(
    passphrase: &[u8],
    salt: &[u8],
    n: u32,
    r: u32,
    p: u32,
) -> anyhow::Result<Zeroizing<[u8; KEY_BYTES]>> {
    validate_scrypt_params(n, r, p)?;
    let log_n = n
        .checked_ilog2()
        .ok_or_else(|| anyhow!("invalid scrypt N"))?;
    let params =
        scrypt::Params::new(log_n as u8, r, p, KEY_BYTES).context("invalid scrypt parameters")?;
    let mut out = Zeroizing::new([0u8; KEY_BYTES]);
    scrypt::scrypt(passphrase, salt, &params, out.as_mut()).context("scrypt derivation failed")?;
    Ok(out)
}

fn validate_scrypt_params(n: u32, r: u32, p: u32) -> anyhow::Result<()> {
    if n < 2 || !n.is_power_of_two() || n > (1 << 17) {
        bail!("scrypt N out of bounds");
    }
    if !(1..=16).contains(&r) {
        bail!("scrypt r out of bounds");
    }
    if !(1..=16).contains(&p) {
        bail!("scrypt p out of bounds");
    }
    Ok(())
}

fn aad(name: &str) -> Vec<u8> {
    aad_for_scheme(name, WRAP_SCHEME)
}

fn aad_for_scheme(name: &str, scheme: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + scheme.len() + 1);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(scheme.as_bytes());
    out.push(WRAP_META_VERSION);
    out
}

fn protected_record_aad(name: &str, meta: &WrapMeta) -> Vec<u8> {
    // Mirrors vault-sandbox stableJson: sorted keys, no whitespace.
    let record = match meta.record_meta.as_ref() {
        Some(ProtectedRecordMeta::Static) => "{\"kind\":\"static\"}".to_string(),
        Some(ProtectedRecordMeta::Keypair { public_key }) => format!(
            "{{\"kind\":\"keypair\",\"public_key\":{}}}",
            json_string(&public_key.to_ascii_lowercase())
        ),
        None => "null".to_string(),
    };
    format!(
        "{{\"domain\":\"avault:protected-record:aad:v2\",\"name\":{},\"record\":{},\"scheme\":{},\"version\":{}}}",
        json_string(name),
        record,
        json_string(&meta.scheme),
        meta.v
    )
    .into_bytes()
}

fn json_string(value: &str) -> String {
    serde_json::to_string(value).expect("string JSON serialization cannot fail")
}

fn b64(raw: &[u8]) -> String {
    B64.encode(raw)
}

fn unb64(text: &str, field: &str) -> anyhow::Result<Vec<u8>> {
    B64.decode(text.as_bytes())
        .with_context(|| format!("{field} is not valid base64"))
}

fn decode_nonce(text: &str, field: &str) -> anyhow::Result<[u8; NONCE_BYTES]> {
    let raw = unb64(text, field)?;
    if raw.len() != NONCE_BYTES {
        bail!("{field} has invalid length");
    }
    let mut nonce = [0u8; NONCE_BYTES];
    nonce.copy_from_slice(&raw);
    Ok(nonce)
}

fn slice_to_key(key: &[u8]) -> anyhow::Result<&[u8; KEY_BYTES]> {
    key.try_into().map_err(|_| anyhow!("invalid key length"))
}

fn default_wrap_meta_version() -> u8 {
    WRAP_META_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MASTER_KEY: [u8; KEY_BYTES] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];

    #[test]
    fn constants_match_p0_wire_format() {
        assert_eq!(KEY_BYTES, 32);
        assert_eq!(NONCE_BYTES, 12);
        assert_eq!(WRAP_SCHEME, "machine-aesgcm-v1");
        assert_eq!(EXPORT_SCHEME, "machine-key-export-v1");
    }

    #[test]
    fn roundtrip() {
        let sealed = seal(&MASTER_KEY, "OPENAI_API_KEY", b"sk-test").unwrap();
        let opened = open(&MASTER_KEY, "OPENAI_API_KEY", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"sk-test");

        let meta: serde_json::Value = serde_json::from_str(&sealed.wrap_meta).unwrap();
        assert_eq!(meta["v"], 1);
        assert_eq!(meta["scheme"], WRAP_SCHEME);
        assert!(meta["wrapped_dek"].as_str().unwrap().len() > 32);
        assert!(meta["dek_nonce"].as_str().unwrap().len() > 8);
    }

    #[test]
    fn typed_seed_envelope_cannot_cross_keypair_boundary_or_be_retagged() {
        let seed = [0x42u8; crate::BIP39_SEED_BYTES];
        let sealed = seal_hd_seed(&MASTER_KEY, "HD_WALLET", &seed).unwrap();
        assert_eq!(envelope_kind(&sealed).unwrap(), EnvelopeKind::HdSeed);
        assert_eq!(
            open_hd_seed(&MASTER_KEY, "HD_WALLET", &sealed)
                .unwrap()
                .as_slice(),
            seed
        );
        assert!(open(&MASTER_KEY, "HD_WALLET", &sealed).is_err());
        assert!(open_with_dek(&MASTER_KEY, "HD_WALLET", &sealed).is_err());

        let private = seal(&MASTER_KEY, "PRIVATE_KEY", &[0x11u8; KEY_BYTES]).unwrap();
        assert_eq!(envelope_kind(&private).unwrap(), EnvelopeKind::Legacy);
        assert!(open_hd_seed(&MASTER_KEY, "PRIVATE_KEY", &private).is_err());

        let mut retagged = sealed.clone();
        let mut meta: serde_json::Value = serde_json::from_str(&retagged.wrap_meta).unwrap();
        meta["scheme"] = json!(WRAP_SCHEME);
        retagged.wrap_meta = meta.to_string();
        assert!(open(&MASTER_KEY, "HD_WALLET", &retagged).is_err());
        assert!(open_hd_seed(&MASTER_KEY, "OTHER", &sealed).is_err());
        assert!(open_hd_seed(&[7; KEY_BYTES], "HD_WALLET", &sealed).is_err());
        for len in [0, 32, 63, 65] {
            assert!(seal_hd_seed(&MASTER_KEY, "HD_WALLET", &vec![1; len]).is_err());
            let bad_length =
                seal_with_scheme(&MASTER_KEY, "HD_WALLET", &vec![1; len], HD_SEED_WRAP_SCHEME)
                    .unwrap();
            assert!(open_hd_seed(&MASTER_KEY, "HD_WALLET", &bad_length).is_err());
        }
        for len in [32, 64] {
            let mut legacy = seal(&MASTER_KEY, "HD_WALLET", &vec![1; len]).unwrap();
            let mut meta: serde_json::Value = serde_json::from_str(&legacy.wrap_meta).unwrap();
            meta["scheme"] = json!(HD_SEED_WRAP_SCHEME);
            legacy.wrap_meta = meta.to_string();
            assert!(open_hd_seed(&MASTER_KEY, "HD_WALLET", &legacy).is_err());
        }
        for (field, value) in [
            ("v", json!(2)),
            ("scheme", json!("unknown")),
            ("record_meta", json!({"kind":"static"})),
        ] {
            let mut modified = sealed.clone();
            let mut meta: serde_json::Value = serde_json::from_str(&modified.wrap_meta).unwrap();
            meta[field] = value;
            modified.wrap_meta = meta.to_string();
            assert!(open_hd_seed(&MASTER_KEY, "HD_WALLET", &modified).is_err());
        }
        let mut damaged = sealed.clone();
        let mut ciphertext = unb64(&damaged.ciphertext, "ciphertext").unwrap();
        ciphertext[0] ^= 1;
        damaged.ciphertext = b64(&ciphertext);
        assert!(open_hd_seed(&MASTER_KEY, "HD_WALLET", &damaged).is_err());
    }

    #[test]
    fn hd_envelope_matches_independent_aesgcm_vector_and_has_no_empty_aad_fallback() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/vectors/hd_wallets.json")).unwrap();
        let vector = &fixture["envelope"];
        let master: [u8; KEY_BYTES] = hex::decode(vector["master"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let dek: [u8; KEY_BYTES] = hex::decode(vector["dek"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let name = vector["name"].as_str().unwrap();
        let seed = hex::decode(fixture["bip86_seed"].as_str().unwrap()).unwrap();
        let mut sealed: Sealed = serde_json::from_value(vector["sealed"].clone()).unwrap();
        assert_eq!(
            aad_for_scheme(name, HD_SEED_WRAP_SCHEME),
            hex::decode(vector["aad"].as_str().unwrap()).unwrap()
        );
        assert_eq!(
            open_hd_seed(&master, name, &sealed).unwrap().as_slice(),
            seed
        );
        let nonce = decode_nonce(&sealed.nonce, "nonce").unwrap();
        assert_eq!(
            b64(&encrypt_with_key(
                &dek,
                &nonce,
                &seed,
                &aad_for_scheme(name, HD_SEED_WRAP_SCHEME)
            )
            .unwrap()),
            sealed.ciphertext
        );
        assert!(open_with_dek(&dek, name, &sealed).is_err());
        sealed.ciphertext = b64(&encrypt_with_key(&dek, &nonce, &seed, &[]).unwrap());
        assert!(open_hd_seed(&master, name, &sealed).is_err());
    }

    #[test]
    fn wrong_master_fails() {
        let sealed = seal(&MASTER_KEY, "OPENAI_API_KEY", b"sk-test").unwrap();
        let wrong = [7u8; KEY_BYTES];
        assert!(open(&wrong, "OPENAI_API_KEY", &sealed).is_err());
    }

    #[test]
    fn aad_name_mismatch_fails_for_p1_envelope() {
        let sealed = seal(&MASTER_KEY, "OPENAI_API_KEY", b"sk-test").unwrap();
        assert!(open(&MASTER_KEY, "ANTHROPIC_API_KEY", &sealed).is_err());
    }

    #[test]
    fn field_record_names_bind_standard_envelopes() {
        // Avibe multi-field secrets: the default field is the record named by the bare secret
        // name and an extra field is the record `<secret>.<field>`. avault treats the name as an
        // opaque AAD string, so a field envelope must open only under its own record name.
        let sealed = seal(&MASTER_KEY, "GITHUB_LOGIN.username", b"octocat").unwrap();
        let opened = open(&MASTER_KEY, "GITHUB_LOGIN.username", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"octocat");
        assert!(open(&MASTER_KEY, "GITHUB_LOGIN", &sealed).is_err());
        assert!(open(&MASTER_KEY, "GITHUB_LOGIN.password", &sealed).is_err());

        let default_field = seal(&MASTER_KEY, "GITHUB_LOGIN", b"hunter2").unwrap();
        assert!(open(&MASTER_KEY, "GITHUB_LOGIN.username", &default_field).is_err());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let mut sealed = seal(&MASTER_KEY, "OPENAI_API_KEY", b"sk-test").unwrap();
        let mut ct = unb64(&sealed.ciphertext, "ciphertext").unwrap();
        ct[0] ^= 0x80;
        sealed.ciphertext = b64(&ct);
        assert!(open(&MASTER_KEY, "OPENAI_API_KEY", &sealed).is_err());
    }

    #[test]
    fn opens_known_answer_p1_vector() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/p1_aad_vector.json")).unwrap();
        assert_eq!(
            vector["aad_b64"],
            b64(&aad(vector["name"].as_str().unwrap()))
        );
        let master = unb64(vector["master_key_b64"].as_str().unwrap(), "master_key").unwrap();
        let master: [u8; KEY_BYTES] = master.try_into().unwrap();
        let sealed: Sealed = serde_json::from_value(vector["sealed"].clone()).unwrap();
        let opened = open(&master, vector["name"].as_str().unwrap(), &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"sk-known-answer");
    }

    #[test]
    fn opens_p0_python_no_aad_vector_for_read_compatibility() {
        let sealed = Sealed {
            ciphertext: "gbSQ4CgEA//jJu56fOvXZE0hKkc9LktZoM+58v2Dsw==".to_string(),
            nonce: "MDEyMzQ1Njc4OTo7".to_string(),
            wrap_meta: json!({
                "v": 1,
                "scheme": WRAP_SCHEME,
                "wrapped_dek": "suj8cHJp0VSVnU1txzlNBBmnMD/TUGlEHy4kjvt+g7RlXgPlB6d7YQpDbhPKDEg7",
                "dek_nonce": "QEFCQ0RFRkdISUpL"
            })
            .to_string(),
        };
        let opened = open(&MASTER_KEY, "OPENAI_API_KEY", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"p0-python-value");
    }

    #[test]
    fn opens_with_released_dek_and_preserves_aad_rejection() {
        let dek = [0x99u8; KEY_BYTES];
        let value_nonce = [0x11u8; NONCE_BYTES];
        let ciphertext =
            encrypt_with_key(&dek, &value_nonce, b"protected-key", &aad("PROTECTED_KEY")).unwrap();
        let sealed = Sealed {
            ciphertext: b64(&ciphertext),
            nonce: b64(&value_nonce),
            wrap_meta: json!({
                "v": 1,
                "scheme": WRAP_SCHEME,
                "wrapped_dek": "",
                "dek_nonce": ""
            })
            .to_string(),
        };

        let opened = open_with_dek(&dek, "PROTECTED_KEY", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"protected-key");
        assert!(open_with_dek(&dek, "OTHER_KEY", &sealed).is_err());
    }

    #[test]
    fn released_dek_rejects_legacy_empty_aad_ciphertext() {
        let dek = [0x99u8; KEY_BYTES];
        let value_nonce = [0x11u8; NONCE_BYTES];
        let ciphertext = encrypt_with_key(&dek, &value_nonce, b"protected-key", &[]).unwrap();
        let sealed = Sealed {
            ciphertext: b64(&ciphertext),
            nonce: b64(&value_nonce),
            wrap_meta: json!({
                "v": 1,
                "scheme": WRAP_SCHEME,
                "wrapped_dek": "",
                "dek_nonce": ""
            })
            .to_string(),
        };

        assert!(open_with_dek(&dek, "PROTECTED_KEY", &sealed).is_err());
    }

    #[test]
    fn protected_record_aad_matches_sandbox_stable_json_static() {
        let meta: WrapMeta = serde_json::from_value(json!({
            "v": 1,
            "scheme": WRAP_SCHEME,
            "wrapped_dek": "",
            "dek_nonce": "",
            "record_meta": {"kind": "static"}
        }))
        .unwrap();
        let aad = String::from_utf8(protected_record_aad("AI_RELAY_KEY_3", &meta)).unwrap();
        assert_eq!(
            aad,
            "{\"domain\":\"avault:protected-record:aad:v2\",\"name\":\"AI_RELAY_KEY_3\",\"record\":{\"kind\":\"static\"},\"scheme\":\"machine-aesgcm-v1\",\"version\":1}"
        );
    }

    #[test]
    fn protected_record_aad_matches_sandbox_stable_json_field_record() {
        let meta: WrapMeta = serde_json::from_value(json!({
            "v": 1,
            "scheme": WRAP_SCHEME,
            "wrapped_dek": "",
            "dek_nonce": "",
            "record_meta": {"kind": "static"}
        }))
        .unwrap();
        let aad = String::from_utf8(protected_record_aad("GITHUB_LOGIN.username", &meta)).unwrap();
        assert_eq!(
            aad,
            "{\"domain\":\"avault:protected-record:aad:v2\",\"name\":\"GITHUB_LOGIN.username\",\"record\":{\"kind\":\"static\"},\"scheme\":\"machine-aesgcm-v1\",\"version\":1}"
        );
    }

    #[test]
    fn protected_record_aad_matches_sandbox_stable_json_keypair() {
        let meta: WrapMeta = serde_json::from_value(json!({
            "v": 1,
            "scheme": WRAP_SCHEME,
            "wrapped_dek": "",
            "dek_nonce": "",
            "record_meta": {
                "kind": "keypair",
                "public_key": "ABCDEF0123456789"
            }
        }))
        .unwrap();
        let aad = String::from_utf8(protected_record_aad("ETH_SIGNING_KEY", &meta)).unwrap();
        assert_eq!(
            aad,
            "{\"domain\":\"avault:protected-record:aad:v2\",\"name\":\"ETH_SIGNING_KEY\",\"record\":{\"kind\":\"keypair\",\"public_key\":\"abcdef0123456789\"},\"scheme\":\"machine-aesgcm-v1\",\"version\":1}"
        );
    }

    #[test]
    fn opens_sandbox_v2_static_record_with_released_dek() {
        let dek = [0x99u8; KEY_BYTES];
        let value_nonce = [0x11u8; NONCE_BYTES];
        let aad = b"{\"domain\":\"avault:protected-record:aad:v2\",\"name\":\"AI_RELAY_KEY_3\",\"record\":{\"kind\":\"static\"},\"scheme\":\"machine-aesgcm-v1\",\"version\":1}";
        let ciphertext = encrypt_with_key(&dek, &value_nonce, b"protected-key", aad).unwrap();
        let sealed = Sealed {
            ciphertext: b64(&ciphertext),
            nonce: b64(&value_nonce),
            wrap_meta: json!({
                "v": 1,
                "scheme": WRAP_SCHEME,
                "wrapped_dek": "",
                "dek_nonce": "",
                "record_meta": {"kind": "static"}
            })
            .to_string(),
        };

        let opened = open_with_dek(&dek, "AI_RELAY_KEY_3", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"protected-key");
        assert!(open_with_dek(&dek, "OTHER_KEY", &sealed).is_err());
    }

    #[test]
    fn opens_sandbox_v2_field_record_only_under_its_record_name() {
        let dek = [0x77u8; KEY_BYTES];
        let value_nonce = [0x33u8; NONCE_BYTES];
        let aad = b"{\"domain\":\"avault:protected-record:aad:v2\",\"name\":\"GITHUB_LOGIN.username\",\"record\":{\"kind\":\"static\"},\"scheme\":\"machine-aesgcm-v1\",\"version\":1}";
        let ciphertext = encrypt_with_key(&dek, &value_nonce, b"octocat", aad).unwrap();
        let sealed = Sealed {
            ciphertext: b64(&ciphertext),
            nonce: b64(&value_nonce),
            wrap_meta: json!({
                "v": 1,
                "scheme": WRAP_SCHEME,
                "wrapped_dek": "",
                "dek_nonce": "",
                "record_meta": {"kind": "static"}
            })
            .to_string(),
        };

        let opened = open_with_dek(&dek, "GITHUB_LOGIN.username", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"octocat");
        assert!(open_with_dek(&dek, "GITHUB_LOGIN", &sealed).is_err());
        assert!(open_with_dek(&dek, "GITHUB_LOGIN.password", &sealed).is_err());
    }

    #[test]
    fn opens_sandbox_v2_keypair_record_for_signing() {
        let dek = [0x53u8; KEY_BYTES];
        let value_nonce = [0x22u8; NONCE_BYTES];
        let private_key_hex = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
        let private_key = hex::decode(private_key_hex).unwrap();
        let aad = b"{\"domain\":\"avault:protected-record:aad:v2\",\"name\":\"ETH_SIGNING_KEY\",\"record\":{\"kind\":\"keypair\",\"public_key\":\"abcdef0123456789\"},\"scheme\":\"machine-aesgcm-v1\",\"version\":1}";
        let ciphertext = encrypt_with_key(&dek, &value_nonce, &private_key, aad).unwrap();
        let sealed = Sealed {
            ciphertext: b64(&ciphertext),
            nonce: b64(&value_nonce),
            wrap_meta: json!({
                "v": 1,
                "scheme": WRAP_SCHEME,
                "wrapped_dek": "",
                "dek_nonce": "",
                "record_meta": {
                    "kind": "keypair",
                    "public_key": "ABCDEF0123456789"
                }
            })
            .to_string(),
        };

        let opened = open_with_dek(&dek, "ETH_SIGNING_KEY", &sealed).unwrap();
        assert_eq!(hex::encode(opened.as_slice()), private_key_hex);
        let mut signing_key = Zeroizing::new([0u8; KEY_BYTES]);
        signing_key.copy_from_slice(opened.as_slice());
        let signature = LocalSignerProvider
            .sign_digest(
                SignatureScheme::EcdsaSecp256k1Der,
                &signing_key,
                &[0u8; KEY_BYTES],
            )
            .unwrap();
        assert!(!signature.signature.is_empty());
    }

    #[test]
    fn opens_documented_p0_wrap_meta_without_version() {
        let sealed = Sealed {
            ciphertext: "gbSQ4CgEA//jJu56fOvXZE0hKkc9LktZoM+58v2Dsw==".to_string(),
            nonce: "MDEyMzQ1Njc4OTo7".to_string(),
            wrap_meta: json!({
                "scheme": WRAP_SCHEME,
                "wrapped_dek": "suj8cHJp0VSVnU1txzlNBBmnMD/TUGlEHy4kjvt+g7RlXgPlB6d7YQpDbhPKDEg7",
                "dek_nonce": "QEFCQ0RFRkdISUpL"
            })
            .to_string(),
        };
        let opened = open(&MASTER_KEY, "OPENAI_API_KEY", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"p0-python-value");
    }

    #[test]
    fn export_import_roundtrip() {
        let blob = export_master_key(&MASTER_KEY, b"correct horse battery staple").unwrap();
        let imported = import_master_key(&blob, b"correct horse battery staple").unwrap();
        assert_eq!(imported.as_ref(), &MASTER_KEY);
        assert!(import_master_key(&blob, b"wrong").is_err());
    }

    #[test]
    fn imports_p0_python_export_vector() {
        let blob = ExportBlob {
            scheme: EXPORT_SCHEME.to_string(),
            kdf: "scrypt".to_string(),
            n: SCRYPT_N,
            r: SCRYPT_R,
            p: SCRYPT_P,
            salt: "c2FsdHlzYWx0eXNhbHQh".to_string(),
            nonce: "KCkqKywtLi8wMTIz".to_string(),
            ciphertext: "tPZK1A2HjfEGQHGTIaLP0fexWVdzlWPip9Ze0b909RrXyIjE/1sj0YZFTYnOxflB"
                .to_string(),
        };
        let imported = import_master_key(&blob, b"p0-passphrase").unwrap();
        assert_eq!(imported.as_ref(), &MASTER_KEY);
    }
}
