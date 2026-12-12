use crate::{b64, unb64, KEY_BYTES, NONCE_BYTES, WRAP_META_VERSION, WRAP_SCHEME};
use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce};
use anyhow::bail;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256, single_shot_open, Deserializable, Kem,
    OpModeR, Serializable,
};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

type HpkeKem = X25519HkdfSha256;
type HpkePrivateKey = <HpkeKem as Kem>::PrivateKey;
type HpkePublicKey = <HpkeKem as Kem>::PublicKey;
type HpkeEncappedKey = <HpkeKem as Kem>::EncappedKey;

/// Blind-box scheme identifier used on the JSON wire.
pub const BLIND_BOX_SCHEME: &str = "hpke-x25519-hkdfsha256-aes256gcm-v1";
/// HPKE `info` string for avault blind boxes.
pub const BLIND_BOX_HPKE_INFO: &[u8] = b"avault:blind-box:v1";
/// Domain separator for operation-bound blind-box AAD.
pub const BLIND_BOX_AAD_DOMAIN: &[u8] = b"avault:blind-box:aad:v1";
const CLI_DERIVED_RECEIVER_SALT: &[u8] = b"avault:blind-box:receiver-salt:v1";
const CLI_DERIVED_RECEIVER_INFO: &[u8] = b"avault:blind-box:receiver-x25519:v1";
const BLIND_BOX_PURPOSE_SEAL: &str = "seal";
const BLIND_BOX_PURPOSE_AGENT_DELIVER: &str = "agent-deliver";
const BLIND_BOX_PURPOSE_AGENT_SIGN: &str = "agent-sign";
/// Domain-separated blind-box purpose for Standard-tier owner reveal (`avault rebox`).
pub const BLIND_BOX_PURPOSE_STANDARD_REVEAL: &str = "standard-reveal";

const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";
/// RFC 9180 §4.1 suite_id for DHKEM(X25519, HKDF-SHA256) (KEM ID 0x0020).
const HPKE_KEM_SUITE_ID: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];
/// RFC 9180 §5.1 suite_id for KEM=0x0020, KDF=0x0001 (HKDF-SHA256), AEAD=0x0002 (AES-256-GCM).
const HPKE_SUITE_ID: [u8; 10] = [b'H', b'P', b'K', b'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x02];
const HPKE_MODE_BASE: u8 = 0x00;

/// Browser-to-avault blind box.
///
/// `enc` is the HPKE encapsulated key and `ct` is ciphertext plus AEAD tag.
/// Both byte strings are standard base64. The HPKE mode is Base with
/// DHKEM-X25519-HKDF-SHA256, HKDF-SHA256, and AES-256-GCM.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BlindBox {
    pub scheme: String,
    pub enc: String,
    pub ct: String,
}

/// Operation context authenticated by a blind box.
///
/// The browser constructs the same context before HPKE sealing. avault constructs
/// it again from the approved operation before opening; a blind box from one
/// operation therefore cannot be replayed into a different name, scope, or
/// signing digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindBoxContext {
    purpose: &'static str,
    name: String,
    grant_id: Option<String>,
    sign_scheme: Option<String>,
    digest: Option<[u8; KEY_BYTES]>,
    approval_nonce: Option<Vec<u8>>,
    approval_expires_at_unix: Option<u64>,
    operation_hash: Option<[u8; KEY_BYTES]>,
}

impl BlindBoxContext {
    /// Context for `seal --blind-box` standard-tier creation.
    pub fn seal(name: &str) -> Self {
        Self::new(BLIND_BOX_PURPOSE_SEAL, name)
    }

    /// Context for a standard Ed25519/Solana keypair import.
    pub fn keypair_import(name: &str, curve: &str, format: &str) -> Self {
        Self::new("keypair-import", name).with_scheme(&format!("{curve}:{format}"))
    }

    /// Context for an agent grant that caches a delivery DEK under a grant id.
    pub fn agent_deliver(grant_id: &str, name: &str) -> Self {
        Self::new(BLIND_BOX_PURPOSE_AGENT_DELIVER, name).with_grant_id(grant_id)
    }

    /// Context for an agent grant that caches a signing DEK for one approved digest.
    pub fn agent_sign(
        grant_id: &str,
        name: &str,
        sign_scheme: &str,
        digest: &[u8; KEY_BYTES],
    ) -> Self {
        Self::new(BLIND_BOX_PURPOSE_AGENT_SIGN, name)
            .with_grant_id(grant_id)
            .with_signing(sign_scheme, digest)
    }

    /// Context for Standard-tier owner reveal (`avault rebox`), binding the single-use
    /// verification request id, exact record name, and viewer's ephemeral X25519 public key.
    pub fn standard_reveal(
        request_id: &str,
        name: &str,
        recipient_public_key: &[u8; KEY_BYTES],
    ) -> Self {
        let op_hash = Self::operation_hash(&[
            BLIND_BOX_PURPOSE_STANDARD_REVEAL.as_bytes(),
            request_id.as_bytes(),
            name.as_bytes(),
            recipient_public_key.as_slice(),
        ]);
        Self::new(BLIND_BOX_PURPOSE_STANDARD_REVEAL, name)
            .with_grant_id(request_id)
            .with_operation_hash(op_hash)
    }

    fn new(purpose: &'static str, name: &str) -> Self {
        Self {
            purpose,
            name: name.to_string(),
            grant_id: None,
            sign_scheme: None,
            digest: None,
            approval_nonce: None,
            approval_expires_at_unix: None,
            operation_hash: None,
        }
    }

    fn with_grant_id(mut self, grant_id: &str) -> Self {
        self.grant_id = Some(grant_id.to_string());
        self
    }

    fn with_scheme(mut self, scheme: &str) -> Self {
        self.sign_scheme = Some(scheme.to_string());
        self
    }

    fn with_signing(mut self, sign_scheme: &str, digest: &[u8; KEY_BYTES]) -> Self {
        self.sign_scheme = Some(sign_scheme.to_string());
        self.digest = Some(*digest);
        self
    }

    /// Add a per-approval nonce and expiry to prevent replay of old browser releases.
    pub fn with_approval(mut self, nonce: &[u8], expires_at_unix: u64) -> Self {
        self.approval_nonce = Some(nonce.to_vec());
        self.approval_expires_at_unix = Some(expires_at_unix);
        self
    }

    /// Add a SHA-256 commitment to the approved operation details.
    pub fn with_operation_hash(mut self, operation_hash: [u8; KEY_BYTES]) -> Self {
        self.operation_hash = Some(operation_hash);
        self
    }

    /// Build a stable SHA-256 commitment from length-prefixed operation fields.
    pub fn operation_hash(fields: &[&[u8]]) -> [u8; KEY_BYTES] {
        let mut hasher = Sha256::new();
        for field in fields {
            let len = u32::try_from(field.len()).expect("operation hash field length fits u32");
            hasher.update(len.to_be_bytes());
            hasher.update(field);
        }
        hasher.finalize().into()
    }

    /// Return the exact HPKE AAD bytes for this context.
    ///
    /// Encoding:
    /// `BLIND_BOX_AAD_DOMAIN || field(purpose) || field(name) ||
    /// field(WRAP_SCHEME) || field([WRAP_META_VERSION]) || field(grant_id or "")
    /// || field("") || field(sign_scheme or "") || field(digest or "")
    /// || field(approval_nonce or "") || field(approval_expires_at_unix_be or "")
    /// || field(operation_hash or "")`,
    /// where `field(x) = uint32_be(len(x)) || x`.
    pub fn aad_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(BLIND_BOX_AAD_DOMAIN);
        push_aad_field(&mut out, self.purpose.as_bytes());
        push_aad_field(&mut out, self.name.as_bytes());
        push_aad_field(&mut out, WRAP_SCHEME.as_bytes());
        push_aad_field(&mut out, &[WRAP_META_VERSION]);
        push_aad_field(&mut out, self.grant_id.as_deref().unwrap_or("").as_bytes());
        // Reserved empty field keeps the v1 AAD layout stable while grant_id is the only scope.
        push_aad_field(&mut out, &[]);
        push_aad_field(
            &mut out,
            self.sign_scheme.as_deref().unwrap_or("").as_bytes(),
        );
        push_aad_field(
            &mut out,
            self.digest.as_ref().map(|d| d.as_slice()).unwrap_or(&[]),
        );
        push_aad_field(&mut out, self.approval_nonce.as_deref().unwrap_or(&[]));
        push_aad_field(
            &mut out,
            self.approval_expires_at_unix
                .map(|v| v.to_be_bytes())
                .as_ref()
                .map(|v| v.as_slice())
                .unwrap_or(&[]),
        );
        push_aad_field(
            &mut out,
            self.operation_hash
                .as_ref()
                .map(|d| d.as_slice())
                .unwrap_or(&[]),
        );
        out
    }

    pub fn purpose(&self) -> &'static str {
        self.purpose
    }
}

fn push_aad_field(out: &mut Vec<u8>, value: &[u8]) {
    let len = u32::try_from(value.len()).expect("blind-box AAD field length fits u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
}

/// In-memory X25519 receiver keypair for opening blind boxes.
///
/// The private key type from `hpke` wraps `x25519-dalek::StaticSecret`, which is
/// zeroize-on-drop.
pub struct BlindBoxKeypair {
    private_key: HpkePrivateKey,
    public_key: HpkePublicKey,
}

impl BlindBoxKeypair {
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.to_bytes().to_vec()
    }

    pub fn public_key_b64(&self) -> String {
        b64(&self.public_key_bytes())
    }

    pub fn fingerprint_hex(&self) -> String {
        let digest = Sha256::digest(self.public_key_bytes());
        hex::encode(digest)
    }

    pub fn open(
        &self,
        blind_box: &BlindBox,
        context: &BlindBoxContext,
    ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        open_blind_box_with_private_key(&self.private_key, blind_box, context)
    }
}

/// Generate a fresh in-memory blind-box receiver keypair.
pub fn generate_blind_box_keypair() -> BlindBoxKeypair {
    let mut ikm = Zeroizing::new([0u8; KEY_BYTES]);
    OsRng.fill_bytes(ikm.as_mut());
    derive_blind_box_keypair(ikm.as_ref())
}

/// Derive the one-shot CLI receiver keypair from the machine master key.
///
/// The resident agent will use a fresh in-memory keypair for its process lifetime.
/// The one-shot CLI cannot keep a random private key across `pubkey` and `seal`,
/// so it deterministically derives a receiver keypair from the already-resident
/// master key, never stores it, and drops it after the operation.
pub fn derive_blind_box_keypair_from_master(master_key: &[u8; KEY_BYTES]) -> BlindBoxKeypair {
    let hkdf = Hkdf::<Sha256>::new(Some(CLI_DERIVED_RECEIVER_SALT), master_key);
    let mut ikm = Zeroizing::new([0u8; KEY_BYTES]);
    hkdf.expand(CLI_DERIVED_RECEIVER_INFO, ikm.as_mut())
        .expect("HKDF output length is fixed");
    derive_blind_box_keypair(ikm.as_ref())
}

fn derive_blind_box_keypair(ikm: &[u8]) -> BlindBoxKeypair {
    let (private_key, public_key) = HpkeKem::derive_keypair(ikm);
    BlindBoxKeypair {
        private_key,
        public_key,
    }
}

fn open_blind_box_with_private_key(
    private_key: &HpkePrivateKey,
    blind_box: &BlindBox,
    context: &BlindBoxContext,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    if blind_box.scheme != BLIND_BOX_SCHEME {
        bail!("unsupported blind-box scheme");
    }
    let enc = unb64(&blind_box.enc, "enc")?;
    let ct = unb64(&blind_box.ct, "ct")?;
    let encapped_key =
        HpkeEncappedKey::from_bytes(&enc).map_err(|_| anyhow::anyhow!("enc has invalid length"))?;
    let plaintext = single_shot_open::<AesGcm256, HkdfSha256, HpkeKem>(
        &OpModeR::Base,
        private_key,
        &encapped_key,
        BLIND_BOX_HPKE_INFO,
        &ct,
        &context.aad_bytes(),
    )
    .map_err(|_| anyhow::anyhow!("blind-box open failed"))?;
    Ok(Zeroizing::new(plaintext))
}

/// Decode and validate a base64-encoded 32-byte X25519 blind-box recipient public key.
///
/// Rejects every RFC 7748 low-order point (including non-canonical `>= p` and bit-255-set
/// encodings) in constant time via a clamped X25519 contributory check.
pub fn parse_blind_box_public_key(public_key_b64: &str) -> anyhow::Result<[u8; KEY_BYTES]> {
    let bytes = unb64(public_key_b64, "recipient_public_key")?;
    let raw: [u8; KEY_BYTES] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("recipient_public_key must be exactly 32 bytes"))?;
    // Any clamped scalar k = 8*m (2^251 <= m < 2^252) is coprime to both the prime
    // Curve25519 order L and its quadratic twist order L_twist, so X25519(k, u) == 0
    // iff u is a low-order point.
    let probe = x25519_dalek::StaticSecret::from([0x08; KEY_BYTES]);
    let dh = probe.diffie_hellman(&x25519_dalek::PublicKey::from(raw));
    if !dh.was_contributory() {
        bail!("recipient_public_key is a low-order X25519 point");
    }
    Ok(raw)
}

fn hpke_labeled_extract(
    suite_id: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Zeroizing<[u8; KEY_BYTES]> {
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(
        HPKE_VERSION_LABEL.len() + suite_id.len() + label.len() + ikm.len(),
    ));
    labeled_ikm.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    let zero_salt = [0u8; KEY_BYTES];
    let key = if salt.is_empty() {
        zero_salt.as_slice()
    } else {
        salt
    };
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    mac.update(&labeled_ikm);
    let mut tag = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; KEY_BYTES]);
    out.copy_from_slice(&tag);
    tag.zeroize();
    out
}

fn hpke_labeled_expand(
    suite_id: &[u8],
    prk: &[u8; KEY_BYTES],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> anyhow::Result<()> {
    if out.len() > 255 * KEY_BYTES {
        bail!("HPKE expand length exceeds RFC 5869 bound");
    }
    let len_be = u16::try_from(out.len())
        .map_err(|_| anyhow::anyhow!("HPKE expand length exceeds u16"))?
        .to_be_bytes();
    let mut prev = Zeroizing::new([0u8; KEY_BYTES]);
    let mut written = 0usize;
    let mut counter: u8 = 1;
    while written < out.len() {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(prk)
            .map_err(|_| anyhow::anyhow!("invalid HPKE PRK length"))?;
        if counter > 1 {
            mac.update(prev.as_slice());
        }
        mac.update(&len_be);
        mac.update(HPKE_VERSION_LABEL);
        mac.update(suite_id);
        mac.update(label);
        mac.update(info);
        mac.update(&[counter]);
        let mut block = mac.finalize().into_bytes();
        prev.copy_from_slice(&block);
        block.zeroize();
        let take = (out.len() - written).min(KEY_BYTES);
        out[written..written + take].copy_from_slice(&prev[..take]);
        written += take;
        counter = counter
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("HPKE expand counter overflow"))?;
    }
    Ok(())
}

/// RFC 9180 Base-mode single-shot HPKE seal (DHKEM-X25519-HKDF-SHA256 / HKDF-SHA256 / AES-256-GCM).
///
/// Explicitly zeroizes the ephemeral X25519 secret, DH shared secret, HKDF-Extract/Expand
/// intermediates, AEAD key/nonce buffers, and the in-place plaintext buffer. Note: internal
/// AES round-key schedules inside `aes-gcm` follow the workspace `aes` crate feature set.
fn seal_blind_box_with_ephemeral(
    recipient_public_key_bytes: &[u8; KEY_BYTES],
    ephemeral_secret: x25519_dalek::StaticSecret,
    plaintext: &[u8],
    context: &BlindBoxContext,
) -> anyhow::Result<BlindBox> {
    let pk_r = x25519_dalek::PublicKey::from(*recipient_public_key_bytes);
    let enc = x25519_dalek::PublicKey::from(&ephemeral_secret).to_bytes();
    let dh = ephemeral_secret.diffie_hellman(&pk_r);
    drop(ephemeral_secret);
    if !dh.was_contributory() {
        bail!("recipient_public_key is a low-order X25519 point");
    }

    let mut kem_context = [0u8; KEY_BYTES * 2];
    kem_context[..KEY_BYTES].copy_from_slice(&enc);
    kem_context[KEY_BYTES..].copy_from_slice(recipient_public_key_bytes);

    let eae_prk = hpke_labeled_extract(&HPKE_KEM_SUITE_ID, &[], b"eae_prk", dh.as_bytes());
    drop(dh);
    let mut shared_secret = Zeroizing::new([0u8; KEY_BYTES]);
    hpke_labeled_expand(
        &HPKE_KEM_SUITE_ID,
        &eae_prk,
        b"shared_secret",
        &kem_context,
        &mut *shared_secret,
    )?;
    drop(eae_prk);

    let psk_id_hash = hpke_labeled_extract(&HPKE_SUITE_ID, &[], b"psk_id_hash", &[]);
    let info_hash = hpke_labeled_extract(&HPKE_SUITE_ID, &[], b"info_hash", BLIND_BOX_HPKE_INFO);
    let mut key_schedule_context = [0u8; 1 + KEY_BYTES * 2];
    key_schedule_context[0] = HPKE_MODE_BASE;
    key_schedule_context[1..1 + KEY_BYTES].copy_from_slice(&*psk_id_hash);
    key_schedule_context[1 + KEY_BYTES..].copy_from_slice(&*info_hash);

    let secret = hpke_labeled_extract(&HPKE_SUITE_ID, &*shared_secret, b"secret", &[]);
    drop(shared_secret);

    let mut key = Zeroizing::new([0u8; KEY_BYTES]);
    hpke_labeled_expand(
        &HPKE_SUITE_ID,
        &secret,
        b"key",
        &key_schedule_context,
        &mut *key,
    )?;
    let mut base_nonce = Zeroizing::new([0u8; NONCE_BYTES]);
    hpke_labeled_expand(
        &HPKE_SUITE_ID,
        &secret,
        b"base_nonce",
        &key_schedule_context,
        &mut *base_nonce,
    )?;
    drop(secret);

    let aad = context.aad_bytes();
    let mut buf = Zeroizing::new(Vec::with_capacity(plaintext.len() + 16));
    buf.extend_from_slice(plaintext);
    let cipher = Aes256Gcm::new((&*key).into());
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&*base_nonce), &aad, &mut buf)
        .map_err(|_| anyhow::anyhow!("blind-box seal failed"))?;
    drop(key);
    drop(base_nonce);
    buf.extend_from_slice(tag.as_slice());
    let ct = b64(&buf);
    drop(buf);

    Ok(BlindBox {
        scheme: BLIND_BOX_SCHEME.to_string(),
        enc: b64(&enc),
        ct,
    })
}

/// Seal `plaintext` into a one-way HPKE blind box for `recipient_public_key_b64` bound to `context`.
///
/// Uses OS CSPRNG (`OsRng`) for ephemeral HPKE encapsulation so every call produces fresh ciphertext.
pub fn seal_blind_box(
    recipient_public_key_b64: &str,
    plaintext: &[u8],
    context: &BlindBoxContext,
) -> anyhow::Result<BlindBox> {
    let raw = parse_blind_box_public_key(recipient_public_key_b64)?;
    let ephemeral_secret = x25519_dalek::StaticSecret::random_from_rng(OsRng);
    seal_blind_box_with_ephemeral(&raw, ephemeral_secret, plaintext, context)
}

#[cfg(test)]
pub(crate) fn seal_blind_box_for_tests(
    public_key_b64: &str,
    plaintext: &[u8],
    rng_seed: [u8; 32],
    context: &BlindBoxContext,
) -> anyhow::Result<BlindBox> {
    use hpke::rand_core::{CryptoRng, RngCore};
    use hpke::{single_shot_seal, OpModeS};

    let public_key_bytes = unb64(public_key_b64, "public_key")?;
    let public_key = HpkePublicKey::from_bytes(&public_key_bytes)
        .map_err(|_| anyhow::anyhow!("public_key has invalid length"))?;
    struct FixedRng([u8; 32], u64);
    impl RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            let mut out = [0u8; 4];
            self.fill_bytes(&mut out);
            u32::from_le_bytes(out)
        }

        fn next_u64(&mut self) -> u64 {
            let mut out = [0u8; 8];
            self.fill_bytes(&mut out);
            u64::from_le_bytes(out)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let mut written = 0usize;
            while written < dest.len() {
                let mut block_input = [0u8; 40];
                block_input[..32].copy_from_slice(&self.0);
                block_input[32..].copy_from_slice(&self.1.to_le_bytes());
                let block = Sha256::digest(block_input);
                let to_copy = (dest.len() - written).min(block.len());
                dest[written..written + to_copy].copy_from_slice(&block[..to_copy]);
                written += to_copy;
                self.1 = self.1.wrapping_add(1);
            }
        }
    }
    impl CryptoRng for FixedRng {}

    let mut rng = FixedRng(rng_seed, 0);
    let (encapped_key, ct) = single_shot_seal::<AesGcm256, HkdfSha256, HpkeKem, _>(
        &OpModeS::Base,
        &public_key,
        BLIND_BOX_HPKE_INFO,
        plaintext,
        &context.aad_bytes(),
        &mut rng,
    )
    .map_err(|_| anyhow::anyhow!("blind-box seal failed"))?;
    Ok(BlindBox {
        scheme: BLIND_BOX_SCHEME.to_string(),
        enc: b64(&encapped_key.to_bytes()),
        ct: b64(&ct),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER_KEY: [u8; KEY_BYTES] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];

    #[test]
    fn derived_keypair_opens_blind_box() {
        let keypair = derive_blind_box_keypair_from_master(&MASTER_KEY);
        let context = BlindBoxContext::seal("BLIND_SECRET");
        let blind_box = seal_blind_box_for_tests(
            &keypair.public_key_b64(),
            b"blind secret",
            [0x42u8; KEY_BYTES],
            &context,
        )
        .unwrap();
        let opened = keypair.open(&blind_box, &context).unwrap();
        assert_eq!(opened.as_slice(), b"blind secret");
    }

    #[test]
    fn opens_known_answer_blind_box_vector() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/vectors/p2_core_crypto.json"))
                .unwrap();
        let blind = &vector["blind_box"];
        assert_eq!(blind["scheme"], BLIND_BOX_SCHEME);
        assert_eq!(
            blind["hpke_info_utf8"],
            std::str::from_utf8(BLIND_BOX_HPKE_INFO).unwrap()
        );
        assert_eq!(blind["aad_domain_utf8"], "avault:blind-box:aad:v1");
        let master_key = hex::decode(blind["master_key_hex"].as_str().unwrap()).unwrap();
        let master_key: [u8; KEY_BYTES] = master_key.try_into().unwrap();
        let keypair = derive_blind_box_keypair_from_master(&master_key);
        assert_eq!(keypair.public_key_b64(), blind["public_key"]);
        assert_eq!(keypair.fingerprint_hex(), blind["fingerprint"]);
        let blind_box: BlindBox = serde_json::from_value(blind["box"].clone()).unwrap();
        let context = BlindBoxContext::seal(blind["context"]["name"].as_str().unwrap());
        assert_eq!(hex::encode(context.aad_bytes()), blind["aad_hex"]);
        let opened = keypair.open(&blind_box, &context).unwrap();
        assert_eq!(
            hex::encode(opened.as_slice()),
            blind["plaintext_hex"].as_str().unwrap()
        );
    }

    #[test]
    fn blind_box_aad_examples_match_vector_file() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/vectors/p2_core_crypto.json"))
                .unwrap();
        let cases = vector["blind_box_aad_examples"]["cases"]
            .as_array()
            .unwrap();
        for case in cases {
            let purpose = case["purpose"].as_str().unwrap();
            let name = case["name"].as_str().unwrap();
            let grant_id = case["grant_id"].as_str().unwrap_or("");
            let sign_scheme = case["sign_scheme"].as_str().unwrap();
            let digest_hex = case["digest_hex"].as_str().unwrap();
            let mut context = match purpose {
                "seal" => BlindBoxContext::seal(name),
                "agent-deliver" => BlindBoxContext::agent_deliver(grant_id, name),
                "agent-sign" => {
                    let digest: [u8; KEY_BYTES] =
                        hex::decode(digest_hex).unwrap().try_into().unwrap();
                    BlindBoxContext::agent_sign(grant_id, name, sign_scheme, &digest)
                }
                "keypair-import" => {
                    let (curve, format) = sign_scheme
                        .split_once(':')
                        .expect("keypair-import sign_scheme must contain curve and format");
                    BlindBoxContext::keypair_import(name, curve, format)
                }
                _ => panic!("unexpected blind-box AAD vector purpose"),
            };
            if let Some(nonce_hex) = case["approval_nonce_hex"]
                .as_str()
                .filter(|s| !s.is_empty())
            {
                let nonce = hex::decode(nonce_hex).unwrap();
                let expires_at = case["approval_expires_at_unix"].as_u64().unwrap();
                context = context.with_approval(&nonce, expires_at);
            }
            if let Some(operation_hash_hex) = case["operation_hash_hex"]
                .as_str()
                .filter(|s| !s.is_empty())
            {
                let operation_hash: [u8; KEY_BYTES] =
                    hex::decode(operation_hash_hex).unwrap().try_into().unwrap();
                if let Some(fields) = case["operation_hash_fields_hex"].as_array() {
                    let decoded_fields: Vec<Vec<u8>> = fields
                        .iter()
                        .map(|field| hex::decode(field.as_str().unwrap()).unwrap())
                        .collect();
                    let field_refs: Vec<&[u8]> = decoded_fields.iter().map(Vec::as_slice).collect();
                    assert_eq!(operation_hash, BlindBoxContext::operation_hash(&field_refs));
                }
                if let Some(ttl_secs) = case["ttl_secs"].as_u64() {
                    let ttl_secs = ttl_secs.to_be_bytes();
                    let expected = match purpose {
                        "agent-deliver" => BlindBoxContext::operation_hash(&[
                            b"agent-deliver",
                            name.as_bytes(),
                            ttl_secs.as_slice(),
                        ]),
                        "agent-sign" => BlindBoxContext::operation_hash(&[
                            b"agent-sign",
                            sign_scheme.as_bytes(),
                            context.digest.as_ref().unwrap().as_slice(),
                            ttl_secs.as_slice(),
                        ]),
                        _ => panic!("ttl_secs is only valid for agent grant vectors"),
                    };
                    assert_eq!(operation_hash, expected);
                }
                context = context.with_operation_hash(operation_hash);
            }
            assert_eq!(hex::encode(context.aad_bytes()), case["aad_hex"]);
        }
    }

    #[test]
    fn keypair_import_context_binds_curve_and_format() {
        let keypair = derive_blind_box_keypair_from_master(&MASTER_KEY);
        let context = BlindBoxContext::keypair_import("SOLANA_KEY", "ed25519", "base58-secret");
        let blind_box = seal_blind_box_for_tests(
            &keypair.public_key_b64(),
            b"base58 secret",
            [0x43u8; KEY_BYTES],
            &context,
        )
        .unwrap();
        assert_eq!(
            keypair.open(&blind_box, &context).unwrap().as_slice(),
            b"base58 secret"
        );
        assert!(keypair
            .open(
                &blind_box,
                &BlindBoxContext::keypair_import("SOLANA_KEY", "ed25519", "solana-cli-json"),
            )
            .is_err());
        assert!(keypair
            .open(
                &blind_box,
                &BlindBoxContext::keypair_import("SOLANA_KEY", "secp256k1", "base58-secret"),
            )
            .is_err());
    }
    #[test]
    fn opens_known_answer_keypair_import_blind_box_vector() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/vectors/p2_core_crypto.json"))
                .unwrap();
        let blind = &vector["keypair_import_blind_box"];
        assert_eq!(blind["scheme"], BLIND_BOX_SCHEME);
        assert_eq!(
            blind["hpke_info_utf8"],
            std::str::from_utf8(BLIND_BOX_HPKE_INFO).unwrap()
        );
        assert_eq!(blind["aad_domain_utf8"], "avault:blind-box:aad:v1");
        let master_key = hex::decode(blind["master_key_hex"].as_str().unwrap()).unwrap();
        let master_key: [u8; KEY_BYTES] = master_key.try_into().unwrap();
        let keypair = derive_blind_box_keypair_from_master(&master_key);
        assert_eq!(keypair.public_key_b64(), blind["public_key"]);
        assert_eq!(keypair.fingerprint_hex(), blind["fingerprint"]);
        let blind_box: BlindBox = serde_json::from_value(blind["box"].clone()).unwrap();
        let context = BlindBoxContext::keypair_import(
            blind["context"]["name"].as_str().unwrap(),
            blind["context"]["curve"].as_str().unwrap(),
            blind["context"]["format"].as_str().unwrap(),
        );
        assert_eq!(hex::encode(context.aad_bytes()), blind["aad_hex"]);
        let opened = keypair.open(&blind_box, &context).unwrap();
        assert_eq!(hex::encode(opened.as_slice()), blind["plaintext_hex"]);
    }

    #[test]
    fn rejects_wrong_blind_box_context() {
        let keypair = derive_blind_box_keypair_from_master(&MASTER_KEY);
        let context = BlindBoxContext::agent_sign(
            "gr_scope_a",
            "SIGNING_KEY",
            "ecdsa-secp256k1-recoverable",
            &[0x11u8; KEY_BYTES],
        )
        .with_approval(b"0123456789abcdef", 4_102_444_800);
        let blind_box = seal_blind_box_for_tests(
            &keypair.public_key_b64(),
            b"blind secret",
            [0x42u8; KEY_BYTES],
            &context,
        )
        .unwrap();
        let wrong_digest = BlindBoxContext::agent_sign(
            "gr_scope_a",
            "SIGNING_KEY",
            "ecdsa-secp256k1-recoverable",
            &[0x22u8; KEY_BYTES],
        )
        .with_approval(b"0123456789abcdef", 4_102_444_800);
        assert!(keypair.open(&blind_box, &wrong_digest).is_err());
        assert!(keypair
            .open(
                &blind_box,
                &BlindBoxContext::agent_deliver("gr_scope_a", "SIGNING_KEY")
                    .with_approval(b"0123456789abcdef", 4_102_444_800),
            )
            .is_err());
    }

    #[test]
    fn rejects_wrong_blind_box_scheme() {
        let keypair = derive_blind_box_keypair_from_master(&MASTER_KEY);
        let context = BlindBoxContext::seal("BLIND_SECRET");
        let mut blind_box = seal_blind_box_for_tests(
            &keypair.public_key_b64(),
            b"blind secret",
            [0x42u8; KEY_BYTES],
            &context,
        )
        .unwrap();
        blind_box.scheme = "wrong".to_string();
        assert!(keypair.open(&blind_box, &context).is_err());
    }

    #[test]
    fn standard_reveal_seal_and_open_round_trip_and_context_binding() {
        let viewer = generate_blind_box_keypair();
        let viewer_pk: [u8; KEY_BYTES] = viewer.public_key_bytes().try_into().unwrap();
        let context = BlindBoxContext::standard_reveal("vop_req_1", "PROXY_PASS", &viewer_pk);
        let box_a = seal_blind_box(&viewer.public_key_b64(), b"my-proxy-secret", &context).unwrap();
        let box_b = seal_blind_box(&viewer.public_key_b64(), b"my-proxy-secret", &context).unwrap();

        assert_eq!(box_a.scheme, BLIND_BOX_SCHEME);
        // Fresh ephemeral KEM per call: ciphertexts must differ even for identical inputs.
        assert_ne!(box_a.enc, box_b.enc);
        assert_ne!(box_a.ct, box_b.ct);
        assert_eq!(
            viewer.open(&box_a, &context).unwrap().as_slice(),
            b"my-proxy-secret"
        );
        assert_eq!(
            viewer.open(&box_b, &context).unwrap().as_slice(),
            b"my-proxy-secret"
        );

        // Wrong request_id, wrong name, wrong recipient pubkey, or wrong purpose must fail.
        assert!(viewer
            .open(
                &box_a,
                &BlindBoxContext::standard_reveal("vop_req_other", "PROXY_PASS", &viewer_pk),
            )
            .is_err());
        assert!(viewer
            .open(
                &box_a,
                &BlindBoxContext::standard_reveal("vop_req_1", "OTHER_SECRET", &viewer_pk),
            )
            .is_err());
        let other_pk = [0x99u8; KEY_BYTES];
        assert!(viewer
            .open(
                &box_a,
                &BlindBoxContext::standard_reveal("vop_req_1", "PROXY_PASS", &other_pk),
            )
            .is_err());
        assert!(viewer
            .open(&box_a, &BlindBoxContext::seal("PROXY_PASS"))
            .is_err());
        let other_viewer = generate_blind_box_keypair();
        assert!(other_viewer.open(&box_a, &context).is_err());
    }

    #[test]
    fn parse_blind_box_public_key_rejects_low_order_and_bad_lengths() {
        // All 7 canonical low-order X25519 u-coordinates (mod 2^255) plus their bit-255-set
        // encodings (14 encodings total covering all 12 RFC 7748 / libsodium bad encodings).
        let low_order_points: [[u8; KEY_BYTES]; 7] = [
            [0x00; 32],
            [
                0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
            ],
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ],
            [
                0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
                0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
                0xd0, 0x9f, 0x11, 0x57,
            ],
            [
                0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            [
                0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            [
                0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
        ];
        for bad_point in low_order_points {
            assert!(parse_blind_box_public_key(&b64(&bad_point)).is_err());
            let mut flipped = bad_point;
            flipped[31] |= 0x80;
            assert!(parse_blind_box_public_key(&b64(&flipped)).is_err());
        }
        // Valid X25519 basepoint (u=9) and an ordinary contributory point must be accepted.
        let mut basepoint = [0u8; KEY_BYTES];
        basepoint[0] = 9;
        assert_eq!(
            parse_blind_box_public_key(&b64(&basepoint)).unwrap(),
            basepoint
        );
        let contributory_non_low_order: [u8; KEY_BYTES] = [
            0xcd, 0xeb, 0x12, 0x4a, 0x41, 0x79, 0x87, 0x42, 0x20, 0x7c, 0x0e, 0xb0, 0x10, 0xd7,
            0x58, 0x5a, 0xdd, 0x54, 0x95, 0x0d, 0x67, 0xf2, 0xa8, 0x4e, 0x49, 0x05, 0x58, 0x1e,
            0x72, 0x22, 0x00, 0x00,
        ];
        assert_eq!(
            parse_blind_box_public_key(&b64(&contributory_non_low_order)).unwrap(),
            contributory_non_low_order
        );
        assert!(parse_blind_box_public_key(&b64(&[7u8; 31])).is_err());
        assert!(parse_blind_box_public_key(&b64(&[7u8; 33])).is_err());
        assert!(parse_blind_box_public_key("not-valid-base64!!!").is_err());
    }

    #[test]
    fn standard_reveal_known_answer_vector_matches_published_fixture() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/vectors/rebox_standard_reveal.json"
        ))
        .unwrap();
        assert_eq!(vector["scheme"], BLIND_BOX_SCHEME);
        assert_eq!(
            vector["hpke_info_utf8"],
            std::str::from_utf8(BLIND_BOX_HPKE_INFO).unwrap()
        );
        assert_eq!(vector["aad_domain_utf8"], "avault:blind-box:aad:v1");
        let recipient_sk_bytes: [u8; KEY_BYTES] =
            hex::decode(vector["recipient_private_key_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
        let recipient_pk_bytes: [u8; KEY_BYTES] =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(recipient_sk_bytes))
                .to_bytes();
        assert_eq!(
            b64(&recipient_pk_bytes),
            vector["recipient_public_key"].as_str().unwrap()
        );
        let request_id = vector["context"]["request_id"].as_str().unwrap();
        let name = vector["context"]["name"].as_str().unwrap();
        let context = BlindBoxContext::standard_reveal(request_id, name, &recipient_pk_bytes);
        assert_eq!(
            hex::encode(context.operation_hash.unwrap()),
            vector["operation_hash_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(context.aad_bytes()),
            vector["aad_hex"].as_str().unwrap()
        );
        let ephemeral_sk_bytes: [u8; KEY_BYTES] =
            hex::decode(vector["ephemeral_private_key_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
        let plaintext = hex::decode(vector["plaintext_hex"].as_str().unwrap()).unwrap();
        let produced = seal_blind_box_with_ephemeral(
            &recipient_pk_bytes,
            x25519_dalek::StaticSecret::from(ephemeral_sk_bytes),
            &plaintext,
            &context,
        )
        .unwrap();
        let expected_box: BlindBox = serde_json::from_value(vector["box"].clone()).unwrap();
        assert_eq!(produced, expected_box);
        // Independently open with hpke crate's single_shot_open to confirm RFC 9180 interop.
        let hpke_sk = HpkePrivateKey::from_bytes(&recipient_sk_bytes).unwrap();
        let opened = open_blind_box_with_private_key(&hpke_sk, &expected_box, &context).unwrap();
        assert_eq!(opened.as_slice(), plaintext.as_slice());
    }
}
