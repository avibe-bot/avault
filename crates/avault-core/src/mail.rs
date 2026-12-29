//! Mail v1 (DESIGN §10.3). No store, directory, trust decisions, or generic key operations.
//! Callers supply the live binding and an existing master except when provisioning.

use std::{fmt, net::Ipv6Addr};

use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce, Tag};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use curve25519_dalek::{edwards::CompressedEdwardsY, scalar::Scalar};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hpke::{
    aead::{AeadTag, AesGcm256},
    kdf::HkdfSha256,
    kem::X25519HkdfSha256 as Kem,
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const INSTANCE: u8 = 1;
const GATEWAY: u8 = 2;
const SMTP: &str = "smtp.avibe.email";
const SUITE: &[u8] = &[0, 0, 32, 0, 1, 0, 2];
const INFO: &[u8] = b"avibe-mail:seal:v1";
const SLOT_KEY: &[u8] = b"avault:mail:slot-key:v1\0";
/// Exact size of the only accepted slot version.
pub const SLOT_BYTES: usize = 93;
/// Maximum plaintext in an instance letter.
pub const INSTANCE_MAX: usize = 49_152;
/// Maximum plaintext in a gateway letter.
pub const GATEWAY_MAX: usize = 1_048_576;
/// Inclusive decoded wire limit (gateway). The wire must also match a legal bucket.
pub const SEALED_MAX: usize = 48 + 17 * 65_536;

type Key = [u8; 32];
type HpkePrivate = <Kem as KemTrait>::PrivateKey;
type HpkePublic = <Kem as KemTrait>::PublicKey;
type Enc = <Kem as KemTrait>::EncappedKey;

/// Opaque local failure. An invalid incoming letter is *not* this error.
#[derive(Debug)]
pub struct MailError;

impl fmt::Display for MailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("mail operation failed")
    }
}

impl std::error::Error for MailError {}

/// Decoded public directory entry. The ID and both keys are checked before use.
#[derive(Clone)]
pub struct Recipient {
    pub instance_id: String,
    pub seal_key: Key,
    pub sign_key: Key,
    pub key_id: Key,
}

/// Bound public identity plus the opaque local wrap. Flatten `identity` on the wire.
#[derive(Clone)]
pub struct Slot {
    pub backend_origin: String,
    pub identity: Recipient,
    pub sealed_slot: Vec<u8>,
}

/// Decoded letter input; use `None` for null or malformed letter objects.
pub struct Letter {
    pub letter_id: String,
    pub sealed: Vec<u8>,
}

/// Signature-verified bytes for the local mail service, not a trusted sender assertion.
pub struct OpenedLetter {
    pub kind: u8,
    pub sender_id: String,
    pub sender_seal_key: Option<Key>,
    pub sender_sign_key: Key,
    pub sender_key_id: Key,
    pub content: Zeroizing<Vec<u8>>,
}

/// A completed decision, possible only after authenticating the local slot.
pub enum MailOpenOutcome {
    Opened(OpenedLetter),
    Rejected,
}

/// Canonical unpadded base64url, including for sensitive letter content.
pub fn encode(bytes: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes))
}

/// Bound the allocation before decoding. Require exactly one spelling per byte string.
pub fn decode(text: &str, max_bytes: usize) -> Option<Zeroizing<Vec<u8>>> {
    let size = text.len().checked_mul(3)? / 4;
    if size > max_bytes || text.len() % 4 == 1 {
        return None;
    }
    let mut bytes = Zeroizing::new(vec![0; size]);
    URL_SAFE_NO_PAD.decode_slice(text, &mut bytes).ok()?;
    (encode(&bytes).as_str() == text).then_some(bytes)
}

/// Backend instance IDs are literal, case-sensitive ASCII, not labels.
pub fn valid_instance_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Check the exact serialization; never normalize a caller's binding.
pub fn valid_backend_origin(origin: &str) -> bool {
    if origin.len() > 512 || !origin.is_ascii() {
        return false;
    }
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    let host = if authority.ends_with(']') {
        authority
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if !port.bytes().all(|b| b.is_ascii_digit())
            || port.starts_with('0')
            || port == "443"
            || port.parse::<u16>().is_err()
        {
            return false;
        }
        host
    } else {
        authority
    };

    if let Some(raw) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return raw.parse::<Ipv6Addr>().is_ok_and(|ip| {
            let [a, b, c, d, e, f, _, _] = ip.segments();
            [a, b, c, d, e, f] != [0, 0, 0, 0, 0, 0xffff] && ip.to_string() == raw
        });
    }
    // LDH labels plus the workspace URL parser for A-label validation and
    // ambiguous numeric hosts (including shorthand, octal and hex IPv4).
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && url::Host::parse(host).is_ok_and(|parsed| parsed.to_string() == host)
}

/// Lowercase RFC 9562 UUIDv4, in printed hex order.
pub fn letter_id_bytes(id: &str) -> Option<[u8; 16]> {
    let b = id.as_bytes();
    if b.len() != 36 || b[14] != b'4' || !matches!(b[19], b'8' | b'9' | b'a' | b'b') {
        return None;
    }
    let mut digits = [0; 32];
    let mut out = digits.iter_mut();
    for (i, &byte) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return None;
            }
        } else if byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) {
            *out.next()? = byte;
        } else {
            return None;
        }
    }
    let mut uuid = [0; 16];
    hex::decode_to_slice(digits, &mut uuid).ok()?;
    Some(uuid)
}

fn valid_x(raw: &Key) -> bool {
    const P: Key = {
        let mut p = [0xff; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        p
    };
    if raw[31] & 0x80 != 0 || raw.iter().rev().ge(P.iter().rev()) {
        return false;
    }
    StaticSecret::from([0x08; 32])
        .diffie_hellman(&PublicKey::from(*raw))
        .was_contributory()
}

fn valid_point(raw: &Key) -> bool {
    CompressedEdwardsY(*raw).decompress().is_some_and(|p| {
        p.compress().to_bytes() == *raw && !p.is_small_order() && p.is_torsion_free()
    })
}

fn verify(a: &Key, message: &[u8], signature: &[u8]) -> bool {
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    valid_point(a)
        && valid_point(sig.r_bytes())
        && bool::from(Scalar::from_canonical_bytes(*sig.s_bytes()).is_some())
        && VerifyingKey::from_bytes(a).is_ok_and(|vk| vk.verify_strict(message, &sig).is_ok())
}

fn hash(parts: &[&[u8]]) -> Key {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

// Only called with bounded, validated fields. Write directly into the final
// allocation so even LP(content) doesn't leave an intermediate plaintext copy.
fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn key_id(x: &Key, a: &Key) -> Key {
    hash(&[b"avibe-mail:key:v1\0", x, a])
}

fn gateway_key_id(a: &Key) -> Key {
    hash(&[b"avibe-mail:gateway-key:v1\0", a])
}

impl Recipient {
    fn valid(&self) -> bool {
        valid_instance_id(&self.instance_id)
            && valid_x(&self.seal_key)
            && valid_point(&self.sign_key)
            && bool::from(key_id(&self.seal_key, &self.sign_key).ct_eq(&self.key_id))
    }

    fn registration(&self) -> Vec<u8> {
        let mut msg = b"avibe-mail:register:v1\0".to_vec();
        push_lp(&mut msg, self.instance_id.as_bytes());
        msg.extend_from_slice(&self.seal_key);
        msg.extend_from_slice(&self.sign_key);
        msg
    }

    fn transcript(&self, letter_id: &str) -> Option<Vec<u8>> {
        transcript(&self.instance_id, &self.key_id, letter_id)
    }
}

fn transcript(id: &str, key: &Key, letter_id: &str) -> Option<Vec<u8>> {
    let uuid = letter_id_bytes(letter_id)?;
    let mut t = vec![VERSION];
    t.extend_from_slice(SUITE);
    push_lp(&mut t, id.as_bytes());
    t.extend_from_slice(key);
    t.extend_from_slice(&uuid);
    Some(t)
}

/// Check the public pair, fingerprint and registration proof for the authenticated ID.
/// This proves neither freshness nor authority to update the directory.
pub fn verify_registration_proof(identity: &Recipient, proof: &[u8]) -> bool {
    identity.valid() && verify(&identity.sign_key, &identity.registration(), proof)
}

fn binding(origin: &str, id: &str) -> Result<Vec<u8>, MailError> {
    if !valid_backend_origin(origin) || !valid_instance_id(id) {
        return Err(MailError);
    }
    let mut b = Vec::new();
    push_lp(&mut b, origin.as_bytes());
    push_lp(&mut b, id.as_bytes());
    Ok(b)
}

fn wrap_key(master: &Key, b: &[u8]) -> Result<Zeroizing<Key>, MailError> {
    let salt = hash(&[b"avault:mail:slot-salt:v1\0", b]);
    let mut w = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(&salt), master)
        .expand(SLOT_KEY, &mut *w)
        .map_err(|_| MailError)?;
    Ok(w)
}

fn slot_aad(b: &[u8], r: &Recipient) -> Vec<u8> {
    [
        b"avault:mail:slot-aad:v1\0".as_slice(),
        &[VERSION],
        b,
        &r.seal_key,
        &r.sign_key,
        &r.key_id,
    ]
    .concat()
}

// Both library types zeroize on drop (HPKE wraps dalek StaticSecret).
struct Keys {
    receive: HpkePrivate,
    sign: SigningKey,
}

impl Keys {
    fn derive(pair: &[u8; 64]) -> Result<Self, MailError> {
        Ok(Self {
            receive: HpkePrivate::from_bytes(&pair[..32]).map_err(|_| MailError)?,
            sign: SigningKey::from_bytes(pair[32..].try_into().map_err(|_| MailError)?),
        })
    }

    fn identity(&self, id: &str) -> Recipient {
        let seal_key = Kem::sk_to_pk(&self.receive).to_bytes().into();
        let sign_key = self.sign.verifying_key().to_bytes();
        Recipient {
            instance_id: id.to_owned(),
            seal_key,
            sign_key,
            key_id: key_id(&seal_key, &sign_key),
        }
    }
}

/// Generate an independent receive input and signing seed. Return only a bound slot.
pub fn provision(master: &Key, backend_origin: &str, instance_id: &str) -> Result<Slot, MailError> {
    let b = binding(backend_origin, instance_id)?;
    let mut pair = Zeroizing::new([0; 64]);
    let mut nonce = [0; 12];
    OsRng.try_fill_bytes(&mut *pair).map_err(|_| MailError)?;
    OsRng.try_fill_bytes(&mut nonce).map_err(|_| MailError)?;
    let identity = Keys::derive(&pair)?.identity(instance_id);
    if !identity.valid() {
        return Err(MailError);
    }
    let sealed_slot = wrap(master, &b, &identity, &mut pair, &nonce)?;
    Ok(Slot {
        backend_origin: backend_origin.to_owned(),
        identity,
        sealed_slot,
    })
}

fn wrap(
    master: &Key,
    b: &[u8],
    identity: &Recipient,
    pair: &mut [u8; 64],
    nonce: &[u8; 12],
) -> Result<Vec<u8>, MailError> {
    let w = wrap_key(master, b)?;
    let tag = Aes256Gcm::new((&*w).into())
        .encrypt_in_place_detached(Nonce::from_slice(nonce), &slot_aad(b, identity), pair)
        .map_err(|_| MailError)?;
    Ok([&[VERSION][..], nonce, pair, &tag].concat())
}

fn open_slot(master: &Key, slot: &Slot) -> Result<Keys, MailError> {
    let r = &slot.identity;
    let sealed = &slot.sealed_slot;
    if sealed.len() != SLOT_BYTES || sealed[0] != VERSION {
        return Err(MailError);
    }
    let b = binding(&slot.backend_origin, &r.instance_id)?;
    let w = wrap_key(master, &b)?;
    let mut pair = Zeroizing::new([0; 64]);
    pair.copy_from_slice(&sealed[13..77]);
    Aes256Gcm::new((&*w).into())
        .decrypt_in_place_detached(
            Nonce::from_slice(&sealed[1..13]),
            &slot_aad(&b, r),
            &mut *pair,
            Tag::from_slice(&sealed[77..]),
        )
        .map_err(|_| MailError)?;
    let keys = Keys::derive(&pair)?;
    let actual = keys.identity(&r.instance_id);
    let matches = actual.seal_key.ct_eq(&r.seal_key)
        & actual.sign_key.ct_eq(&r.sign_key)
        & actual.key_id.ct_eq(&r.key_id);
    if !bool::from(matches) || !r.valid() {
        return Err(MailError);
    }
    Ok(keys)
}

/// Authenticate the existing slot before signing only its own registration transcript.
pub fn attest(master: &Key, slot: &Slot) -> Result<[u8; 64], MailError> {
    let keys = open_slot(master, slot)?;
    let proof = keys.sign.sign(&slot.identity.registration()).to_bytes();
    verify_registration_proof(&slot.identity, &proof)
        .then_some(proof)
        .ok_or(MailError)
}

fn signed(kind: u8, sender: &str, k: &Key, t: &[u8], content: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut msg = Zeroizing::new(Vec::with_capacity(512));
    msg.extend_from_slice(b"avibe-mail:letter:v1\0");
    msg.push(kind);
    push_lp(&mut msg, sender.as_bytes());
    msg.extend_from_slice(k);
    msg.extend_from_slice(t);
    msg.extend_from_slice(&hash(&[content]));
    msg
}

fn bucket(m: usize) -> Option<usize> {
    match m {
        0..=4096 => Some(4096),
        4097..=16384 => Some(16384),
        _ => m.checked_next_multiple_of(65536),
    }
}

fn instance_frame(
    s: &Recipient,
    sign: &SigningKey,
    t: &[u8],
    content: &[u8],
) -> Result<Zeroizing<Vec<u8>>, MailError> {
    if !(1..=INSTANCE_MAX).contains(&content.len()) {
        return Err(MailError);
    }
    let m = 138 + s.instance_id.len() + content.len(); // id <= 128; content bounded above
    let f = bucket(m).ok_or(MailError)?;
    let msg = signed(INSTANCE, &s.instance_id, &s.key_id, t, content);
    let sig = sign.sign(&msg).to_bytes();
    if !verify(&s.sign_key, &msg, &sig) {
        return Err(MailError);
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(f));
    frame.extend_from_slice(&[VERSION, INSTANCE]);
    push_lp(&mut frame, s.instance_id.as_bytes());
    frame.extend_from_slice(&s.seal_key);
    frame.extend_from_slice(&s.sign_key);
    push_lp(&mut frame, content);
    frame.extend_from_slice(&sig);
    debug_assert_eq!(frame.len(), m);
    frame.resize(f, 0);
    Ok(frame)
}

// Bridge rand 0.8 OsRng to hpke's rand_core 0.9. Pre-fetch the single KEM
// IKM draw so OS errors fail closed *before* entering its infallible RNG API.
struct Entropy(Zeroizing<[u8; 32]>, usize);

impl Entropy {
    fn fresh() -> Result<Self, MailError> {
        let mut bytes = Zeroizing::new([0; 32]);
        OsRng.try_fill_bytes(&mut *bytes).map_err(|_| MailError)?;
        Ok(Self(bytes, 0))
    }
}

impl hpke::rand_core::CryptoRng for Entropy {}
impl hpke::rand_core::RngCore for Entropy {
    fn next_u32(&mut self) -> u32 {
        hpke::rand_core::impls::next_u32_via_fill(self)
    }
    fn next_u64(&mut self) -> u64 {
        hpke::rand_core::impls::next_u64_via_fill(self)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let end = self.1 + dest.len();
        dest.copy_from_slice(&self.0[self.1..end]);
        self.1 = end;
    }
}

fn aad(t: &[u8]) -> Vec<u8> {
    [b"avibe-mail:aad:v1\0".as_slice(), t].concat()
}

/// Sign as the slot's own instance, then Base-seal once with fresh OS entropy.
pub fn seal(
    master: &Key,
    slot: &Slot,
    recipient: &Recipient,
    letter_id: &str,
    content: &[u8],
) -> Result<Vec<u8>, MailError> {
    let keys = open_slot(master, slot)?;
    if slot.identity.instance_id == recipient.instance_id || !recipient.valid() {
        return Err(MailError);
    }
    let t = recipient.transcript(letter_id).ok_or(MailError)?;
    let mut frame = instance_frame(&slot.identity, &keys.sign, &t, content)?;
    let pk = HpkePublic::from_bytes(&recipient.seal_key).map_err(|_| MailError)?;
    // hpke's X25519 KEM additionally rejects all-zero actual DH on both paths.
    let (enc, tag) = hpke::single_shot_seal_in_place_detached::<AesGcm256, HkdfSha256, Kem, _>(
        &OpModeS::Base,
        &pk,
        INFO,
        &mut frame,
        &aad(&t),
        &mut Entropy::fresh()?,
    )
    .map_err(|_| MailError)?;
    Ok([enc.to_bytes().as_slice(), &frame, &tag.to_bytes()].concat())
}

/// Authenticate local custody first. Only then ask the caller to interpret the
/// nested letter. No remote failure can turn into a local error, or vice versa.
pub fn open(
    master: &Key,
    slot: &Slot,
    letter: impl FnOnce() -> Option<Letter>,
) -> Result<MailOpenOutcome, MailError> {
    let keys = open_slot(master, slot)?;
    let opened = letter().and_then(|l| open_letter(&slot.identity, &keys.receive, &l));
    Ok(opened.map_or(MailOpenOutcome::Rejected, MailOpenOutcome::Opened))
}

fn open_letter(r: &Recipient, key: &HpkePrivate, letter: &Letter) -> Option<OpenedLetter> {
    let sealed = &letter.sealed;
    let f = sealed.len().checked_sub(48)?;
    if sealed.len() > SEALED_MAX || bucket(f)? != f {
        return None;
    }
    let t = r.transcript(&letter.letter_id)?;
    let raw: &Key = sealed[..32].try_into().ok()?;
    if !valid_x(raw) {
        return None;
    }
    let enc = Enc::from_bytes(raw).ok()?;
    let tag = AeadTag::<AesGcm256>::from_bytes(&sealed[32 + f..]).ok()?;
    let mut frame = Zeroizing::new(sealed[32..32 + f].to_vec());
    hpke::single_shot_open_in_place_detached::<AesGcm256, HkdfSha256, Kem>(
        &OpModeR::Base,
        key,
        &enc,
        INFO,
        &mut frame,
        &aad(&t),
        &tag,
    )
    .ok()?;
    parse_frame(&frame, &r.instance_id, &t)
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let part = rest.get(..n)?;
    *rest = &rest[n..];
    Some(part)
}

fn lp<'a>(rest: &mut &'a [u8], max: usize) -> Option<&'a [u8]> {
    let n = u32::from_be_bytes(take(rest, 4)?.try_into().ok()?) as usize;
    if !(1..=max).contains(&n) {
        return None;
    }
    take(rest, n)
}

fn parse_frame(frame: &[u8], recipient_id: &str, t: &[u8]) -> Option<OpenedLetter> {
    let mut rest = frame;
    let [VERSION, kind] = *take(&mut rest, 2)? else {
        return None;
    };
    let id = std::str::from_utf8(lp(&mut rest, 128)?).ok()?;
    let (x, limit) = match kind {
        INSTANCE if valid_instance_id(id) && id != recipient_id => {
            let x = take(&mut rest, 32)?.try_into().ok()?;
            if !valid_x(&x) {
                return None;
            }
            (Some(x), INSTANCE_MAX)
        }
        GATEWAY if id == SMTP => (None, GATEWAY_MAX),
        _ => return None,
    };
    let a = take(&mut rest, 32)?.try_into().ok()?;
    let content = lp(&mut rest, limit)?;
    let sig = take(&mut rest, 64)?;
    let m = frame.len() - rest.len();
    if bucket(m)? != frame.len() || rest.iter().any(|b| *b != 0) {
        return None;
    }
    let k = match &x {
        Some(x) => key_id(x, &a),
        None => gateway_key_id(&a),
    };
    if !verify(&a, &signed(kind, id, &k, t, content), sig) {
        return None;
    }
    Some(OpenedLetter {
        kind,
        sender_id: id.to_owned(),
        sender_seal_key: x,
        sender_sign_key: a,
        sender_key_id: k,
        content: Zeroizing::new(content.to_vec()),
    })
}

mod piece;
pub use piece::*;

#[cfg(test)]
mod tests;
