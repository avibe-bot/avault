//! Fixed browser channel static custody and Noise responder. This domain is separate from
//! User Vault blind boxes and system credentials.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use anyhow::{anyhow, ensure};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::Zeroizing;

const PROTOCOL: &[u8] = b"Noise_NK_25519_AESGCM_SHA256";
const PROLOGUE: &[u8] = b"avibe.browser.v2";
const WRAP_DOMAIN: &[u8] = b"avault:avibe.browser.v2:static-key:v1";
const HANDSHAKE_NONCE: [u8; 12] = [0; 12];
/// A raw X25519 public key followed by the tag for an empty payload.
pub const FLIGHT_BYTES: usize = 48;
/// AES-GCM nonce, encrypted static key and authentication tag.
pub const SEALED_KEY_BYTES: usize = 60;

/// Only the public key and the authenticated ciphertext leave static key custody.
pub struct ProvisionedKey {
    pub public_key: [u8; 32],
    pub sealed_key: [u8; SEALED_KEY_BYTES],
}

/// Flight two and Noise Split outputs, ordered relative to the responder.
pub struct Response {
    pub flight2: [u8; FLIGHT_BYTES],
    pub receive_key: Zeroizing<[u8; 32]>,
    pub send_key: Zeroizing<[u8; 32]>,
}

fn wrapping_cipher(master: &[u8; 32], epoch: &[u8; 32]) -> Aes256Gcm {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(epoch), master)
        .expand(WRAP_DOMAIN, &mut key[..])
        .expect("fixed valid HKDF output length");
    Aes256Gcm::new((&*key).into())
}

/// Generate a new static key scoped cryptographically to one pairing epoch.
pub fn provision(master: &[u8; 32], epoch: &[u8; 32]) -> anyhow::Result<ProvisionedKey> {
    let mut seed = Zeroizing::new([0; 32]);
    let mut nonce = [0; 12];
    OsRng.try_fill_bytes(&mut seed[..])?;
    OsRng.try_fill_bytes(&mut nonce)?;
    let public_key = PublicKey::from(&StaticSecret::from(*seed)).to_bytes();
    let tag = wrapping_cipher(master, epoch)
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), epoch, &mut seed[..])
        .map_err(|_| anyhow!("failed to seal browser identity"))?;
    let mut sealed_key = [0; SEALED_KEY_BYTES];
    sealed_key[..12].copy_from_slice(&nonce);
    sealed_key[12..44].copy_from_slice(&seed[..]);
    sealed_key[44..].copy_from_slice(&tag);
    Ok(ProvisionedKey {
        public_key,
        sealed_key,
    })
}

/// Open exactly the registered browser key and complete the fixed two-flight NK exchange.
pub fn respond(
    master: &[u8; 32],
    epoch: &[u8; 32],
    public_key: &[u8; 32],
    sealed_key: &[u8; SEALED_KEY_BYTES],
    flight1: &[u8; FLIGHT_BYTES],
) -> anyhow::Result<Response> {
    let mut seed = Zeroizing::new([0; 32]);
    seed.copy_from_slice(&sealed_key[12..44]);
    wrapping_cipher(master, epoch)
        .decrypt_in_place_detached(
            Nonce::from_slice(&sealed_key[..12]),
            epoch,
            &mut seed[..],
            Tag::from_slice(&sealed_key[44..]),
        )
        .map_err(|_| anyhow!("invalid browser identity"))?;
    let static_key = StaticSecret::from(*seed);
    drop(seed);
    ensure!(
        bool::from(PublicKey::from(&static_key).as_bytes().ct_eq(public_key)),
        "invalid browser identity"
    );
    let (peer, chaining_key, transcript) = read_first(static_key, public_key, flight1)?;
    let ephemeral = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_public = PublicKey::from(&ephemeral);
    let ee = ephemeral.diffie_hellman(&peer);
    ensure!(ee.was_contributory(), "invalid browser handshake");
    write_second(&chaining_key, &transcript, &ephemeral_public, ee.as_bytes())
}

fn mix_hash(transcript: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(transcript);
    hash.update(data);
    hash.finalize().into()
}

fn noise_hkdf(chaining_key: &[u8; 32], input: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut output = Zeroizing::new([0; 64]);
    Hkdf::<Sha256>::new(Some(chaining_key), input)
        .expand(b"", &mut output[..])
        .expect("fixed valid HKDF output length");
    output
}

type FirstFlight = (PublicKey, Zeroizing<[u8; 32]>, [u8; 32]);

fn read_first(
    static_key: StaticSecret,
    public_key: &[u8; 32],
    flight1: &[u8; FLIGHT_BYTES],
) -> anyhow::Result<FirstFlight> {
    let mut initial = [0; 32];
    initial[..PROTOCOL.len()].copy_from_slice(PROTOCOL);
    let transcript = mix_hash(&mix_hash(&initial, PROLOGUE), public_key);
    let (peer_bytes, tag) = flight1.split_at(32);
    let peer = PublicKey::from(<[u8; 32]>::try_from(peer_bytes)?);
    let transcript = mix_hash(&transcript, peer_bytes);
    let es = static_key.diffie_hellman(&peer);
    drop(static_key);
    ensure!(es.was_contributory(), "invalid browser handshake");
    let output = noise_hkdf(&initial, es.as_bytes());
    drop(es);
    Aes256Gcm::new(aes_gcm::Key::<Aes256Gcm>::from_slice(&output[32..]))
        .decrypt_in_place_detached(
            Nonce::from_slice(&HANDSHAKE_NONCE),
            &transcript,
            &mut [],
            Tag::from_slice(tag),
        )
        .map_err(|_| anyhow!("invalid browser handshake"))?;
    let mut chaining_key = Zeroizing::new([0; 32]);
    chaining_key.copy_from_slice(&output[..32]);
    Ok((peer, chaining_key, mix_hash(&transcript, tag)))
}

fn write_second(
    chaining_key: &[u8; 32],
    transcript: &[u8; 32],
    ephemeral_public: &PublicKey,
    ee: &[u8; 32],
) -> anyhow::Result<Response> {
    let transcript = mix_hash(transcript, ephemeral_public.as_bytes());
    let output = noise_hkdf(chaining_key, ee);
    let tag = Aes256Gcm::new(aes_gcm::Key::<Aes256Gcm>::from_slice(&output[32..]))
        .encrypt_in_place_detached(Nonce::from_slice(&HANDSHAKE_NONCE), &transcript, &mut [])
        .map_err(|_| anyhow!("invalid browser handshake"))?;
    let mut flight2 = [0; FLIGHT_BYTES];
    flight2[..32].copy_from_slice(ephemeral_public.as_bytes());
    flight2[32..].copy_from_slice(&tag);
    // The final MixHash has no consumer. Split uses only the chaining key.
    let split = noise_hkdf(output[..32].try_into()?, b"");
    let mut receive_key = Zeroizing::new([0; 32]);
    let mut send_key = Zeroizing::new([0; 32]);
    receive_key.copy_from_slice(&split[..32]);
    send_key.copy_from_slice(&split[32..]);
    Ok(Response {
        flight2,
        receive_key,
        send_key,
    })
}

#[cfg(test)]
mod tests;
