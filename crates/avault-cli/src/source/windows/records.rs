//! OPW1. The only plaintext on a named data connection is the pair of hellos.
use super::{wire::Frame, Code, Result};
use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use std::io::{Read, Write};
use zeroize::Zeroizing;

const CLIENT: &[u8; 4] = b"C2H1";
const HELPER: &[u8; 4] = b"H2C1";
const TAG: usize = 16;
pub(super) const MAX_REQUEST: usize = 65536;

fn key(token: &[u8], salt: &[u8; 64], source: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(salt), token)
        .expand_multi_info(
            &[b"avault:op:windows-pipe:v1:", source.as_bytes()],
            &mut *key,
        )
        .map_err(|_| Code::Failed)?;
    Ok(key)
}

fn nonce(direction: &[u8; 4], n: u64) -> [u8; 12] {
    let mut bytes = [0; 12];
    bytes[..4].copy_from_slice(direction);
    bytes[4..].copy_from_slice(&n.to_be_bytes());
    bytes
}

pub(super) struct Records {
    cipher: Aes256Gcm,
    aad: Vec<u8>,
    sent: u64,
    received: u64,
}
impl Records {
    fn new(key: &[u8; 32], pin: &str, ids: &[String]) -> Result<Self> {
        let mut aad = vec![0; 36];
        hex::decode_to_slice(pin, &mut aad[4..]).map_err(|_| Code::Failed)?;
        for id in ids {
            aad.extend_from_slice(id.as_bytes());
        }
        Ok(Self {
            cipher: Aes256Gcm::new(key.into()),
            aad,
            sent: 0,
            received: 0,
        })
    }

    pub(super) fn hello(io: &mut (impl Read + Write)) -> Result<[u8; 64]> {
        let mut salt = [0; 64];
        OsRng
            .try_fill_bytes(&mut salt[..32])
            .map_err(|_| Code::Failed)?;
        io.write_all(b"OPW1")
            .and_then(|()| io.write_all(&salt[..32]))
            .map_err(|_| Code::Failed)?;
        io.read_exact(&mut salt[32..]).map_err(|_| Code::Failed)?;
        Ok(salt)
    }

    pub(super) fn prove(
        io: &mut (impl Read + Write),
        salt: &[u8; 64],
        token: &[u8],
        source: &str,
        pin: &str,
        ids: &[String],
    ) -> Result<Self> {
        let secret = key(token, salt, source)?;
        let mut session = Self::new(&secret, pin, ids)?;
        session.send(io, b"client")?;
        if session.receive(io, 6, 6)?.as_slice() != b"helper" {
            return Err(Code::Failed);
        }
        Ok(session)
    }

    pub(super) fn send(&mut self, io: &mut impl Write, plain: &[u8]) -> Result<()> {
        if plain.is_empty() || plain.len() > MAX_REQUEST {
            return Err(Code::TooLarge);
        }
        let n = nonce(CLIENT, self.sent);
        self.sent = self.sent.checked_add(1).ok_or(Code::Failed)?;
        let len = ((plain.len() + TAG) as u32).to_be_bytes();
        self.aad[..4].copy_from_slice(&len);
        let mut bytes = Zeroizing::new(plain.to_vec());
        let tag = self
            .cipher
            .encrypt_in_place_detached((&n).into(), &self.aad, &mut bytes)
            .map_err(|_| Code::Failed)?;
        io.write_all(&len)
            .and_then(|()| io.write_all(&bytes))
            .and_then(|()| io.write_all(&tag))
            .map_err(|_| Code::Failed)
    }

    pub(super) fn receive(&mut self, io: &mut impl Read, min: usize, max: usize) -> Result<Frame> {
        self.receive_direction(io, min, max, HELPER)
    }

    fn receive_direction(
        &mut self,
        io: &mut impl Read,
        min: usize,
        max: usize,
        direction: &[u8; 4],
    ) -> Result<Frame> {
        let mut len = [0; 4];
        io.read_exact(&mut len).map_err(|_| Code::Failed)?;
        let size = u32::from_be_bytes(len) as usize;
        if !(min + TAG..=max + TAG).contains(&size) {
            return Err(Code::Failed);
        }
        let n = nonce(direction, self.received);
        self.received = self.received.checked_add(1).ok_or(Code::Failed)?;
        self.aad[..4].copy_from_slice(&len);
        let mut body = Zeroizing::new(vec![0; size - TAG]);
        let mut tag = [0; TAG];
        io.read_exact(&mut body)
            .and_then(|()| io.read_exact(&mut tag))
            .map_err(|_| Code::Failed)?;
        self.cipher
            .decrypt_in_place_detached((&n).into(), &self.aad, &mut body, (&tag).into())
            .map_err(|_| Code::Failed)?;
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn bytes(value: &Value) -> Vec<u8> {
        hex::decode(value.as_str().unwrap()).unwrap()
    }

    #[test]
    fn windows_pipe_vectors() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../../tests/vectors/windows_source_pipe.json"
        ))
        .unwrap();
        let token = bytes(&fixture["ikm_hex"]);
        let source = fixture["source"].as_str().unwrap();
        let pin = fixture["pin_hex"].as_str().unwrap();
        for phase in ["discovery", "reuse"] {
            let case = &fixture[phase];
            let mut salt = [0; 64];
            salt[..32].copy_from_slice(&bytes(&case["client_hello_hex"])[4..]);
            salt[32..].copy_from_slice(&bytes(&case["helper_hello_hex"]));
            let k = key(&token, &salt, source).unwrap();
            assert!(k.as_slice() == bytes(&case["key_hex"]));
            let vaults: Vec<String> = serde_json::from_value(case["vaults"].clone()).unwrap();
            let mut r = Records::new(&k, pin, &vaults).unwrap();
            assert_eq!(&r.aad[4..], bytes(&case["aad_suffix_hex"]));
            for record in case["records"].as_array().unwrap() {
                let plain = record["plaintext_utf8"].as_str().unwrap().as_bytes();
                let wire = bytes(&record["wire_hex"]);
                if record["direction"] == "C2H1" {
                    let mut out = Vec::new();
                    r.send(&mut out, plain).unwrap();
                    assert!(out == wire);
                    if phase == "reuse" && record["counter"] == 1 {
                        for bad in fixture["reject_reuse_request"].as_array().unwrap() {
                            let mut negative = Records::new(&k, pin, &vaults).unwrap();
                            negative.received = 1;
                            assert!(negative
                                .receive_direction(
                                    &mut bytes(&bad["wire_hex"]).as_slice(),
                                    1,
                                    MAX_REQUEST,
                                    CLIENT
                                )
                                .is_err());
                        }
                    }
                } else {
                    let opened = r.receive(&mut wire.as_slice(), 1, 1_000_000).unwrap();
                    assert!(opened.as_slice() == plain);
                    let mut replay = Records::new(&k, pin, &vaults).unwrap();
                    replay.received = r.received;
                    assert!(replay.receive(&mut wire.as_slice(), 1, 1_000_000).is_err());
                }
            }
        }
    }
}
