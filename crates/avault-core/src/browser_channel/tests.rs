use super::*;
use aes_gcm::aead::Aead;
use serde_json::Value;

fn vector() -> Value {
    serde_json::from_str(include_str!(
        "../../tests/fixtures/browser_noise_avibe_v2.json"
    ))
    .unwrap()
}

fn decode<const N: usize>(value: &Value) -> [u8; N] {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn fixed_nk_matches_the_avibe_v2_transcript_and_both_transport_directions() {
    let v = vector();
    let flight1 = decode(&v["messages"][0]["ciphertext"]);
    let key = StaticSecret::from(decode::<32>(&v["resp_static"]));
    let public = decode(&v["init_remote_static"]);
    let ephemeral = StaticSecret::from(decode::<32>(&v["resp_ephemeral"]));
    let (peer, ck, transcript) = read_first(key, &public, &flight1).unwrap();
    let reply = write_second(
        &ck,
        &transcript,
        &PublicKey::from(&ephemeral),
        ephemeral.diffie_hellman(&peer).as_bytes(),
    )
    .unwrap();
    assert_eq!(
        reply.flight2,
        decode::<FLIGHT_BYTES>(&v["messages"][1]["ciphertext"])
    );
    let msg = |index: usize, what: &str| {
        hex::decode(v["messages"][index][what].as_str().unwrap()).unwrap()
    };
    let nonce = Nonce::from_slice(&HANDSHAKE_NONCE);
    let receive = Aes256Gcm::new((&*reply.receive_key).into());
    assert_eq!(
        receive.decrypt(nonce, &msg(2, "ciphertext")[..]).unwrap(),
        msg(2, "payload")
    );
    let send = Aes256Gcm::new((&*reply.send_key).into());
    assert_eq!(
        send.encrypt(nonce, &msg(3, "payload")[..]).unwrap(),
        msg(3, "ciphertext")
    );
}

#[test]
fn browser_identity_is_fresh_and_cryptographically_bound_to_epoch_and_public_key() {
    let master = [7; 32];
    let epoch = [5; 32];
    let key = provision(&master, &epoch).unwrap();
    let second = provision(&master, &epoch).unwrap();
    assert_ne!(key.public_key, second.public_key);
    let flight1 = [0; FLIGHT_BYTES];
    for (master, epoch, public) in [
        ([8; 32], epoch, key.public_key),
        (master, [6; 32], key.public_key),
        (master, epoch, second.public_key),
    ] {
        assert_eq!(
            respond(&master, &epoch, &public, &key.sealed_key, &flight1)
                .err()
                .unwrap()
                .to_string(),
            "invalid browser identity"
        );
    }
    assert_eq!(
        respond(&master, &epoch, &key.public_key, &key.sealed_key, &flight1)
            .err()
            .unwrap()
            .to_string(),
        "invalid browser handshake"
    );
}

#[test]
fn first_flight_requires_contributory_dh_and_an_authenticated_empty_payload() {
    let v = vector();
    let mut invalid_tag = decode::<FLIGHT_BYTES>(&v["messages"][0]["ciphertext"]);
    invalid_tag[47] ^= 1;
    let mut low_order = invalid_tag;
    low_order[..32].fill(0);
    for flight in [invalid_tag, low_order] {
        let key = StaticSecret::from(decode::<32>(&v["resp_static"]));
        assert!(read_first(key, &decode(&v["init_remote_static"]), &flight).is_err());
    }
}
