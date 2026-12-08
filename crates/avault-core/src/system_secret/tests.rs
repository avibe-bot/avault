use super::*;
use crate::{
    aad, b64, encrypt_with_key, open, open_with_dek, protected_record_aad, seal, WrapMeta,
};
use serde_json::{json, Value};

const KEY: &str = "sys.im.slack.default.bot_token";
const MASTER: [u8; 32] = [0x21; 32];

#[test]
fn key_grammar_and_bounds() {
    for k in ["sys.a.b.c.d", "sys.model_hub.source.0-_abc.api_key"] {
        validate_system_key(k).unwrap();
    }
    let s = "a".repeat(64);
    let max = format!("sys.{s}.{s}.{s}.{}", "b".repeat(57));
    assert_eq!(max.len(), 256);
    validate_system_key(&max).unwrap();
    for k in [
        "other.a.b.c.d",
        "sys.a.b.c",
        "sys.a.b.c.d.e",
        "SYS.a.b.c.d",
        "sys.a.B.c.d",
        "sys.a.b..d",
        "sys..b.c.d",
        "sys.a.b.c.",
        "sys.a.b/../c.d.e",
        "sys.a.b/c.c.d",
        "sys.a.b.c.é",
        &format!("{max}a"),
        &format!("sys.a.b.c.{s}a"),
    ] {
        assert_eq!(validate_system_key(k), Err(SystemSecretError::InvalidKey));
        assert!(seal_system_secret(&MASTER, k, b"x").is_err());
    }
}

#[test]
fn roundtrip_and_tampering() {
    let a = seal_system_secret(&MASTER, KEY, b"\x00\xffxyz\n").unwrap();
    let b = seal_system_secret(&MASTER, KEY, b"\x00\xffxyz\n").unwrap();
    assert_ne!(a.ciphertext, b.ciphertext);
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.wrap_meta, b.wrap_meta);
    assert_eq!(
        &**open_system_secret(&MASTER, KEY, &a).unwrap(),
        b"\x00\xffxyz\n"
    );
    assert!(open_system_secret(&[1; 32], KEY, &a).is_err());
    assert_eq!(
        open_system_secret(&MASTER, "not-valid", &a).unwrap_err(),
        SystemSecretError::InvalidKey
    );
    let other = "sys.im.slack.other.bot_token";
    assert_eq!(
        open_system_secret(&MASTER, other, &a).unwrap_err(),
        SystemSecretError::KeyMismatch
    );
    let mut renamed = a.clone();
    renamed.key = other.into();
    assert_eq!(
        open_system_secret(&MASTER, other, &renamed).unwrap_err(),
        SystemSecretError::CorruptEnvelope
    );
    let mut changed = a.clone();
    changed.domain = "user".into();
    assert_eq!(
        open_system_secret(&MASTER, KEY, &changed).unwrap_err(),
        SystemSecretError::InvalidDomain
    );
    fn flip(s: &str) -> String {
        let mut v = unb64(s, "fixture").unwrap();
        v[0] ^= 1;
        b64(&v)
    }
    for field in [
        "ciphertext",
        "nonce",
        "wrapped_dek",
        "dek_nonce",
        "scheme",
        "v",
        "record_meta",
        "missing_v",
        "outer_v",
        "outer_scheme",
    ] {
        let mut changed = a.clone();
        let mut meta: Value = serde_json::from_str(&a.wrap_meta).unwrap();
        match field {
            "ciphertext" => changed.ciphertext = flip(&a.ciphertext),
            "nonce" => changed.nonce = flip(&a.nonce),
            "wrapped_dek" | "dek_nonce" => meta[field] = json!(flip(meta[field].as_str().unwrap())),
            "v" => meta[field] = json!(2),
            "scheme" => meta[field] = json!("other"),
            "missing_v" => {
                meta.as_object_mut().unwrap().remove("v");
            }
            "record_meta" => meta[field] = json!({"kind":"static"}),
            "outer_v" => changed.v = 0,
            "outer_scheme" => changed.scheme = "other".into(),
            _ => unreachable!(),
        }
        changed.wrap_meta = meta.to_string();
        assert_eq!(
            open_system_secret(&MASTER, KEY, &changed).unwrap_err(),
            SystemSecretError::CorruptEnvelope,
            "{field}"
        );
    }
}

#[test]
fn known_answer_vector_and_bidirectional_isolation() {
    let v: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/system_secret_aad_vector.json"
    ))
    .unwrap();
    let decode = |field: &str| unb64(v[field].as_str().unwrap(), field).unwrap();
    let master: [u8; 32] = decode("master_key_b64").try_into().unwrap();
    let dek: [u8; 32] = decode("dek_b64").try_into().unwrap();
    let value = decode("plaintext_b64");
    let key = v["key"].as_str().unwrap();
    let env: SystemSecretEnvelope = serde_json::from_value(v["sealed"].clone()).unwrap();
    assert_eq!(system_aad(key), decode("aad_b64"));
    assert_eq!(&**open_system_secret(&master, key, &env).unwrap(), &value);
    assert!(serde_json::from_value::<Sealed>(v["sealed"].clone()).is_err());
    // Even stripping the domain marker cannot turn this into a user or protected record.
    let stripped = Sealed {
        ciphertext: env.ciphertext.clone(),
        nonce: env.nonce.clone(),
        wrap_meta: env.wrap_meta.clone(),
    };
    assert!(open(&master, key, &stripped).is_err());
    assert!(open_with_dek(&dek, key, &stripped).is_err());

    let user = seal(&master, key, &value).unwrap();
    let mut retagged = env.clone();
    retagged.ciphertext = user.ciphertext;
    retagged.nonce = user.nonce;
    retagged.wrap_meta = user.wrap_meta;
    assert!(open_system_secret(&master, key, &retagged).is_err());

    // Retain the *correct* DEK wrap: the value check itself must reject every other AAD.
    let meta: WrapMeta = serde_json::from_str(&env.wrap_meta).unwrap();
    let nonce = decode_nonce(&env.nonce, "nonce").unwrap();
    for wrong in [
        vec![],
        aad(key),
        protected_record_aad(key, &meta),
        system_aad("sys.im.slack.other.bot_token"),
    ] {
        let mut wrong_value = env.clone();
        wrong_value.ciphertext = b64(&encrypt_with_key(&dek, &nonce, &value, &wrong).unwrap());
        assert!(open_system_secret(&master, key, &wrong_value).is_err());
    }
}
