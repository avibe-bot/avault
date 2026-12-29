//! Synthetic inputs only. The independent Python implementation that produced
//! these fixtures used cryptography and PyCryptodome (see JSON provenance).
use super::*;
use base64::engine::general_purpose::STANDARD;
use curve25519_dalek::constants::EIGHT_TORSION;
use serde_json::{json, Value};
use std::sync::OnceLock;

const FILE: &[u8] = include_bytes!("../../../../tests/vectors/mail_v1.json");
const PIECES: &[u8] = include_bytes!("../../../../tests/vectors/mail_piece_v1.json");

mod pieces;

fn vectors() -> &'static Value {
    static DATA: OnceLock<Value> = OnceLock::new();
    DATA.get_or_init(|| serde_json::from_slice(FILE).unwrap())
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}
fn list(v: &Value) -> &[Value] {
    v.as_array().unwrap()
}
fn number(v: &Value) -> usize {
    v.as_u64().unwrap() as usize
}
fn bytes(v: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text(v)).unwrap()
}
fn key(v: &Value) -> Key {
    bytes(v).try_into().unwrap()
}
fn digest(x: &[u8]) -> String {
    hex::encode(Sha256::digest(x))
}
fn b64(v: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(v)
}
fn id() -> &'static str {
    text(&vectors()["letters"][0]["letter_id"])
}
fn slot(v: &Value) -> Slot {
    Slot {
        backend_origin: text(&v["backend_origin"]).to_owned(),
        sealed_slot: bytes(&v["sealed_slot"]),
        identity: Recipient {
            instance_id: text(&v["instance_id"]).to_owned(),
            seal_key: key(&v["seal_key"]),
            sign_key: key(&v["sign_key"]),
            key_id: key(&v["key_id"]),
        },
    }
}
fn proof_identity(v: &Value) -> Recipient {
    Recipient {
        instance_id: text(&v["instance_id"]).into(),
        seal_key: key(&v["X"]),
        sign_key: key(&v["A"]),
        key_id: key(&v["K"]),
    }
}
fn fixture(name: &str) -> (Key, Slot) {
    let v = &vectors()[name];
    (key(&v["master"]), slot(&v["slot"]))
}
fn decide(master: &Key, slot: &Slot, uuid: &str, sealed: Vec<u8>) -> MailOpenOutcome {
    open(master, slot, || {
        Some(Letter {
            letter_id: uuid.into(),
            sealed,
        })
    })
    .unwrap()
}
fn opened(outcome: MailOpenOutcome) -> OpenedLetter {
    let MailOpenOutcome::Opened(letter) = outcome else {
        panic!("expected opened")
    };
    letter
}
fn reject(sealed: Vec<u8>) {
    let (master, r) = fixture("recipient");
    assert!(matches!(
        decide(&master, &r, id(), sealed),
        MailOpenOutcome::Rejected
    ));
}

#[test]
fn pinned_file_and_canonical_inputs() {
    // Pin the Git blob, even on a Windows checkout with core.autocrlf.
    let source = std::str::from_utf8(FILE).unwrap().replace("\r\n", "\n");
    assert_eq!(
        digest(source.as_bytes()),
        "91a98fc2a95e90f904d083c0daaa9aa0a07b746a5e81c95933d9976c16421258"
    );
    let pieces = std::str::from_utf8(PIECES).unwrap().replace("\r\n", "\n");
    assert_eq!(
        digest(pieces.as_bytes()),
        "54514885dbb6db2c4e3942f2e4329c1da19e56177d8ec701a5561d7c102f613a"
    );
    let v = &vectors()["validators"];
    for (set, expected) in [("valid", true), ("invalid", false)] {
        for x in list(&v["instance_id"][set]) {
            assert_eq!(valid_instance_id(text(x)), expected, "{x}");
        }
        for x in list(&v["backend_origin"][set]) {
            assert_eq!(valid_backend_origin(text(x)), expected, "{x}");
        }
        for x in list(&v["letter_id"][set]) {
            assert_eq!(letter_id_bytes(text(x)).is_some(), expected, "{x}");
        }
        for x in list(&v["base64url"][set]) {
            assert_eq!(decode(text(x), 32).is_some(), expected, "{x}");
        }
    }
    for n in [16, 32, 64, 93, 4144, 65584, SEALED_MAX] {
        let data = vec![0xfb; n];
        let encoded = encode(&data);
        assert_eq!(decode(&encoded, n).unwrap().as_slice(), data);
        assert!(decode(&encoded, n - 1).is_none());
    }
}

#[test]
fn slot_wrap_unwrap_and_registration_known_answers() {
    for name in ["sender", "recipient", "replacement"] {
        let v = &vectors()[name];
        let (m, s) = fixture(name);
        let r = &s.identity;
        assert_eq!(s.backend_origin, v["backend_origin"]);
        assert_eq!(r.instance_id, v["instance_id"]);
        let b = binding(&s.backend_origin, &r.instance_id).unwrap();
        assert_eq!(b, bytes(&v["B"]));
        assert_eq!(hash(&[b"avault:mail:slot-salt:v1\0", &b]), key(&v["salt"]));
        assert_eq!(*wrap_key(&m, &b).unwrap(), key(&v["W"]));
        assert_eq!(slot_aad(&b, r), bytes(&v["aad"]));
        let mut pair = Zeroizing::new([0; 64]);
        pair[..32].copy_from_slice(&key(&v["x"]));
        pair[32..].copy_from_slice(&key(&v["a"]));
        let n = bytes(&v["nonce"]).try_into().unwrap();
        let sealed = wrap(&m, &b, r, &mut pair, &n).unwrap();
        assert_eq!(pair.as_slice(), &sealed[13..77]);
        assert_eq!(sealed.len(), 93);
        assert_eq!(encode(&sealed).len(), 124);
        assert_eq!(sealed, bytes(&v["sealed_slot"]));
        assert_eq!(s.sealed_slot, sealed);
        let keys = open_slot(&m, &s).unwrap();
        assert_eq!(keys.receive.to_bytes().as_slice(), key(&v["x"]));
        assert_eq!(keys.sign.to_bytes(), key(&v["a"]));
        assert_eq!(r.seal_key, key(&v["X"]));
        assert_eq!(r.sign_key, key(&v["A"]));
        assert_eq!(r.key_id, key(&v["K"]));
        assert_eq!(r.registration(), bytes(&v["proof_preimage"]));
        let proof = attest(&m, &s).unwrap();
        assert_eq!(proof.as_slice(), bytes(&v["proof"]));
        assert!(verify_registration_proof(r, &proof));
    }
}

#[test]
fn corrupt_local_state_precedes_even_a_null_or_malformed_letter() {
    let v = &vectors()["recipient"];
    for case in list(&vectors()["negative"]["slots"]) {
        let mut request = v["slot"].clone();
        request["master"] = v["master"].clone();
        for (k, val) in case["replace"].as_object().unwrap() {
            request[k] = val.clone();
        }
        let m = key(&request["master"]);
        let s = slot(&request);
        assert!(attest(&m, &s).is_err(), "{}", case["name"]);
        assert!(open(&m, &s, || panic!(
            "interpreted untrusted letter before slot success"
        ))
        .is_err());
        assert!(open_piece(&m, &s, || panic!("interpreted piece before slot success")).is_err());
        assert!(seal(&m, &s, &fixture("sender").1.identity, id(), b"a").is_err());
    }
    let (m, s) = fixture("recipient");
    assert!(matches!(
        open(&m, &s, || None),
        Ok(MailOpenOutcome::Rejected)
    ));
    assert_eq!(MailError.to_string(), "mail operation failed");
}

#[test]
fn generated_slots_and_seals_are_fresh_and_bound() {
    let (m, r) = fixture("recipient");
    let o = &r.backend_origin;
    let s = provision(&m, o, "a").unwrap();
    let s2 = provision(&m, o, "a").unwrap();
    assert_ne!(s.identity.seal_key, s2.identity.seal_key);
    assert_ne!(s.identity.sign_key, s2.identity.sign_key);
    assert_ne!(&s.sealed_slot[1..13], &s2.sealed_slot[1..13]);
    assert!(verify_registration_proof(
        &s.identity,
        &attest(&m, &s).unwrap()
    ));
    let content = b"\0letter\xff";
    let seal_to = |target: &Recipient| seal(&m, &s, target, id(), content);
    let a = seal_to(&r.identity).unwrap();
    let b = seal_to(&r.identity).unwrap();
    assert_ne!(&a[..32], &b[..32]);
    let t = r.identity.transcript(id()).unwrap();
    let k = open_slot(&m, &r).unwrap();
    let padded = independent_open(&k.receive, &a, &aad(&t));
    assert_eq!(
        padded,
        reference_frame(
            1,
            &s.identity.instance_id,
            Some(s.identity.seal_key),
            &open_slot(&m, &s).unwrap().sign,
            &t,
            content
        )
        .0
    );
    let result = opened(decide(&m, &r, id(), a));
    assert_eq!(result.content.as_slice(), content);
    assert_eq!(result.sender_key_id, s.identity.key_id);
    assert!(seal_to(&s2.identity).is_err());
    let mut bad = r.identity.clone();
    bad.key_id[0] ^= 1;
    assert!(seal_to(&bad).is_err());
    for uuid in list(&vectors()["validators"]["letter_id"]["invalid"]) {
        assert!(seal(&m, &s, &r.identity, text(uuid), content).is_err());
    }
    for o in list(&vectors()["validators"]["backend_origin"]["invalid"]) {
        assert!(provision(&m, text(o), "A").is_err());
    }
    for i in list(&vectors()["validators"]["instance_id"]["invalid"]) {
        assert!(provision(&m, o, text(i)).is_err());
    }
}

// Reference construction is test-only. In particular there is no production
// gateway signer, caller-provided nonce, or deterministic sealing interface.
fn reference_frame(
    kind: u8,
    sender: &str,
    x: Option<Key>,
    sk: &SigningKey,
    t: &[u8],
    c: &[u8],
) -> (Vec<u8>, usize) {
    let a = sk.verifying_key().to_bytes();
    let k = match x {
        Some(x) => key_id(&x, &a),
        None => gateway_key_id(&a),
    };
    let mut u = vec![1, kind];
    push_lp(&mut u, sender.as_bytes());
    if let Some(x) = x {
        u.extend_from_slice(&x);
    }
    u.extend_from_slice(&a);
    push_lp(&mut u, c);
    u.extend_from_slice(&sk.sign(&signed(kind, sender, &k, t, c)).to_bytes());
    let m = u.len();
    u.resize(bucket(m).unwrap(), 0);
    (u, m)
}
fn reference(kind: u8, t: &[u8], c: &[u8]) -> (Vec<u8>, usize) {
    let v = &vectors()[if kind == 1 { "sender" } else { "gateway" }];
    let sk = SigningKey::from_bytes(&key(&v["a"]));
    let x = v.get("X").map(key);
    reference_frame(kind, text(&v["instance_id"]), x, &sk, t, c)
}
fn independent_seal(r: &Recipient, ikm: Key, frame: &[u8], auth: &[u8]) -> Vec<u8> {
    let pk = HpkePublic::from_bytes(&r.seal_key).unwrap();
    let mut rng = Entropy(Zeroizing::new(ikm), 0);
    let (enc, ct) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem, _>(
        &OpModeS::Base,
        &pk,
        b"avibe-mail:seal:v1",
        frame,
        auth,
        &mut rng,
    )
    .unwrap();
    [enc.to_bytes().as_slice(), &ct].concat()
}
fn independent_open(sk: &HpkePrivate, wire: &[u8], auth: &[u8]) -> Vec<u8> {
    let enc = Enc::from_bytes(&wire[..32]).unwrap();
    hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(
        &OpModeR::Base,
        sk,
        &enc,
        b"avibe-mail:seal:v1",
        &wire[32..],
        auth,
    )
    .unwrap()
}

#[test]
fn both_kinds_interoperate_with_plain_rfc9180_base_and_python() {
    let (m, r) = fixture("recipient");
    let local = open_slot(&m, &r).unwrap();
    let (sm, s) = fixture("sender");
    let signing = open_slot(&sm, &s).unwrap();
    let g = &vectors()["gateway"];
    assert_eq!(gateway_key_id(&key(&g["A"])), key(&g["gateway_key_id"]));
    for v in list(&vectors()["letters"]) {
        let kind = number(&v["kind"]) as u8;
        let t = r.identity.transcript(id()).unwrap();
        assert_eq!(r.identity.instance_id, v["recipient"]);
        assert_eq!(id(), v["letter_id"]);
        assert_eq!(letter_id_bytes(id()).unwrap().as_slice(), bytes(&v["U"]));
        assert_eq!(t, bytes(&v["T"]));
        assert_eq!(INFO, bytes(&v["info"]));
        assert_eq!(aad(&t), bytes(&v["aad"]));
        let c = bytes(&v["content"]);
        let expected = &v["open"];
        let msg = signed(
            kind,
            text(&expected["sender_id"]),
            &key(&expected["sender_key_id"]),
            &t,
            &c,
        );
        assert_eq!(*msg, bytes(&v["signed"]));
        let (p, n) = reference(kind, &t, &c);
        assert_eq!(n, number(&v["m"]));
        assert_eq!(p.len(), number(&v["f"]));
        assert_eq!(&p[n - 64..n], bytes(&v["sig"]));
        assert_eq!(&p[..n], bytes(&v["frame"]));
        assert_eq!(p, bytes(&v["padded_frame"]));
        if kind == 1 {
            assert_eq!(
                *instance_frame(&s.identity, &signing.sign, &t, &c).unwrap(),
                p
            );
        }
        let ikm = key(&v["ikm"]);
        assert_eq!(
            Kem::derive_keypair(&ikm).0.to_bytes().as_slice(),
            bytes(&v["skE"])
        );
        let wire = independent_seal(&r.identity, ikm, &p, &aad(&t));
        assert_eq!(&wire[..32], bytes(&v["enc"]));
        assert_eq!(&wire[32..], bytes(&v["ct"]));
        assert_eq!(wire, bytes(&v["sealed"]));
        assert_eq!(independent_open(&local.receive, &wire, &aad(&t)), p);
        let result = opened(decide(&m, &r, id(), wire));
        assert_eq!(
            &json!({
                "status": "opened",
                "kind": result.kind,
                "sender_id": result.sender_id,
                "sender_seal_key": result.sender_seal_key.map(|x| b64(&x)),
                "sender_sign_key": b64(&result.sender_sign_key),
                "sender_key_id": b64(&result.sender_key_id),
                "content": b64(&result.content)
            }),
            expected
        );
    }
}

#[test]
fn instance_limits_apply_to_the_public_sealer() {
    let (m, r) = fixture("recipient");
    let s = provision(&m, &r.backend_origin, &"a".repeat(128)).unwrap();
    let c = Zeroizing::new(vec![0xab; INSTANCE_MAX]);
    let wire = seal(&m, &s, &r.identity, id(), &c).unwrap();
    assert_eq!(wire.len(), 65_584);
    let letter = opened(decide(&m, &r, id(), wire));
    assert_eq!(letter.sender_id, s.identity.instance_id);
    assert_eq!(letter.content.as_slice(), c.as_slice());
    assert!(seal(&m, &s, &r.identity, id(), &[]).is_err());
    assert!(seal(&m, &s, &r.identity, id(), &vec![0; INSTANCE_MAX + 1]).is_err());
}

#[test]
fn content_and_every_frame_bucket_boundary() {
    let (m, r) = fixture("recipient");
    let (sm, s) = fixture("sender");
    let keys = open_slot(&sm, &s).unwrap();
    let t = r.identity.transcript(id()).unwrap();
    for v in list(&vectors()["sizes"]) {
        let kind = number(&v["kind"]) as u8;
        let n = number(&v["content_bytes"]);
        let c: Vec<u8> = (0..n).map(|i| i as u8).collect();
        assert_eq!(digest(&c), v["content_sha256_hex"]);
        let (p, len) = reference(kind, &t, &c);
        assert_eq!(len, number(&v["m"]));
        assert_eq!(p.len(), number(&v["f"]));
        assert_eq!(digest(&p[..len]), v["frame_sha256_hex"]);
        assert_eq!(digest(&p), v["padded_sha256_hex"]);
        let wire = independent_seal(&r.identity, key(&v["ikm"]), &p, &aad(&t));
        assert_eq!(wire.len(), number(&v["sealed_bytes"]));
        assert_eq!(&wire[..32], bytes(&v["enc"]));
        assert_eq!(digest(&wire), v["sealed_sha256_hex"]);
        let accepted = v["expected_status"] == "opened";
        if kind == INSTANCE {
            let result = instance_frame(&s.identity, &keys.sign, &t, &c);
            if accepted {
                assert_eq!(*result.unwrap(), p);
            } else {
                assert!(result.is_err());
            }
        }
        let result = decide(&m, &r, id(), wire);
        if accepted {
            assert_eq!(opened(result).content.as_slice(), c);
        } else {
            assert!(matches!(result, MailOpenOutcome::Rejected));
        }
    }
    assert!(bucket(usize::MAX).is_none());
}

#[test]
fn every_x25519_position_rejects_noncanonical_or_noncontributory_inputs() {
    let v = vectors();
    let (m, r) = fixture("recipient");
    let (_, s) = fixture("sender");
    let inputs = list(&v["negative"]["x25519"]);
    assert_eq!(inputs.len(), 8);
    for case in inputs {
        let x = key(&case["value"]);
        assert!(!valid_x(&x));
        let bad = Recipient {
            instance_id: text(&case["instance_id"]).into(),
            seal_key: x,
            sign_key: key(&case["A"]),
            key_id: key(&case["K"]),
        };
        assert_eq!(bad.instance_id, s.identity.instance_id);
        assert_eq!(bad.sign_key, s.identity.sign_key);
        assert_eq!(bad.key_id, key_id(&x, &bad.sign_key));
        let proof = bytes(&case["proof"]);
        assert!(verify(&bad.sign_key, &bad.registration(), &proof));
        assert!(!verify_registration_proof(&bad, &proof));
        assert!(seal(&m, &r, &bad, id(), b"x").is_err());
        let mut wire = bytes(&v["letters"][0]["sealed"]);
        wire[..32].copy_from_slice(&x);
        reject(wire);
        // Each corresponding embedded sender case also has a valid signature
        // over its own (bad) X, not just a flipped byte in the frame.
        let name = format!("X_{}", text(&case["name"]));
        let inner = list(&v["negative"]["inner"])
            .iter()
            .find(|c| c["name"] == name)
            .unwrap();
        let t = r.identity.transcript(id()).unwrap();
        let frame = independent_open(
            &open_slot(&m, &r).unwrap().receive,
            &bytes(&inner["sealed"]),
            &aad(&t),
        );
        let start = 6 + bad.instance_id.len();
        assert_eq!(&frame[start..start + 32], x);
        let c = bytes(&v["letters"][0]["content"]);
        let end = number(&v["letters"][0]["m"]);
        assert!(verify(
            &bad.sign_key,
            &signed(1, &bad.instance_id, &bad.key_id, &t, &c),
            &frame[end - 64..end]
        ));
    }
}

#[test]
fn ed25519_grid_checks_each_point_before_the_equation() {
    let data = vectors();
    let rows = list(&data["ed25519_grid"]);
    assert_eq!(rows.len(), 64);
    let (_, sender) = fixture("sender");
    let a0 = CompressedEdwardsY(sender.identity.sign_key)
        .decompress()
        .unwrap();
    let mut strict_count = 0;
    for (index, v) in rows.iter().enumerate() {
        let (i, j) = (number(&v["i"]), number(&v["j"]));
        assert_eq!((i, j), (index / 8, index % 8));
        let identity = proof_identity(v);
        assert_eq!(identity.instance_id, sender.identity.instance_id);
        assert_eq!(identity.seal_key, sender.identity.seal_key);
        let a = identity.sign_key;
        assert_eq!(identity.key_id, key_id(&identity.seal_key, &a));
        assert_eq!(a, (a0 + EIGHT_TORSION[i]).compress().to_bytes());
        let r = key(&v["R"]);
        let point = CompressedEdwardsY(r).decompress().unwrap();
        assert!((point - EIGHT_TORSION[j]).is_torsion_free());
        assert_eq!(valid_point(&a), i == 0);
        assert_eq!(valid_point(&r), j == 0);

        let msg = bytes(&v["message"]);
        assert_eq!(msg, identity.registration());
        let proof = bytes(&v["proof"]);
        let sig = Signature::from_components(r, key(&v["S"]));
        assert_eq!(proof, sig.to_bytes());
        let expected = (i, j) == (0, 0);
        assert_eq!(v["expected_valid"], expected);
        assert_eq!(verify(&a, &msg, &sig.to_bytes()), expected);
        assert_eq!(verify_registration_proof(&identity, &proof), expected);
        let vk = VerifyingKey::from_bytes(&a).unwrap();
        strict_count += usize::from(vk.verify_strict(&msg, &sig).is_ok());
    }
    // The library and mail profiles differ on this fixed corpus. A test
    // with only broken signatures would not exercise the subgroup checks.
    assert_eq!(strict_count, 43);
}

#[test]
fn proof_substitution_and_ed25519_profile() {
    let v = &vectors()["negative"];
    let (m, r) = fixture("recipient");
    let (sm, s) = fixture("sender");
    let proof = attest(&sm, &s).unwrap();
    for case in list(&v["proofs"]) {
        let identity = proof_identity(case);
        assert!(identity.valid());
        assert!(!verify_registration_proof(
            &identity,
            &bytes(&case["proof"])
        ));
    }
    let raw = key(&v["ed25519_points"]["noncanonical_y"]);
    let point = CompressedEdwardsY(raw).decompress().unwrap();
    assert!(!point.is_small_order());
    assert_ne!(point.compress().to_bytes(), raw);
    for val in v["ed25519_points"].as_object().unwrap().values() {
        let a = key(val);
        assert!(!valid_point(&a));
        let bad = Recipient {
            sign_key: a,
            key_id: key_id(&s.identity.seal_key, &a),
            ..s.identity.clone()
        };
        assert!(!verify_registration_proof(&bad, &proof));
        assert!(seal(&m, &r, &bad, id(), b"x").is_err());
        let mut sig = proof;
        sig[..32].copy_from_slice(&a);
        assert!(!verify_registration_proof(&s.identity, &sig));
    }
    let scalars = v["scalars"].as_object().unwrap();
    assert!(scalars.contains_key("S_plus_L"));
    for val in scalars.values() {
        let mut sig = proof;
        sig[32..].copy_from_slice(&key(val));
        assert!(!verify_registration_proof(&s.identity, &sig));
    }
}

#[test]
fn authenticated_inner_mutations_reach_frame_checks() {
    let (m, r) = fixture("recipient");
    let local = open_slot(&m, &r).unwrap();
    let t = r.identity.transcript(id()).unwrap();
    let cases = list(&vectors()["negative"]["inner"]);
    for name in [
        "A_mixed",
        "R_mixed",
        "A_noncanonical_y",
        "R_noncanonical_y",
        "S_plus_L",
    ] {
        assert!(
            cases.iter().any(|case| case["name"] == name),
            "missing {name}"
        );
    }
    for case in cases {
        let sealed = bytes(&case["sealed"]);
        let raw = independent_open(&local.receive, &sealed, &aad(&t));
        assert_eq!(digest(&raw), case["frame_sha256_hex"]);
        if case["name"] == "A_mixed" {
            // Check the authenticated instance frame against the library
            // profile as a control before demanding mail-profile rejection.
            let mut rest = raw.as_slice();
            assert_eq!(take(&mut rest, 2).unwrap(), [VERSION, INSTANCE]);
            let sender = std::str::from_utf8(lp(&mut rest, 128).unwrap()).unwrap();
            let x: &Key = take(&mut rest, 32).unwrap().try_into().unwrap();
            let a: &Key = take(&mut rest, 32).unwrap().try_into().unwrap();
            let content = lp(&mut rest, INSTANCE_MAX).unwrap();
            let sig = Signature::from_slice(take(&mut rest, 64).unwrap()).unwrap();
            let msg = signed(INSTANCE, sender, &key_id(x, a), &t, content);
            assert!(!valid_point(a));
            VerifyingKey::from_bytes(a)
                .unwrap()
                .verify_strict(&msg, &sig)
                .unwrap();
        }
        assert!(
            parse_frame(&raw, &r.identity.instance_id, &t).is_none(),
            "{}",
            case["name"]
        );
        reject(sealed);
    }
}

#[test]
fn outer_mismatches_are_uniform_rejections_including_valid_k2_mail() {
    let data = vectors();
    let v = &data["negative"];
    let (m, r) = fixture("recipient");
    let (m2, r2) = fixture("replacement");
    let local = open_slot(&m, &r).unwrap();
    let t = r.identity.transcript(id()).unwrap();
    let cases = list(&v["outer"]);
    assert!(cases.iter().any(|case| case["name"] == "enc_bit_255"));
    for case in cases {
        let wire = bytes(&case["sealed"]);
        if case["name"] == "enc_bit_255" {
            assert_ne!(wire[31] & 0x80, 0);
            assert_eq!(
                independent_open(&local.receive, &wire, &aad(&t)),
                bytes(&data["letters"][0]["padded_frame"])
            );
        }
        if case["name"] == "replacement_key" {
            opened(decide(&m2, &r2, id(), wire.clone()));
        }
        reject(wire);
    }
    for uuid in list(&data["validators"]["letter_id"]["invalid"])
        .iter()
        .chain([&v["wrong_letter_id"]])
    {
        let wire = bytes(&data["letters"][0]["sealed"]);
        assert!(matches!(
            decide(&m, &r, text(uuid), wire),
            MailOpenOutcome::Rejected
        ));
    }
    for n in list(&v["wire_sizes"]) {
        reject(vec![0; number(n)]);
    }
}

#[test]
fn browser_system_user_and_blind_box_are_separate_domains_both_ways() {
    use crate::{browser_channel as browser, system_secret as sys};
    let (m, s) = fixture("recipient");
    let epoch = [0x42; 32];
    let raw = &s.sealed_slot;
    let reject_slot = |bytes: Vec<u8>| {
        let foreign = Slot {
            sealed_slot: bytes,
            ..s.clone()
        };
        assert!(attest(&m, &foreign).is_err());
    };
    let b = browser::provision(&m, &epoch).unwrap();
    assert_eq!(b.sealed_key.len(), 60);
    reject_slot(b.sealed_key.to_vec());
    assert!(<&[u8; 60]>::try_from(raw.as_slice()).is_err());
    assert!(browser::respond(
        &m,
        &epoch,
        &b.public_key,
        raw[1..61].try_into().unwrap(),
        &[1; 48]
    )
    .is_err());

    // Retain the foreign reader's real wrap metadata. Substitute just the
    // 12-byte nonce and 80-byte ciphertext so lengths alone cannot decide.
    let from_foreign = |nonce: &str, ct: &str| {
        let mut wire = vec![1];
        wire.extend(STANDARD.decode(nonce).unwrap());
        wire.extend(STANDARD.decode(ct).unwrap());
        assert_eq!(wire.len(), 93);
        reject_slot(wire);
    };
    let mut user = crate::seal(&m, "MAIL_TEST", &[7; 64]).unwrap();
    from_foreign(&user.nonce, &user.ciphertext);
    user.nonce = STANDARD.encode(&raw[1..13]);
    user.ciphertext = STANDARD.encode(&raw[13..]);
    assert!(crate::open(&m, "MAIL_TEST", &user).is_err());
    let name = "sys.im.test.default.token";
    let mut system =
        serde_json::to_value(sys::seal_system_secret(&m, name, &[8; 64]).unwrap()).unwrap();
    from_foreign(text(&system["nonce"]), text(&system["ciphertext"]));
    system["nonce"] = json!(user.nonce);
    system["ciphertext"] = json!(user.ciphertext);
    assert!(sys::open_system_secret(&m, name, &serde_json::from_value(system).unwrap()).is_err());

    // Same X25519 receiver and frame length: only the HPKE context differs.
    let ctx = crate::BlindBoxContext::seal("MAIL_TEST");
    let padded = bytes(&vectors()["letters"][0]["padded_frame"]);
    let blind =
        crate::seal_blind_box(&STANDARD.encode(s.identity.seal_key), &padded, &ctx).unwrap();
    let wire = [
        STANDARD.decode(blind.enc).unwrap(),
        STANDARD.decode(blind.ct).unwrap(),
    ]
    .concat();
    reject_slot(wire.clone());
    reject(wire);
    let receiver = crate::generate_blind_box_keypair();
    let mut dest = s.identity.clone();
    dest.seal_key = receiver.public_key_bytes().try_into().unwrap();
    dest.key_id = key_id(&dest.seal_key, &dest.sign_key);
    let (sm, sender) = fixture("sender");
    let wire = seal(&sm, &sender, &dest, id(), b"test").unwrap();
    let fake = crate::BlindBox {
        scheme: crate::BLIND_BOX_SCHEME.into(),
        enc: STANDARD.encode(&wire[..32]),
        ct: STANDARD.encode(&wire[32..]),
    };
    assert!(receiver.open(&fake, &ctx).is_err());
}
