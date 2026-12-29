//! Real, one-shot mail binary tests. Never select a host store or use the user's HOME.
use avault_core::mail;
use avault_store::FileStore;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde_json::{json, Value};
use std::{
    io::Write,
    path::PathBuf,
    process::{Child, Command, Output, Stdio},
    sync::OnceLock,
    thread,
    time::{Duration, Instant},
};

const CANARY: &str = "DO_NOT_ECHO_MAIL_519e5a7d";
const REJECTED: &[u8] = br#"{"status":"rejected"}"#;
#[path = "mail/pieces.rs"]
mod pieces;

const VERBS: [&str; 6] = [
    "provision",
    "attest",
    "seal",
    "open",
    "seal-piece",
    "open-piece",
];

fn vectors() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| {
        serde_json::from_slice(include_bytes!("../../../tests/vectors/mail_v1.json")).unwrap()
    })
}
fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    B64.decode(text(v)).unwrap()
}
fn key(v: &Value) -> [u8; 32] {
    bytes(v).try_into().unwrap()
}
fn uuid() -> &'static str {
    text(&vectors()["letters"][0]["letter_id"])
}
fn slot(name: &str) -> &'static Value {
    let value = &vectors()[name]["slot"];
    assert!(value.is_object(), "missing vector slot {name:?}");
    value
}
fn recipient(s: &Value) -> Value {
    json!({"instance_id":s["instance_id"],"seal_key":s["seal_key"],"sign_key":s["sign_key"],"key_id":s["key_id"]})
}
fn binding(id: &str) -> Value {
    json!({"backend_origin":"https://mail.example:8443","instance_id":id})
}
fn letter(wire: &Value) -> Value {
    json!({"letter_id":uuid(),"sealed":wire})
}
fn seal_request(local: &Value, dest: &Value, content: &[u8]) -> Value {
    json!({"slot":local,"recipient":recipient(dest),"letter_id":uuid(),"content":B64.encode(content)})
}
fn open_request(local: &Value, letter: &Value) -> Value {
    json!({"slot":local,"letter":letter})
}
fn open_raw(local: &Value, raw: &str) -> String {
    // Put the untrusted member first so field order cannot affect precedence.
    format!(r#"{{"letter":{raw},"slot":{local}}}"#)
}
fn cap(op: &str) -> usize {
    match op {
        "provision" | "attest" => 4096,
        "seal" => 98_304,
        "open" => 1_572_864,
        _ => panic!("unknown test operation"),
    }
}

struct Sandbox(tempfile::TempDir);
impl Sandbox {
    fn empty() -> Self {
        Self(tempfile::tempdir().unwrap())
    }
    fn master_path(&self) -> PathBuf {
        self.0.path().join("vault/machine.key")
    }
    fn with_master(master: &Value) -> Self {
        let s = Self::empty();
        FileStore::new(s.master_path())
            .import(&key(master), false)
            .unwrap();
        s
    }
    fn fixture(name: &str) -> Self {
        Self::with_master(&vectors()[name]["master"])
    }
    fn command(&self, store: &str) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_avault"));
        let root = self.0.path();
        for name in [
            "HOME",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "AVIBE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
            "XDG_RUNTIME_DIR",
        ] {
            cmd.env(name, root);
        }
        cmd.env_remove("HOMEDRIVE").env_remove("HOMEPATH");
        cmd.env("AVAULT_HOME", root.join("vault"))
            .env("AVAULT_STORE", "file");
        cmd.args(["--store", store])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }
    fn spawn(&self, store: &str, args: &[&str]) -> Child {
        self.command(store).arg("mail").args(args).spawn().unwrap()
    }
    fn invoke(&self, op: &str, input: &[u8]) -> Output {
        let mut child = self.spawn("file", &[op]);
        // The child reads to EOF (or cap+1) before writing anything. Close
        // stdin, drain both output pipes, and reap even on early rejection.
        let write = child.stdin.take().unwrap().write_all(input);
        let out = child.wait_with_output().unwrap();
        if out.status.success() {
            write.unwrap();
        }
        for pipe in [&out.stdout, &out.stderr] {
            assert!(
                !pipe.windows(CANARY.len()).any(|s| s == CANARY.as_bytes()),
                "mail canary leaked"
            );
        }
        out
    }
    fn ok_bytes(&self, op: &str, input: &[u8]) -> Vec<u8> {
        let out = self.invoke(op, input);
        assert_eq!(out.status.code(), Some(0), "{op}");
        assert!(out.stderr.is_empty());
        assert!(out.stdout.len() <= cap(op));
        assert!(out.stdout.starts_with(b"{") && out.stdout.ends_with(b"}"));
        out.stdout
    }
    fn ok(&self, op: &str, input: &Value) -> Value {
        let out = self.ok_bytes(op, &serde_json::to_vec(input).unwrap());
        let v: Value = serde_json::from_slice(&out).unwrap();
        // Reordering members does not change the compact length. Extra
        // whitespace, duplicate keys or a trailing newline do.
        assert_eq!(out.len(), serde_json::to_vec(&v).unwrap().len());
        v
    }
    fn fails(&self, op: &str, req: &Value) {
        failure(self.invoke(op, &serde_json::to_vec(req).unwrap()));
    }
    fn rejected(&self, raw: &str) {
        let out = self.ok_bytes("open", open_raw(slot("recipient"), raw).as_bytes());
        assert_eq!(out, REJECTED);
    }
}
fn failure(out: Output) {
    assert_eq!(out.status.code(), Some(70));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"avault: mail operation failed\n");
}
fn check_opened(actual: &[u8], expected: &Value) {
    let x = &expected["sender_seal_key"];
    let kind = &expected["kind"];
    let sender = &expected["sender_id"];
    let a = &expected["sender_sign_key"];
    let k = &expected["sender_key_id"];
    let c = &expected["content"];
    let exact = format!(
        r#"{{"status":"opened","kind":{kind},"sender_id":{sender},"sender_seal_key":{x},"sender_sign_key":{a},"sender_key_id":{k},"content":{c}}}"#
    );
    assert!(actual == exact.as_bytes(), "unexpected opened wire result");
}
fn corrupt_slot() -> Value {
    let mut s = slot("recipient").clone();
    let mut raw = bytes(&s["sealed_slot"]);
    raw[92] ^= 1;
    s["sealed_slot"] = json!(B64.encode(raw));
    s
}

#[test]
fn provision_attest_seal_open_private_pipes() {
    let sender = Sandbox::empty();
    let receiver = Sandbox::empty();
    let from = sender.ok("provision", &binding("Sender_1"));
    let to = receiver.ok("provision", &binding("receiver-2"));
    for (s, local, id) in [(&sender, &from, "Sender_1"), (&receiver, &to, "receiver-2")] {
        assert!(s.master_path().is_file());
        assert_eq!(local.as_object().unwrap().len(), 6);
        assert_eq!(local["backend_origin"], binding(id)["backend_origin"]);
        assert_eq!(local["instance_id"], id);
        assert_eq!(bytes(&local["sealed_slot"]).len(), mail::SLOT_BYTES);
        let proof = s.ok("attest", &json!({"slot":local}));
        assert_eq!(proof.as_object().unwrap().len(), 1);
        assert!(mail::verify_registration_proof(
            &mail::Recipient {
                instance_id: id.to_owned(),
                seal_key: key(&local["seal_key"]),
                sign_key: key(&local["sign_key"]),
                key_id: key(&local["key_id"])
            },
            &bytes(&proof["proof"])
        ));
    }
    let content = b"\0\xff\x01round-trip\r\n";
    let req = seal_request(&from, &to, content);
    let wire = sender.ok("seal", &req);
    assert_eq!(wire.as_object().unwrap().len(), 1);
    assert_eq!(bytes(&wire["sealed"]).len(), 4144);
    let out = receiver.ok("open", &open_request(&to, &letter(&wire["sealed"])));
    assert_eq!(
        out,
        json!({"status":"opened","kind":1,"sender_id":from["instance_id"],"sender_seal_key":from["seal_key"],"sender_sign_key":from["sign_key"],"sender_key_id":from["key_id"],"content":req["content"]})
    );
    // Escaped JSON strings are interpreted exactly once before base64url.
    let req = seal_request(&from, &to, b"a")
        .to_string()
        .replace("\"YQ\"", r#""\u0059Q""#);
    let result: Value = serde_json::from_slice(&sender.ok_bytes("seal", req.as_bytes())).unwrap();
    assert_eq!(
        receiver.ok("open", &open_request(&to, &letter(&result["sealed"])))["content"],
        "YQ"
    );
}

#[test]
fn known_answers_attest_and_open_both_kinds() {
    for name in ["recipient", "sender", "replacement"] {
        let home = Sandbox::fixture(name);
        let out = home.ok_bytes("attest", json!({"slot":slot(name)}).to_string().as_bytes());
        assert_eq!(
            out,
            json!({"proof":vectors()[name]["proof"]})
                .to_string()
                .as_bytes()
        );
    }
    let home = Sandbox::fixture("recipient");
    for case in vectors()["letters"].as_array().unwrap() {
        let req = open_request(slot("recipient"), &letter(&case["sealed"]));
        let out = home.ok_bytes("open", req.to_string().as_bytes());
        check_opened(&out, &case["open"]);
    }
}

#[test]
fn only_valid_provision_can_create_the_root() {
    let s = Sandbox::empty();
    let local = slot("recipient");
    s.fails("attest", &json!({"slot":local}));
    s.fails("seal", &seal_request(local, slot("sender"), b"test"));
    s.fails("open", &open_request(local, &Value::Null));
    s.fails("provision", &binding("bad.id"));
    let mut b = binding("x");
    b["backend_origin"] = json!("https://example.org/");
    s.fails("provision", &b);
    assert!(!s.master_path().exists());
    s.ok("provision", &binding("x"));
    assert!(s.master_path().is_file());
    std::fs::write(s.master_path(), b"short").unwrap();
    s.fails("open", &open_request(local, &Value::Null));
    assert_eq!(std::fs::read(s.master_path()).unwrap(), b"short");
}

#[test]
fn no_stdin_read_for_passphrase_or_invalid_argv() {
    let s = Sandbox::empty();
    let check = |store: &str, args: &[&str]| {
        let mut child = s.spawn(store, args);
        let input = child.stdin.take().unwrap();
        let limit = Instant::now() + Duration::from_secs(10);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= limit {
                let _ = child.kill();
                let _ = child.wait();
                panic!("mail waited for stdin");
            }
            thread::sleep(Duration::from_millis(10));
        }
        drop(input);
        failure(child.wait_with_output().unwrap());
    };
    for verb in VERBS {
        check("file-passphrase", &[verb]);
        check("file", &[verb, CANARY]);
    }
    check("file", &[]);
    check("file", &[CANARY]);
    assert!(!s.master_path().exists());
}

#[test]
fn slot_authentication_precedes_every_nested_letter_decision() {
    let home = Sandbox::fixture("recipient");
    let corrupt = corrupt_slot();
    let good = &vectors()["letters"][0]["sealed"];
    let mut malformed = vec![
        "null".to_string(),
        "123".to_string(),
        "[]".to_string(),
        "{}".to_string(),
        "true".to_string(),
        json!(CANARY).to_string(),
        json!([uuid(), good]).to_string(),
        json!({"letter_id":uuid()}).to_string(),
        json!({"sealed":good}).to_string(),
        json!({"letter_id":uuid(),"sealed":good,"extra":CANARY}).to_string(),
        json!({"letter_id":false,"sealed":good}).to_string(),
        json!({"letter_id":uuid(),"sealed":123}).to_string(),
        json!({"letter_id":uuid(),"sealed":CANARY}).to_string(),
        json!({"letter_id":uuid(),"sealed":"é"}).to_string(),
        letter(&vectors()["negative"]["outer"][0]["sealed"]).to_string(),
        format!(
            r#"{{"letter_id":"{}","letter_id":"{}","sealed":{good}}}"#,
            uuid(),
            uuid()
        ),
        format!(
            r#"{{"letter_id":"{}","sealed":{good},"se\u0061led":{good}}}"#,
            uuid()
        ),
        format!(r#"{{"letter_id":"{}","sealed":"\ud800"}}"#, uuid()),
    ];
    for v in vectors()["validators"]["letter_id"]["invalid"]
        .as_array()
        .unwrap()
    {
        malformed.push(json!({"letter_id":v,"sealed":good}).to_string());
    }
    for v in vectors()["validators"]["base64url"]["invalid"]
        .as_array()
        .unwrap()
    {
        malformed.push(letter(v).to_string());
    }
    for raw in malformed {
        home.rejected(&raw);
        failure(home.invoke("open", open_raw(&corrupt, &raw).as_bytes()));
    }
}

#[test]
fn all_authenticated_and_outer_letter_negatives_are_opaque_rejections() {
    let home = Sandbox::fixture("recipient");
    let neg = &vectors()["negative"];
    for group in ["inner", "outer"] {
        for case in neg[group].as_array().unwrap() {
            let l = letter(&case["sealed"]);
            home.rejected(&l.to_string());
            if case["name"] == "replacement_key" {
                let k2 = Sandbox::fixture("replacement");
                assert_eq!(
                    k2.ok("open", &open_request(slot("replacement"), &l))["status"],
                    "opened"
                );
            }
        }
    }
    let mut l = letter(&vectors()["letters"][0]["sealed"]);
    l["letter_id"] = neg["wrong_letter_id"].clone();
    home.rejected(&l.to_string());
    for n in neg["wire_sizes"].as_array().unwrap() {
        home.rejected(
            &letter(&json!(B64.encode(vec![0; n.as_u64().unwrap() as usize]))).to_string(),
        );
    }
}

#[test]
fn slot_vectors_are_local_failures_not_rejections() {
    let s = Sandbox::fixture("recipient");
    for case in vectors()["negative"]["slots"].as_array().unwrap() {
        let mut local = slot("recipient").clone();
        let replacement = case["replace"].as_object().unwrap();
        let wrong = replacement.get("master").map(Sandbox::with_master);
        let home = wrong.as_ref().unwrap_or(&s);
        for (k, v) in replacement {
            if k != "master" {
                local[k] = v.clone();
            }
        }
        home.fails("attest", &json!({"slot":local}));
        home.fails("seal", &seal_request(&local, slot("sender"), b"x"));
        home.fails("open", &open_request(&local, &Value::Null));
    }
}

fn duplicate(object: &Value, field: &str) -> String {
    let original = object.to_string();
    format!(r#"{{"{field}":{},{}"#, object[field], &original[1..])
}

#[test]
fn exact_local_json_schemas_and_no_diagnostics_from_input() {
    let home = Sandbox::fixture("recipient");
    let local = slot("recipient");
    let send = seal_request(local, slot("sender"), b"x");
    let open = open_request(local, &Value::Null);
    for (op, req) in [
        ("provision", binding("valid")),
        ("attest", json!({"slot":local})),
        ("seal", send.clone()),
        ("open", open.clone()),
    ] {
        for field in req.as_object().unwrap().keys() {
            let mut missing = req.clone();
            missing.as_object_mut().unwrap().remove(field);
            home.fails(op, &missing);
            failure(home.invoke(op, duplicate(&req, field).as_bytes()));
        }
        let mut extra = req.clone();
        extra[CANARY] = json!(CANARY);
        home.fails(op, &extra);
        for suffix in [" {}", " null", "true", CANARY, "\0"] {
            failure(home.invoke(op, format!("{req}{suffix}").as_bytes()));
        }
        for bad in [
            b"".as_slice(),
            b"[]",
            b"[1]",
            b"true",
            b"{",
            b"null",
            b"\xff",
            b"\xef\xbb\xbf{}",
        ] {
            failure(home.invoke(op, bad));
        }
    }
    // Derive(Deserialize) alone would accept positional arrays as structs.
    home.fails("provision", &json!(["https://example.org", "valid"]));
    home.fails("attest", &json!([local]));
    home.fails("open", &json!([local, null]));
    home.fails(
        "seal",
        &json!([local, send["recipient"], uuid(), send["content"]]),
    );
    for (op, req, field, fields) in [
        (
            "open",
            open,
            "slot",
            &[
                "backend_origin",
                "instance_id",
                "seal_key",
                "sign_key",
                "key_id",
                "sealed_slot",
            ][..],
        ),
        (
            "seal",
            send,
            "recipient",
            &["instance_id", "seal_key", "sign_key", "key_id"][..],
        ),
    ] {
        let nested = &req[field];
        for name in fields {
            let raw = req
                .to_string()
                .replace(&nested.to_string(), &duplicate(nested, name));
            failure(home.invoke(op, raw.as_bytes()));
            let mut missing = req.clone();
            missing[field].as_object_mut().unwrap().remove(*name);
            home.fails(op, &missing);
            // A different syntactically valid recipient ID is legal.
            for wrong in [json!(false), json!(format!("{CANARY}."))] {
                let mut bad = req.clone();
                bad[field][*name] = wrong;
                home.fails(op, &bad);
            }
        }
        let mut extra = req.clone();
        extra[field][CANARY] = json!(true);
        home.fails(op, &extra);
        let mut array = req.clone();
        array[field] = Value::Array(fields.iter().map(|f| nested[*f].clone()).collect());
        home.fails(op, &array);
    }
    // Bad UTF-8 and broken JSON syntax invalidate the whole document, even
    // when the offending bytes are nested under an otherwise usable letter.
    let mut bad_utf8 = open_raw(local, "\"!\"").into_bytes();
    let offset = bad_utf8.iter().position(|b| *b == b'!').unwrap();
    bad_utf8[offset] = 0xff;
    failure(home.invoke("open", &bad_utf8));
    failure(home.invoke("open", open_raw(local, "{\"sealed\":}").as_bytes()));
}

#[test]
fn seal_rejects_invalid_recipient_uuid_and_content_without_echo() {
    let home = Sandbox::fixture("recipient");
    let local = slot("recipient");
    let base = seal_request(local, slot("sender"), CANARY.as_bytes());
    home.fails("seal", &seal_request(local, local, b"x"));
    for field in ["letter_id", "content"] {
        let cases = &vectors()["validators"][if field == "letter_id" {
            "letter_id"
        } else {
            "base64url"
        }]["invalid"];
        for val in cases.as_array().unwrap().iter().chain([
            &Value::Null,
            &json!(123),
            &json!(""),
            &json!(CANARY),
        ]) {
            let mut req = base.clone();
            req[field] = val.clone();
            home.fails("seal", &req);
        }
    }
    for x in vectors()["negative"]["x25519"].as_array().unwrap() {
        let mut req = base.clone();
        req["recipient"]["seal_key"] = x["value"].clone();
        req["recipient"]["key_id"] = x["K"].clone();
        home.fails("seal", &req);
    }
    let mut bad = base.clone();
    bad["recipient"]["key_id"] = local["key_id"].clone();
    home.fails("seal", &bad);
    for a in vectors()["negative"]["ed25519_points"]
        .as_object()
        .unwrap()
        .values()
    {
        use sha2::{Digest, Sha256};
        let mut req = base.clone();
        // Keep the fingerprint consistent to test the signing key itself.
        let mut hash = Sha256::new();
        hash.update(b"avibe-mail:key:v1\0");
        hash.update(key(&req["recipient"]["seal_key"]));
        hash.update(key(a));
        req["recipient"]["sign_key"] = a.clone();
        req["recipient"]["key_id"] = json!(B64.encode(hash.finalize()));
        home.fails("seal", &req);
    }
}

#[test]
fn inclusive_pipe_caps_from_transport_contract() {
    let home = Sandbox::fixture("recipient");
    let s = slot("recipient");
    for row in vectors()["transport"]["caps"].as_array().unwrap() {
        let op = text(&row["operation"]);
        let max = cap(op);
        assert_eq!(row["bytes"], max);
        let req = match op {
            "provision" => binding("new"),
            "attest" => json!({"slot":s}),
            "seal" => seal_request(s, slot("sender"), b"ab"),
            "open" => open_request(s, &letter(&vectors()["letters"][0]["sealed"])),
            _ => unreachable!(),
        };
        for len in row["cases"].as_array().unwrap() {
            let len = len.as_u64().unwrap() as usize;
            let mut input = serde_json::to_vec(&req).unwrap();
            input.resize(len, b' ');
            if len > max {
                failure(home.invoke(op, &input));
            } else {
                let result = home.ok_bytes(op, &input);
                let v: Value = serde_json::from_slice(&result).unwrap();
                let field = match op {
                    "provision" => "sealed_slot",
                    "attest" => "proof",
                    "seal" => "sealed",
                    _ => "content",
                };
                assert!(v[field].is_string());
            }
        }
    }
    for n in vectors()["transport"]["sealed_chars"].as_array().unwrap() {
        home.rejected(&letter(&json!("A".repeat(n.as_u64().unwrap() as usize))).to_string());
    }
}

#[test]
fn largest_instance_content_roundtrips() {
    let from = Sandbox::fixture("sender");
    let to = Sandbox::fixture("recipient");
    for n in [0, 1, 49_151, 49_152, 49_153] {
        let content: Vec<u8> = (0..n).map(|i| i as u8).collect();
        let req = seal_request(slot("sender"), slot("recipient"), &content);
        if n == 0 || n > 49_152 {
            from.fails("seal", &req);
            continue;
        }
        let output = from.ok("seal", &req);
        if n == 49_152 {
            assert_eq!(bytes(&output["sealed"]).len(), 65_584);
        }
        let result = to.ok(
            "open",
            &open_request(slot("recipient"), &letter(&output["sealed"])),
        );
        assert_eq!(result["kind"], 1);
        assert!(result["content"] == req["content"]);
    }
}

// Recreate the shared sizes fixtures in test code only. The real CLI cannot
// sign as a gateway, nor does it have a deterministic encapsulation option.
fn gateway_wire(row: &Value, content: &[u8]) -> Value {
    use ed25519_dalek::{Signer, SigningKey};
    use hpke::{
        aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256 as Kem, Deserializable,
        Kem as KemTrait, OpModeS, Serializable,
    };
    use sha2::{Digest, Sha256};
    struct FixtureRng(Option<[u8; 32]>);
    impl hpke::rand_core::CryptoRng for FixtureRng {}
    impl hpke::rand_core::RngCore for FixtureRng {
        fn next_u32(&mut self) -> u32 {
            unreachable!()
        }
        fn next_u64(&mut self) -> u64 {
            unreachable!()
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.copy_from_slice(&self.0.take().unwrap());
        }
    }
    let v = vectors();
    let g = &v["gateway"];
    let sample = &v["letters"][1];
    let sk = SigningKey::from_bytes(&key(&g["a"]));
    let mut msg = bytes(&sample["signed"]);
    msg.truncate(msg.len() - 32);
    msg.extend_from_slice(&Sha256::digest(content));
    let mut frame = bytes(&sample["frame"]);
    frame.truncate(frame.len() - 64 - bytes(&sample["content"]).len() - 4);
    frame.extend_from_slice(&(content.len() as u32).to_be_bytes());
    frame.extend_from_slice(content);
    frame.extend_from_slice(&sk.sign(&msg).to_bytes());
    assert_eq!(hex::encode(Sha256::digest(&frame)), row["frame_sha256_hex"]);
    frame.resize(row["f"].as_u64().unwrap() as usize, 0);
    let pk = <Kem as KemTrait>::PublicKey::from_bytes(&key(&v["recipient"]["X"])).unwrap();
    let (enc, ct) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem, _>(
        &OpModeS::Base,
        &pk,
        &bytes(&sample["info"]),
        &frame,
        &bytes(&sample["aad"]),
        &mut FixtureRng(Some(key(&row["ikm"]))),
    )
    .unwrap();
    let wire = [enc.to_bytes().as_slice(), &ct].concat();
    assert_eq!(wire.len(), 1_114_160);
    assert_eq!(hex::encode(Sha256::digest(&wire)), row["sealed_sha256_hex"]);
    json!(B64.encode(wire))
}

#[test]
fn largest_gateway_letter_opens_and_over_limit_is_rejected() {
    let home = Sandbox::fixture("recipient");
    for n in [1_048_575, 1_048_576, 1_048_577] {
        let row = vectors()["sizes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["kind"] == 2 && v["content_bytes"] == n)
            .unwrap();
        let content: Vec<u8> = (0..n).map(|i| i as u8).collect();
        let wire = gateway_wire(row, &content);
        assert_eq!(text(&wire).len(), 1_485_547);
        let req = open_request(slot("recipient"), &letter(&wire));
        let output = home.ok_bytes("open", req.to_string().as_bytes());
        if n > mail::GATEWAY_MAX {
            assert_eq!(output, REJECTED);
        } else {
            let mut expected = vectors()["letters"][1]["open"].clone();
            expected["content"] = json!(B64.encode(content));
            check_opened(&output, &expected);
        }
    }
}

#[cfg(unix)]
#[test]
fn agent_has_no_mail_rpc() {
    use std::{io::Read, os::unix::net::UnixStream};
    struct Agent(Child);
    impl Drop for Agent {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let home = Sandbox::empty();
    let socket = home.0.path().join("run/a");
    let mut agent = Agent(
        home.command("file")
            .args(["agent", "--socket"])
            .arg(&socket)
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut stream = loop {
        if let Ok(s) = UnixStream::connect(&socket) {
            break s;
        }
        assert!(agent.0.try_wait().unwrap().is_none());
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut frames = Vec::new();
    let sealed_letter = &vectors()["letters"][0]["sealed"];
    assert!(sealed_letter.is_string());
    let realistic = [
        ("provision", binding(CANARY)),
        ("attest", json!({"slot":slot("sender")})),
        (
            "seal",
            seal_request(slot("sender"), slot("recipient"), b"agent-must-reject"),
        ),
        (
            "open",
            open_request(slot("recipient"), &letter(sealed_letter)),
        ),
    ];
    for (op, payload) in realistic {
        for tag in [format!("mail.{op}"), format!("mail_{op}")] {
            let mut flat = payload.clone();
            flat.as_object_mut()
                .unwrap()
                .insert("type".to_string(), json!(tag));
            frames.push(flat);
            frames.push(json!({"type":tag,"request":payload}));
        }
        frames.push(json!({"type":"mail","verb":op,"request":payload}));
    }
    for frame in frames {
        let request = serde_json::to_vec(&frame).unwrap();
        stream
            .write_all(&(request.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&request).unwrap();
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix).unwrap();
        let n = u32::from_be_bytes(prefix) as usize;
        assert!(n < 4096);
        let mut response = vec![0; n];
        stream.read_exact(&mut response).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&response).unwrap(),
            json!({"ok":false,"error":"agent frame JSON is invalid"}),
            "agent unexpectedly accepted {frame}"
        );
    }
    assert!(!home.master_path().exists());
}
