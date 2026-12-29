use super::*;
use sha2::{Digest, Sha256};

fn frame(header: &[u8], body: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + header.len() + body.len());
    buf.extend_from_slice(&(header.len() as u32).to_be_bytes());
    buf.extend_from_slice(header);
    buf.extend_from_slice(body);
    buf
}
fn request(header: &Value, body: &[u8]) -> Vec<u8> {
    frame(header.to_string().as_bytes(), body)
}
fn piece(body: &[u8]) -> Value {
    json!({"letter_id":uuid(),"file_sha256":B64.encode(Sha256::digest(body)),"piece_index":0,"piece_count":1,"file_len":body.len()})
}
fn seal(body: &[u8]) -> Value {
    let mut h = piece(body);
    h["slot"] = slot("sender").clone();
    h["kind"] = json!(3);
    h["recipient"] = recipient(slot("recipient"));
    h
}
fn open(p: &Value) -> Value {
    json!({"slot":slot("recipient"),"piece":p})
}
fn completed(home: &Sandbox, verb: &str, input: &[u8]) -> Vec<u8> {
    let out = home.invoke(verb, input);
    assert!(out.status.success() && out.stderr.is_empty());
    out.stdout
}
fn sealed(home: &Sandbox, header: &Value, body: &[u8]) -> Vec<u8> {
    let mut out = completed(home, "seal-piece", &request(header, body));
    let prefix = frame(br#"{"status":"sealed"}"#, &[]);
    assert!(out.starts_with(&prefix));
    out.drain(..prefix.len());
    out
}
fn rejected(home: &Sandbox, input: &[u8]) {
    assert!(completed(home, "open-piece", input) == frame(REJECTED, &[]));
}

#[test]
fn binary_round_trips_empty_small_and_full_chunk() {
    let sender = Sandbox::fixture("sender");
    let receiver = Sandbox::fixture("recipient");
    let s = slot("sender");
    let header = format!(
        r#"{{"status":"opened","kind":3,"sender_id":{},"sender_seal_key":{},"sender_sign_key":{},"sender_key_id":{}}}"#,
        s["instance_id"], s["seal_key"], s["sign_key"], s["key_id"]
    );
    for (n, len) in [
        (0, 65_584),
        (256, 65_584),
        (mail::PIECE_CHUNK_SIZE, 16_842_800),
    ] {
        let body: Vec<u8> = (0..n).map(|i| i as u8).collect();
        let wire = sealed(&sender, &seal(&body), &body);
        assert_eq!(wire.len(), len);
        let out = completed(
            &receiver,
            "open-piece",
            &request(&open(&piece(&body)), &wire),
        );
        assert!(out == frame(header.as_bytes(), &body));
    }
}

#[test]
fn gateway_is_seal_only_and_destinations_are_closed() {
    let home = Sandbox::fixture("sender");
    let body = b"\x00\xff";
    let data: Value = serde_json::from_slice(include_bytes!(
        "../../../../tests/vectors/mail_piece_v1.json"
    ))
    .unwrap();
    let g = &data["gateway"];
    let peer = seal(body);
    let mut gateway = peer.clone();
    gateway["kind"] = json!(4);
    gateway.as_object_mut().unwrap().remove("recipient");
    gateway["gateway"] = json!({"seal_key":g["X_gw"],"key_id":g["K_gw"]});
    let wire = sealed(&home, &gateway, body);
    assert_eq!(wire.len(), 65_584);
    rejected(
        &Sandbox::fixture("recipient"),
        &request(&open(&piece(body)), &wire),
    );
    for (header, other, own) in [
        (&peer, "gateway", "recipient"),
        (&gateway, "recipient", "gateway"),
    ] {
        for forbidden in [
            Value::Null,
            peer["recipient"].clone(),
            gateway["gateway"].clone(),
        ] {
            let mut bad = header.clone();
            bad[other] = forbidden;
            failure(home.invoke("seal-piece", &request(&bad, body)));
        }
        for field in header.as_object().unwrap().keys() {
            let mut missing = header.clone();
            missing.as_object_mut().unwrap().remove(field);
            failure(home.invoke("seal-piece", &request(&missing, body)));
            failure(home.invoke(
                "seal-piece",
                &frame(duplicate(header, field).as_bytes(), body),
            ));
        }
        for field in ["path", "extra"] {
            let mut bad = header.clone();
            bad[own][field] = json!(CANARY);
            failure(home.invoke("seal-piece", &request(&bad, body)));
        }
        for (field, bad_value) in [
            ("kind", json!(1)),
            ("file_sha256", json!("AAAA=")),
            ("piece_count", json!(0)),
            ("letter_id", json!("bad")),
            ("path", json!(CANARY)),
        ] {
            let mut bad = header.clone();
            bad[field] = bad_value;
            failure(home.invoke("seal-piece", &request(&bad, body)));
        }
    }
}

#[test]
fn bad_outer_headers_fail_but_untrusted_pieces_are_opaque_after_slot_auth() {
    let home = Sandbox::fixture("recipient");
    for op in ["seal-piece", "open-piece"] {
        for malformed in [
            vec![],
            vec![0; 3],
            vec![0; 4],
            vec![0, 0, 0, 1, 0],
            vec![0, 0, 0, 2, b'{'],
            vec![255; 4],
            frame(&[b' '; 4097], &[]),
            frame(b"[]", &[]),
            frame(b"{}{}", &[]),
            frame(b"\xff\xff", &[]),
        ] {
            failure(home.invoke(op, &malformed));
        }
    }
    let p = piece(b"");
    let req = open(&p);
    let mut exact = req.to_string().into_bytes();
    exact.resize(4096, b' ');
    rejected(&home, &frame(&exact, &[]));
    exact.push(b' ');
    failure(home.invoke("open-piece", &frame(&exact, &[])));
    for bad in [
        format!("{req}{{}}"),
        duplicate(&req, "slot"),
        duplicate(&req, "piece"),
        json!({"slot":slot("recipient")}).to_string(),
    ] {
        failure(home.invoke("open-piece", &frame(bad.as_bytes(), &[])));
    }
    let wire = sealed(&Sandbox::fixture("sender"), &seal(&[]), &[]);
    let mut cases = vec![
        "null".to_string(),
        "[]".into(),
        "false".into(),
        "{}".into(),
        duplicate(&p, "file_len"),
    ];
    for (field, value) in [
        ("piece_index", json!(-1)),
        ("piece_count", json!(4294967296u64)),
        ("file_len", json!(1.5)),
        (
            "file_sha256",
            json!(format!("{}=", text(&p["file_sha256"]))),
        ),
        ("letter_id", json!(CANARY)),
        ("path", json!(CANARY)),
    ] {
        let mut bad = p.clone();
        bad[field] = value;
        cases.push(bad.to_string());
    }
    for raw in cases {
        let input = |s: &Value| frame(format!(r#"{{"piece":{raw},"slot":{s}}}"#).as_bytes(), &wire);
        rejected(&home, &input(slot("recipient")));
        failure(home.invoke("open-piece", &input(&corrupt_slot())));
    }
    let empty = Sandbox::empty();
    failure(empty.invoke("open-piece", &request(&req, &wire)));
    failure(empty.invoke("seal-piece", &request(&seal(&[]), &[])));
    assert!(!empty.master_path().exists());
}

#[test]
fn short_tampered_extra_and_over_cap_bodies() {
    let sender = Sandbox::fixture("sender");
    let receiver = Sandbox::fixture("recipient");
    let h = seal(b"x");
    for body in [b"".as_slice(), b"y", b"xy"] {
        failure(sender.invoke("seal-piece", &request(&h, body)));
    }
    let mut full = h.clone();
    full["file_len"] = json!(mail::PIECE_CHUNK_SIZE);
    failure(sender.invoke(
        "seal-piece",
        &request(&full, &vec![0; mail::PIECE_CHUNK_SIZE + 1]),
    ));
    let mut wire = sealed(&sender, &h, b"x");
    let open = open(&piece(b"x"));
    rejected(&receiver, &request(&open, &wire[1..]));
    wire[64] ^= 1;
    rejected(&receiver, &request(&open, &wire));
    wire[64] ^= 1;
    wire.push(0);
    rejected(&receiver, &request(&open, &wire));
    wire.resize(mail::PIECE_SEALED_MAX + 1, 0);
    rejected(&receiver, &request(&open, &wire));
}
