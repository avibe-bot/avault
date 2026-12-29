use super::*;

fn data() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| serde_json::from_slice(PIECES).unwrap())
}
fn row(name: &str) -> &'static Value {
    list(&data()["pieces"])
        .iter()
        .find(|v| v["name"] == name)
        .unwrap()
}
fn coordinates(v: &Value) -> Piece {
    Piece {
        letter_id: text(&v["letter_id"]).into(),
        file_sha256: key(&v["file_sha256"]),
        piece_index: number(&v["piece_index"]) as u32,
        piece_count: number(&v["piece_count"]) as u32,
        file_len: v["file_len"].as_u64().unwrap(),
    }
}
fn receive(p: Piece, buf: Zeroizing<Vec<u8>>) -> Option<OpenedPiece> {
    let (m, r) = fixture("recipient");
    open_piece(&m, &r, || Some((p, buf))).unwrap()
}
fn rng(v: &Value) -> Entropy {
    Entropy(Zeroizing::new(key(&v["ikm"])), 0)
}
fn pattern(buf: &mut [u8]) -> Result<usize, MailError> {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = i as u8;
    }
    Ok(buf.len())
}

#[test]
fn known_answers_both_kinds_and_in_place_round_trip() {
    let (_, r) = fixture("recipient");
    let (master, sender) = fixture("sender");
    let gw = &data()["gateway"];
    let x = key(&gw["X_gw"]);
    assert_eq!(
        PublicKey::from(&StaticSecret::from(key(&gw["x_gw"]))).to_bytes(),
        x
    );
    assert_eq!(PIECE_SEALED_MAX, 16_842_800);
    let mut whole = Sha256::new();
    for v in list(&data()["pieces"]) {
        let p = coordinates(&v["piece"]);
        let mut s = sender.clone();
        // Rewrap the synthetic pair under each boundary case's different ID.
        s.identity.instance_id = text(&v["sender_id"]).into();
        let b = binding(&s.backend_origin, &s.identity.instance_id).unwrap();
        let mut pair = Zeroizing::new([0; 64]);
        pair[..32].copy_from_slice(&key(&vectors()["sender"]["x"]));
        pair[32..].copy_from_slice(&key(&data()["sender"]["a"]));
        s.sealed_slot = wrap(&master, &b, &s.identity, &mut pair, &[7; 12]).unwrap();
        let dest = match number(&v["kind"]) {
            3 => PieceRecipient::Peer(r.identity.clone()),
            4 => PieceRecipient::Gateway {
                seal_key: x,
                key_id: key(&gw["K_gw"]),
            },
            _ => unreachable!(),
        };
        let mut ptr = 0;
        let wire = piece::seal_with_entropy(
            &master,
            &s,
            &dest,
            &p,
            |body| {
                ptr = body.as_ptr() as usize;
                assert_eq!(body.len(), number(&v["piece_len"]));
                pattern(body)
            },
            rng(v),
        )
        .unwrap();
        assert_eq!(wire.len(), number(&v["sealed_bytes"]));
        assert_eq!(wire.len(), 48 + number(&v["f"]));
        assert_eq!(&wire[..32], bytes(&v["enc"]));
        assert_eq!(hash(&[&wire]), key(&v["sealed_sha256"]), "{}", v["name"]);
        if let Some(full) = v.get("sealed") {
            assert!(wire.as_slice() == bytes(full));
        }
        if v["kind"] == 4 {
            assert!(receive(p, wire).is_none());
            continue;
        }
        let opened = receive(p.clone(), wire).unwrap();
        assert_eq!(opened.sender.instance_id, s.identity.instance_id);
        assert_eq!(opened.sender.key_id, s.identity.key_id);
        let content = opened.content();
        assert_eq!(content.as_ptr() as usize, ptr);
        assert_eq!(hash(&[content]), key(&v["piece_sha256"]));
        assert!(content.iter().enumerate().all(|(i, b)| *b == i as u8));
        if p.piece_count == 2 {
            whole.update(content);
            assert_eq!(p.file_sha256, key(&row("first")["piece"]["file_sha256"]));
        }
    }
    assert_eq!(
        whole.finalize().as_slice(),
        key(&row("last")["piece"]["file_sha256"])
    );
}

#[test]
fn authenticated_inner_and_outer_rejections() {
    let neg = &data()["negative"];
    let (_, r) = fixture("recipient");
    let pk = HpkePublic::from_bytes(&r.identity.seal_key).unwrap();
    for v in list(&neg["inner"]) {
        let mut frame = bytes(&v["frame"]);
        frame.resize(number(&v["f"]), 0);
        if let Some(last) = v.get("pad_last") {
            *frame.last_mut().unwrap() = number(last) as u8;
        }
        let (enc, ct) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem, _>(
            &OpModeS::Base,
            &pk,
            &bytes(&data()["info"]),
            &frame,
            &bytes(&v["aad"]),
            &mut rng(v),
        )
        .unwrap();
        let mut wire = enc.to_bytes().to_vec();
        wire.extend_from_slice(&ct);
        assert_eq!(hash(&[&wire]), key(&v["sealed_sha256"]));
        assert!(
            receive(coordinates(&v["piece"]), Zeroizing::new(wire)).is_none(),
            "{}",
            v["name"]
        );
    }
    for v in list(&neg["outer"]) {
        let src = row(v["source"].as_str().unwrap_or("small"));
        let mut expected = src["piece"].clone();
        if let Some(change) = v["replace"].as_object() {
            for (k, val) in change {
                expected[k] = val.clone();
            }
        }
        let mut wire = match v.get("letter_index") {
            Some(i) => bytes(&vectors()["letters"][number(i)]["sealed"]),
            None => bytes(&src["sealed"]),
        };
        if let Some(trim) = v.get("trim") {
            wire.truncate(wire.len() - number(trim));
        }
        match text(&v["operation"]) {
            "open" => reject(wire),
            "open-piece" => assert!(
                receive(coordinates(&expected), Zeroizing::new(wire)).is_none(),
                "{}",
                v["name"]
            ),
            _ => unreachable!(),
        }
    }
}

#[test]
fn lengths_digests_and_freshness() {
    let (master, s) = fixture("sender");
    let dest = PieceRecipient::Peer(fixture("recipient").1.identity);
    let p = coordinates(&row("small")["piece"]);
    let seal = |p: &Piece| seal_piece(&master, &s, &dest, p, pattern);
    let a = seal(&p).unwrap();
    let b = seal(&p).unwrap();
    assert_ne!(&a[..32], &b[..32]);
    for i in [0, 32, a.len() - 1] {
        let mut bad = a.clone();
        bad[i] ^= 1;
        assert!(receive(p.clone(), bad).is_none());
    }
    for (len, count, index, n) in [
        (0, 1, 0, Some(0)),
        (16_777_216, 1, 0, Some(PIECE_CHUNK_SIZE)),
        (33_554_432, 2, 1, Some(PIECE_CHUNK_SIZE)),
        (
            2_000_000_000,
            120,
            119,
            Some(2_000_000_000 - 119 * PIECE_CHUNK_SIZE),
        ),
        (2_000_000_001, 120, 119, None),
        (u64::MAX, u32::MAX, u32::MAX, None),
        (0, 0, 0, None),
        (0, 1, 1, None),
        (1, 2, 0, None),
        (16_777_217, 1, 0, None),
        (16_777_217, 2, 2, None),
    ] {
        let test = Piece {
            file_len: len,
            piece_count: count,
            piece_index: index,
            ..p.clone()
        };
        assert_eq!(test.expected_len(), n);
        if n.is_none() {
            assert!(seal(&test).is_err());
            assert!(receive(test, a.clone()).is_none());
        }
    }
    for name in ["empty", "small"] {
        let mut wrong = coordinates(&row(name)["piece"]);
        wrong.file_sha256[0] ^= 1;
        assert!(seal(&wrong).is_err());
    }
    let last = coordinates(&row("last")["piece"]);
    for supplied in [0, 16, 18, usize::MAX] {
        assert!(seal_piece(&master, &s, &dest, &last, |_| Ok(supplied)).is_err());
    }
}

#[test]
fn invalid_destinations_and_encapsulations() {
    let (m, s) = fixture("sender");
    let p = coordinates(&row("small")["piece"]);
    let fails = |dest| assert!(seal_piece(&m, &s, &dest, &p, pattern).is_err());
    fails(PieceRecipient::Peer(s.identity.clone()));
    fails(PieceRecipient::Gateway {
        seal_key: key(&data()["gateway"]["X_gw"]),
        key_id: [0; 32],
    });
    for case in list(&vectors()["negative"]["x25519"]) {
        let x = key(&case["value"]);
        fails(PieceRecipient::Gateway {
            seal_key: x,
            key_id: hash(&[b"avibe-mail:gateway-seal-key:v1\0", &x]),
        });
        let mut wire = Zeroizing::new(bytes(&row("small")["sealed"]));
        wire[..32].copy_from_slice(&x);
        assert!(receive(p.clone(), wire).is_none());
    }
}
