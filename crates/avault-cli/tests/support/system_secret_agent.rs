use super::*;

// RAII also stops the resident process on an assertion failure.
struct Child(std::process::Child);
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn system_secret_socket_mixed_batch_and_delivery_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("agent.sock");
    let home = tmp.path().join("vault");
    let _agent = Child(
        spawn_agent_command(&socket, 60)
            .env("AVAULT_HOME", &home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stream = connect_agent(&socket);
    let key = "sys.im.example.default.bot_token";
    let encoded = base64::engine::general_purpose::STANDARD.encode(b"\0fake-credential\xff");
    let empty = agent_request(&mut stream, json!({"type":"system.unseal","items":[]}));
    assert_eq!(empty, json!({"ok":true,"result":{"items":[]}}));
    let missing = agent_request(
        &mut stream,
        json!({"type":"system.unseal","items":[{"key":key,"envelope":{}}]}),
    );
    assert_eq!(missing["ok"], false);
    assert!(!home.join("machine.key").exists());
    let sealed = agent_request(
        &mut stream,
        json!({"type":"system.seal","key":key,"plaintext_b64":encoded}),
    );
    assert_eq!(sealed["ok"], true, "{sealed}");
    assert_eq!(sealed["result"]["key"], key);
    let env = &sealed["result"]["envelope"];
    let mut wrong_domain = env.clone();
    wrong_domain["domain"] = json!("user");
    let mut corrupt = env.clone();
    corrupt["wrap_meta"] = json!("do-not-echo");
    let ok = json!({"key":key,"envelope":env});
    let reply = agent_request(
        &mut stream,
        json!({"type":"system.unseal","items":[ok,{"key":key,"envelope":corrupt},{"key":"sys.im.example.other.bot_token","envelope":env},{"key":key,"envelope":wrong_domain},{"key":"../../do-not-echo","envelope":env},{"key":key,"envelope":17},null,ok]}),
    );
    assert_eq!(reply["ok"], true);
    let items = reply["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 8);
    assert_eq!(
        items[0],
        json!({"key":key,"plaintext_b64":encoded,"ok":true})
    );
    assert_eq!(items[0], items[7]);
    for (i, code) in [
        "corrupt_envelope",
        "key_mismatch",
        "invalid_domain",
        "invalid_key",
        "corrupt_envelope",
        "invalid_key",
    ]
    .into_iter()
    .enumerate()
    {
        let item = &items[i + 1];
        assert_eq!(item["ok"], false);
        assert_eq!(item["code"], code);
        assert!(item.get("plaintext_b64").is_none());
        let error = item.to_string();
        assert!(!error.contains("do-not-echo") && !error.contains(&encoded));
    }
    let bad = agent_request(
        &mut stream,
        json!({"type":"system.unseal","items":vec![json!(null);129]}),
    );
    assert_eq!(bad["ok"], false);
    for bad_input in [json!("do-not-echo"), json!({"do-not-echo":true}), json!("")] {
        let bad = agent_request(
            &mut stream,
            json!({"type":"system.seal","key":key,"plaintext_b64":bad_input}),
        );
        assert_eq!(bad["ok"], false);
        assert!(!bad.to_string().contains("do-not-echo"));
    }
    // A live grant and valid user key make success possible if a reader strips the marker.
    let pubkey = agent_request(&mut stream, json!({"type":"pubkey"}));
    let grant = grant_protected_dek(
        &mut stream,
        pubkey["result"]["public_key"].as_str().unwrap(),
        "g",
        "unused",
        &[11; 32],
        b"system-grant-0001",
    );
    assert_eq!(grant["ok"], true);
    let mut user = seal_secret(&home, key, b"user-fixture");
    user["domain"] = json!("system");
    let path = tmp.path().join("never-written");
    for record in [env, &user] {
        let denied = agent_request(
            &mut stream,
            json!({"type":"deliver.inject","grant_id":"g","path":path,"secrets":[{"name":key,"key":"OUT","envelope":record}]}),
        );
        assert_eq!(denied["ok"], false);
        assert!(!path.exists());
    }
    // Oversized length prefix is rejected before allocating/reading the payload.
    stream
        .write_all(&(2 * 1024 * 1024 + 1_u32).to_be_bytes())
        .unwrap();
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).unwrap();
    let size = u32::from_be_bytes(prefix);
    assert!(size < 1024);
    let mut err = vec![0; size as usize];
    stream.read_exact(&mut err).unwrap();
    let err: serde_json::Value = serde_json::from_slice(&err).unwrap();
    assert_eq!(err["ok"], false);
}
