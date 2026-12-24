//! End-to-end CLI integration tests for `avault rebox`.

use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use avault_core::{
    generate_blind_box_keypair, BlindBox, BlindBoxContext, KEY_BYTES, WRAP_META_VERSION,
    WRAP_SCHEME,
};
use base64::Engine;
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Command, Output, Stdio},
};

#[path = "support/stdin.rs"]
mod stdin_support;

fn run(home: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_avault"))
        .args(["--store", "file"])
        .args(args)
        .env("AVAULT_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    stdin_support::write_stdin_allowing_early_exit(&mut child, input);
    child.wait_with_output().unwrap()
}

fn seal(home: &Path, name: &str, value: &[u8]) -> Value {
    let out = run(home, &["seal", "--name", name], value);
    assert!(
        out.status.success(),
        "seal failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn rebox_cli_round_trip_and_never_creates_master_key_or_emits_plaintext() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_home = tmp.path().join("empty-vault");
    let viewer = generate_blind_box_keypair();
    let viewer_pk: [u8; KEY_BYTES] = viewer.public_key_bytes().try_into().unwrap();

    // Missing master key must fail (exit 70) and never create a master key on read.
    let home = tmp.path().join("vault");
    let env_user = seal(&home, "PHONE_PROXY.username", b"demo-proxy-user");
    let env_pass = seal(&home, "PHONE_PROXY.password", b"s3cr3t-proxy-pass-99!");

    let missing_req = serde_json::to_vec(&json!({
        "request_id": "vop_missing_store",
        "recipient_public_key": viewer.public_key_b64(),
        "items": [{ "name": "PHONE_PROXY.password", "envelope": env_pass }],
    }))
    .unwrap();
    let missing_out = run(&empty_home, &["rebox"], &missing_req);
    assert_eq!(missing_out.status.code(), Some(70));
    assert!(!empty_home.join("machine.key").exists());

    // Happy path: multi-field rebox returns only ciphertext boxes that only the viewer can open.
    let req = serde_json::to_vec(&json!({
        "request_id": "vop_cli_rebox_1",
        "recipient_public_key": viewer.public_key_b64(),
        "items": [
            { "name": "PHONE_PROXY.username", "envelope": env_user },
            { "name": "PHONE_PROXY.password", "envelope": env_pass },
        ],
    }))
    .unwrap();
    let out = run(&home, &["rebox"], &req);
    assert!(
        out.status.success(),
        "rebox failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout_str.contains("demo-proxy-user"));
    assert!(!stdout_str.contains("s3cr3t-proxy-pass-99!"));

    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    let items = parsed["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);

    let box_user: BlindBox = serde_json::from_value(items[0]["blind_box"].clone()).unwrap();
    let box_pass: BlindBox = serde_json::from_value(items[1]["blind_box"].clone()).unwrap();
    let ctx_user =
        BlindBoxContext::standard_reveal("vop_cli_rebox_1", "PHONE_PROXY.username", &viewer_pk);
    let ctx_pass =
        BlindBoxContext::standard_reveal("vop_cli_rebox_1", "PHONE_PROXY.password", &viewer_pk);
    assert_eq!(
        viewer.open(&box_user, &ctx_user).unwrap().as_slice(),
        b"demo-proxy-user"
    );
    assert_eq!(
        viewer.open(&box_pass, &ctx_pass).unwrap().as_slice(),
        b"s3cr3t-proxy-pass-99!"
    );

    // Extra CLI args rejected (exit 70).
    let extra_arg = run(&home, &["rebox", "--unexpected"], &req);
    assert_eq!(extra_arg.status.code(), Some(70));

    // Low-order X25519 recipient public key rejected (exit 70).
    let bad_pk_req = serde_json::to_vec(&json!({
        "request_id": "vop_cli_bad_pk",
        "recipient_public_key": base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
        "items": [{ "name": "PHONE_PROXY.password", "envelope": env_pass }],
    }))
    .unwrap();
    let bad_pk_out = run(&home, &["rebox"], &bad_pk_req);
    assert_eq!(bad_pk_out.status.code(), Some(70));

    // System-credential envelope rejected (exit 70).
    let sys_out = run(
        &home,
        &["system", "seal", "--key", "sys.im.slack.default.token"],
        b"bot-token",
    );
    assert!(sys_out.status.success());
    let sys_env: Value = serde_json::from_slice(&sys_out.stdout).unwrap();
    let sys_req = serde_json::to_vec(&json!({
        "request_id": "vop_cli_sys",
        "recipient_public_key": viewer.public_key_b64(),
        "items": [{ "name": "sys.im.slack.default.token", "envelope": sys_env }],
    }))
    .unwrap();
    let sys_rebox = run(&home, &["rebox"], &sys_req);
    assert_eq!(sys_rebox.status.code(), Some(70));
    assert!(sys_rebox.stdout.is_empty());

    // P0 empty-AAD envelope after a valid item must fail atomically with empty stdout.
    let master_raw = fs::read(home.join("machine.key")).unwrap();
    let master_key: [u8; KEY_BYTES] = master_raw.try_into().unwrap();
    let dek = [0x77u8; KEY_BYTES];
    let dek_nonce = [0x11u8; 12];
    let val_nonce = [0x22u8; 12];
    let wrapped_dek = Aes256Gcm::new((&master_key).into())
        .encrypt(Nonce::from_slice(&dek_nonce), dek.as_slice())
        .unwrap();
    let p0_ciphertext = Aes256Gcm::new((&dek).into())
        .encrypt(
            Nonce::from_slice(&val_nonce),
            b"p0-unauthenticated-value".as_slice(),
        )
        .unwrap();
    let p0_wrap_meta = serde_json::to_string(&json!({
        "v": WRAP_META_VERSION,
        "scheme": WRAP_SCHEME,
        "wrapped_dek": base64::engine::general_purpose::STANDARD.encode(&wrapped_dek),
        "dek_nonce": base64::engine::general_purpose::STANDARD.encode(dek_nonce),
    }))
    .unwrap();
    let p0_env = json!({
        "ciphertext": base64::engine::general_purpose::STANDARD.encode(&p0_ciphertext),
        "nonce": base64::engine::general_purpose::STANDARD.encode(val_nonce),
        "wrap_meta": p0_wrap_meta,
    });
    let p0_batch_req = serde_json::to_vec(&json!({
        "request_id": "vop_cli_p0_batch",
        "recipient_public_key": viewer.public_key_b64(),
        "items": [
            { "name": "PHONE_PROXY.username", "envelope": env_user },
            { "name": "WRONG_OR_P0_NAME", "envelope": p0_env },
        ],
    }))
    .unwrap();
    let p0_batch_out = run(&home, &["rebox"], &p0_batch_req);
    assert_eq!(p0_batch_out.status.code(), Some(70));
    assert!(p0_batch_out.stdout.is_empty());

    // Conflicting envelope domain and Protected wrap_meta rejected with empty stdout.
    let mut conflicting_env = env_pass.clone();
    conflicting_env["domain"] = json!("system");
    let conflicting_req = serde_json::to_vec(&json!({
        "request_id": "vop_cli_conflicting_domain",
        "recipient_public_key": viewer.public_key_b64(),
        "items": [{ "name": "PHONE_PROXY.password", "envelope": conflicting_env }],
    }))
    .unwrap();
    let conflicting_out = run(&home, &["rebox"], &conflicting_req);
    assert_eq!(conflicting_out.status.code(), Some(70));
    assert!(conflicting_out.stdout.is_empty());

    // Malformed JSON containing a sentinel value must NOT echo the sentinel on stdout or stderr.
    let sentinel = "SENTINEL_NEVER_ECHO_98765";
    let bad_outer_req = serde_json::to_vec(&json!({
        "request_id": "vop_cli_sentinel_outer",
        "recipient_public_key": viewer.public_key_b64(),
        "items": [{ "name": "PHONE_PROXY.password", "envelope": sentinel }],
    }))
    .unwrap();
    let bad_outer_out = run(&home, &["rebox"], &bad_outer_req);
    assert_eq!(bad_outer_out.status.code(), Some(70));
    assert!(bad_outer_out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&bad_outer_out.stderr).contains(sentinel));

    let mut bad_meta_env = env_pass.clone();
    bad_meta_env["wrap_meta"] = json!(format!("\"{sentinel}\""));
    let bad_meta_req = serde_json::to_vec(&json!({
        "request_id": "vop_cli_sentinel_meta",
        "recipient_public_key": viewer.public_key_b64(),
        "items": [{ "name": "PHONE_PROXY.password", "envelope": bad_meta_env }],
    }))
    .unwrap();
    let bad_meta_out = run(&home, &["rebox"], &bad_meta_req);
    assert_eq!(bad_meta_out.status.code(), Some(70));
    assert!(bad_meta_out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&bad_meta_out.stderr).contains(sentinel));

    // Positional JSON array forms must be rejected at every rebox wire boundary
    // (request, item, envelope, and wrap_meta).
    let meta_obj: Value = serde_json::from_str(env_pass["wrap_meta"].as_str().unwrap()).unwrap();
    let array_wrap_meta = serde_json::to_string(&json!([
        meta_obj["v"],
        meta_obj["scheme"],
        meta_obj["wrapped_dek"],
        meta_obj["dek_nonce"],
    ]))
    .unwrap();
    let mut env_with_array_meta = env_pass.clone();
    env_with_array_meta["wrap_meta"] = json!(array_wrap_meta);
    let array_cases = [
        // Positional outer request array
        serde_json::to_vec(&json!([
            "vop_array_outer",
            viewer.public_key_b64(),
            [[
                "PHONE_PROXY.password",
                [
                    env_pass["ciphertext"],
                    env_pass["nonce"],
                    env_pass["wrap_meta"]
                ]
            ]]
        ]))
        .unwrap(),
        // Positional item array
        serde_json::to_vec(&json!({
            "request_id": "vop_array_item",
            "recipient_public_key": viewer.public_key_b64(),
            "items": [["PHONE_PROXY.password", env_pass]],
        }))
        .unwrap(),
        // Positional envelope array
        serde_json::to_vec(&json!({
            "request_id": "vop_array_env",
            "recipient_public_key": viewer.public_key_b64(),
            "items": [{
                "name": "PHONE_PROXY.password",
                "envelope": [env_pass["ciphertext"], env_pass["nonce"], env_pass["wrap_meta"]],
            }],
        }))
        .unwrap(),
        // Positional wrap_meta array
        serde_json::to_vec(&json!({
            "request_id": "vop_array_meta",
            "recipient_public_key": viewer.public_key_b64(),
            "items": [{
                "name": "PHONE_PROXY.password",
                "envelope": env_with_array_meta,
            }],
        }))
        .unwrap(),
    ];
    for case in array_cases {
        let out = run(&home, &["rebox"], &case);
        assert_eq!(out.status.code(), Some(70));
        assert!(out.stdout.is_empty());
    }
}
