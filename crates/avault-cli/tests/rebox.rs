//! End-to-end CLI integration tests for `avault rebox`.

use avault_core::{generate_blind_box_keypair, BlindBox, BlindBoxContext, KEY_BYTES};
use base64::Engine;
use serde_json::{json, Value};
use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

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
    child.stdin.take().unwrap().write_all(input).unwrap();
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
    assert!(!empty_home.join("master.key").exists());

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
}
