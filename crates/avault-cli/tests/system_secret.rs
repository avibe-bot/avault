//! The system subcommands are cross-platform. Only use a new test-owned file store.
use serde_json::{json, Value};
use std::{
    path::Path,
    process::{Command, Output, Stdio},
};

const KEY: &str = "sys.im.example.default.api_key";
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
fn failed(out: Output) {
    assert_eq!(out.status.code(), Some(70));
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("do-not-echo"));
}
#[test]
fn system_secret_cli_binary_roundtrip_and_rejections() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("vault");
    let seal = ["system", "seal", "--key", KEY];
    let unseal = ["system", "unseal", "--key", KEY];
    failed(run(&home, &seal, b""));
    failed(run(&home, &["system", "seal", "--key", "do-not-echo"], b""));
    failed(run(
        &home,
        &["system", "seal", "--key", KEY, "do-not-echo"],
        b"",
    ));
    assert!(!home.join("machine.key").exists());
    let value = b"\x00\xff\r\ndo-not-echo\x00";
    let sealed = run(&home, &seal, value);
    assert!(sealed.status.success() && sealed.stderr.is_empty());
    let envelope: Value = serde_json::from_slice(&sealed.stdout).unwrap();
    assert_eq!(envelope["v"], 1);
    assert_eq!(envelope["key"], KEY);
    assert_eq!(envelope["domain"], "system");
    assert_eq!(envelope["scheme"], "machine-aesgcm-v1");
    assert_eq!(envelope.as_object().unwrap().len(), 7);
    let opened = run(&home, &unseal, &sealed.stdout);
    assert!(opened.status.success() && opened.stderr.is_empty());
    assert_eq!(&opened.stdout, value);
    failed(run(
        &home,
        &["system", "unseal", "--key", "sys.im.example.other.api_key"],
        &sealed.stdout,
    ));
    failed(run(&home, &unseal, b"do-not-echo"));
    for (field, invalid) in [
        ("v", json!("do-not-echo")),
        ("domain", json!("do-not-echo")),
        ("nonce", json!("do-not-echo")),
        ("wrap_meta", json!("do-not-echo")),
    ] {
        let mut bad = envelope.clone();
        bad[field] = invalid;
        failed(run(&home, &unseal, &serde_json::to_vec(&bad).unwrap()));
    }
    let mut user: Value =
        serde_json::from_slice(&run(&home, &["seal", "--name", KEY], &[3; 32]).stdout).unwrap();
    // A real user record with a forged system label must not be delivered or signed.
    user["domain"] = json!("system");
    let path = tmp.path().join("never-written");
    for record in [user.clone(), envelope] {
        let inject = json!({"path":path,"secrets":[{"name":KEY,"key":"OUT","envelope":record}]});
        failed(run(
            &home,
            &["deliver", "inject"],
            &serde_json::to_vec(&inject).unwrap(),
        ));
        assert!(!path.exists());
        let sign = json!({"name":KEY,"scheme":"ecdsa-secp256k1-der","digest":"00".repeat(32),"key_envelope":record});
        failed(run(&home, &["sign"], &serde_json::to_vec(&sign).unwrap()));
    }
    user["v"] = json!(1);
    user["key"] = json!(KEY);
    user["scheme"] = json!("machine-aesgcm-v1");
    failed(run(&home, &unseal, &serde_json::to_vec(&user).unwrap()));
    failed(run(&home, &seal, &vec![b'x'; 1024 * 1024 + 1]));
    failed(run(&home, &unseal, &vec![b'x'; 2 * 1024 * 1024 + 1]));
}
