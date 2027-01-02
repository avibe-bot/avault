#![cfg(windows)]
//! The CLI is pinned to a Go test executable, never the network-backed build. Only Rust
//! constructs a synthetic blind box. The service fixture handles no clear token or field.
use avault_core::{seal_blind_box, BlindBoxContext};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};

#[test]
#[ignore = "CI builds a private pair pinned to the compiled Go test peer"]
fn windows_service_interop() {
    let mut service = Command::new("python")
        .args([
            "-IBS",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/windows_service.py"
            ),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(service.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let challenge: Value = serde_json::from_str(&line).unwrap();
    let context = BlindBoxContext::external_source_connect(
        challenge["source_id"].as_str().unwrap(),
        &B64.decode(challenge["approval"]["nonce"].as_str().unwrap())
            .unwrap(),
        challenge["approval"]["expires_at_unix"].as_u64().unwrap(),
    )
    .unwrap();
    let token = format!("ops_{}", "a".repeat(200));
    let blind = seal_blind_box(
        challenge["public_key"].as_str().unwrap(),
        token.as_bytes(),
        &context,
    )
    .unwrap();
    writeln!(
        service.stdin.take().unwrap(),
        "{}",
        serde_json::to_string(&blind).unwrap()
    )
    .unwrap();
    assert!(service.wait().unwrap().success());
}
