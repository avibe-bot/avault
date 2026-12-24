//! Integration tests for `avault totp`, TOTP delivery transforms (`deliver run` / `deliver inject`),
//! and resident agent `totp` RPC (Standard + Protected grant-cached DEKs).

use avault_core::{generate_totp_at, TotpSpec};
use serde_json::{json, Value};
#[cfg(unix)]
use std::fs;
use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

const TOTP_SEED_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const TOTP_URI_SHA256: &str = "otpauth://totp/GitHub:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=30";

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
fn totp_one_shot_base32_and_otpauth_roundtrip_and_rejections() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("vault");

    let env_b32 = seal(&home, "GITHUB.totp", TOTP_SEED_B32.as_bytes());
    let req = json!({
        "name": "GITHUB.totp",
        "tier": "standard",
        "envelope": env_b32,
    });
    let out = run(&home, &["totp"], &serde_json::to_vec(&req).unwrap());
    assert!(
        out.status.success(),
        "totp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout_str.contains(TOTP_SEED_B32));
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    let code = parsed["code"].as_str().unwrap();
    let period = parsed["period"].as_u64().unwrap();
    let remaining = parsed["remaining_seconds"].as_u64().unwrap();
    let expires_at = parsed["expires_at_unix"].as_u64().unwrap();
    assert_eq!(code.len(), 6);
    assert_eq!(period, 30);
    assert!((1..=30).contains(&remaining));
    let spec = TotpSpec::parse(TOTP_SEED_B32).unwrap();
    let expected = generate_totp_at(&spec, expires_at - remaining);
    assert_eq!(code, expected.code);

    // otpauth:// URI with SHA256 + 8 digits.
    let env_uri = seal(&home, "AWS.totp", TOTP_URI_SHA256.as_bytes());
    let req_uri = json!({
        "name": "AWS.totp",
        "envelope": env_uri,
    });
    let out_uri = run(&home, &["totp"], &serde_json::to_vec(&req_uri).unwrap());
    assert!(out_uri.status.success());
    let parsed_uri: Value = serde_json::from_slice(&out_uri.stdout).unwrap();
    let code_uri = parsed_uri["code"].as_str().unwrap();
    assert_eq!(code_uri.len(), 8);
    let expected_uri = generate_totp_at(
        &TotpSpec::parse(TOTP_URI_SHA256).unwrap(),
        parsed_uri["expires_at_unix"].as_u64().unwrap()
            - parsed_uri["remaining_seconds"].as_u64().unwrap(),
    );
    assert_eq!(code_uri, expected_uri.code);

    // Reject protected tier in one-shot CLI.
    let bad_tier = json!({
        "name": "GITHUB.totp",
        "tier": "protected",
        "envelope": env_b32,
    });
    let out_bad_tier = run(&home, &["totp"], &serde_json::to_vec(&bad_tier).unwrap());
    assert_eq!(out_bad_tier.status.code(), Some(70));

    // Reject min_ttl_secs >= period.
    let bad_ttl = json!({
        "name": "GITHUB.totp",
        "envelope": env_b32,
        "min_ttl_secs": 30,
    });
    let out_bad_ttl = run(&home, &["totp"], &serde_json::to_vec(&bad_ttl).unwrap());
    assert_eq!(out_bad_ttl.status.code(), Some(70));

    // Reject invalid seed without echoing plaintext.
    let env_invalid = seal(&home, "BAD.totp", b"NOT!VALID*SEED_SENTINEL");
    let bad_seed = json!({ "name": "BAD.totp", "envelope": env_invalid });
    let out_bad_seed = run(&home, &["totp"], &serde_json::to_vec(&bad_seed).unwrap());
    assert_eq!(out_bad_seed.status.code(), Some(70));
    assert!(!String::from_utf8_lossy(&out_bad_seed.stderr).contains("SEED_SENTINEL"));
}

// Elevated Windows CI runners assign newly created files to the Administrators group under
// `CreatedFileOwner::Keep`, matching `crates/avault-cli/tests/cli.rs` (`#![cfg(unix)]`).
#[cfg(unix)]
#[test]
fn deliver_inject_computes_live_totp_code_never_seed() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("vault");

    let env_pass = seal(&home, "LOGIN", b"hunter2-plain");
    let env_totp = seal(&home, "LOGIN.totp", TOTP_SEED_B32.as_bytes());
    let out_file = home.join("injected.json");
    let req = json!({
        "path": out_file,
        "format": "json",
        "secrets": [
            { "name": "LOGIN", "key": "PASSWORD", "envelope": env_pass },
            { "name": "LOGIN.totp", "key": "OTP_CODE", "envelope": env_totp, "totp": true }
        ]
    });
    let out = run(
        &home,
        &["deliver", "inject"],
        &serde_json::to_vec(&req).unwrap(),
    );
    assert!(
        out.status.success(),
        "deliver inject failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let content = fs::read_to_string(&out_file).unwrap();
    assert!(!content.contains(TOTP_SEED_B32));
    let rendered: Value = serde_json::from_str(&content).unwrap();
    assert_eq!(rendered["PASSWORD"], "hunter2-plain");
    let otp = rendered["OTP_CODE"].as_str().unwrap();
    assert_eq!(otp.len(), 6);
    assert!(otp.chars().all(|c| c.is_ascii_digit()));

    // Reject min_ttl_secs when totp is false.
    let bad_req = json!({
        "path": tmp.path().join("never.json"),
        "format": "json",
        "secrets": [
            { "name": "LOGIN", "key": "PASSWORD", "envelope": env_pass, "min_ttl_secs": 5 }
        ]
    });
    let bad_out = run(
        &home,
        &["deliver", "inject"],
        &serde_json::to_vec(&bad_req).unwrap(),
    );
    assert_eq!(bad_out.status.code(), Some(70));
}

#[cfg(unix)]
#[test]
fn deliver_run_injects_totp_code_into_child_env() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("vault");
    let env_totp = seal(&home, "GITHUB.totp", TOTP_SEED_B32.as_bytes());
    let req = json!([
        { "name": "GITHUB.totp", "env": "GITHUB_OTP", "envelope": env_totp, "totp": true }
    ]);
    let out = run(
        &home,
        &[
            "deliver",
            "run",
            "--",
            "/bin/sh",
            "-c",
            "printf '%s' \"$GITHUB_OTP\"",
        ],
        &serde_json::to_vec(&req).unwrap(),
    );
    assert!(
        out.status.success(),
        "deliver run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let code = String::from_utf8(out.stdout).unwrap();
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
    assert_ne!(code, TOTP_SEED_B32);
}

#[cfg(unix)]
#[test]
fn resident_agent_totp_supports_standard_and_protected_grants() {
    use aes_gcm::{
        aead::{Aead, KeyInit, Payload},
        Aes256Gcm, Nonce,
    };
    use avault_core::{BlindBoxContext, BLIND_BOX_HPKE_INFO, BLIND_BOX_SCHEME};
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use hpke::{
        aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256, single_shot_seal, Deserializable,
        OpModeS, Serializable,
    };
    use sha2::Digest;
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct FixedRng([u8; 32], u64);
    impl hpke::rand_core::RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            let mut out = [0u8; 4];
            self.fill_bytes(&mut out);
            u32::from_le_bytes(out)
        }
        fn next_u64(&mut self) -> u64 {
            let mut out = [0u8; 8];
            self.fill_bytes(&mut out);
            u64::from_le_bytes(out)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let mut written = 0;
            while written < dest.len() {
                let mut input = [0u8; 40];
                input[..32].copy_from_slice(&self.0);
                input[32..].copy_from_slice(&self.1.to_le_bytes());
                let block = sha2::Sha256::digest(input);
                let n = (dest.len() - written).min(block.len());
                dest[written..written + n].copy_from_slice(&block[..n]);
                written += n;
                self.1 = self.1.wrapping_add(1);
            }
        }
    }
    impl hpke::rand_core::CryptoRng for FixedRng {}

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("v");
    let env_std = seal(&home, "STD.totp", TOTP_SEED_B32.as_bytes());
    let socket = home.join("agent.sock");

    let mut agent = Command::new(env!("CARGO_BIN_EXE_avault"))
        .args(["--store", "file", "agent", "--socket"])
        .arg(&socket)
        .args(["--idle-timeout-secs", "60"])
        .env("AVAULT_HOME", &home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    for _ in 0..50 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(socket.exists(), "agent socket did not appear");

    let call = |payload: Value| -> Value {
        let mut stream = UnixStream::connect(&socket).unwrap();
        let body = serde_json::to_vec(&payload).unwrap();
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&body).unwrap();
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).unwrap();
        let mut resp = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        stream.read_exact(&mut resp).unwrap();
        serde_json::from_slice(&resp).unwrap()
    };

    let pubkey_resp = call(json!({ "type": "pubkey" }));
    assert_eq!(pubkey_resp["ok"], true);
    let pubkey_b64 = pubkey_resp["result"]["public_key"].as_str().unwrap();

    // Create a Protected-tier envelope using a fresh DEK and wrap that DEK for the agent grant.
    let dek = [0x5Au8; 32];
    let nonce_bytes = [0x11u8; 12];
    let mut aad = Vec::new();
    aad.extend_from_slice(b"PROTECTED.totp");
    aad.extend_from_slice(b"machine-aesgcm-v1");
    aad.push(1);
    let ct = Aes256Gcm::new(&dek.into())
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: TOTP_SEED_B32.as_bytes(),
                aad: &aad,
            },
        )
        .unwrap();
    let protected_envelope = json!({
        "ciphertext": B64.encode(ct),
        "nonce": B64.encode(nonce_bytes),
        "wrap_meta": json!({
            "v": 1,
            "scheme": "machine-aesgcm-v1",
            "wrapped_dek": "",
            "dek_nonce": ""
        }).to_string(),
    });

    let grant_id = "gr_totp_test";
    let ttl_secs = 60u64;
    let approval_nonce = b"totp-test-nonce-16b";
    let expires_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 120;
    let ttl_be = ttl_secs.to_be_bytes();
    let op_hash =
        BlindBoxContext::operation_hash(&[b"agent-deliver", b"PROTECTED.totp", ttl_be.as_slice()]);
    let ctx = BlindBoxContext::agent_deliver(grant_id, "PROTECTED.totp")
        .with_approval(approval_nonce, expires_at_unix)
        .with_operation_hash(op_hash);
    let pk_bytes = B64.decode(pubkey_b64).unwrap();
    let pk = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&pk_bytes).unwrap();
    let mut rng = FixedRng([0x42u8; 32], 0);
    let (enc, box_ct) = single_shot_seal::<AesGcm256, HkdfSha256, X25519HkdfSha256, _>(
        &OpModeS::Base,
        &pk,
        BLIND_BOX_HPKE_INFO,
        &dek,
        &ctx.aad_bytes(),
        &mut rng,
    )
    .unwrap();
    let dek_box = json!({
        "scheme": BLIND_BOX_SCHEME,
        "enc": B64.encode(enc.to_bytes()),
        "ct": B64.encode(box_ct),
    });

    let grant_resp = call(json!({
        "type": "grant",
        "grant_id": grant_id,
        "purpose": "deliver",
        "ttl_secs": ttl_secs,
        "deks": [{
            "name": "PROTECTED.totp",
            "dek_blindbox": dek_box,
            "approval": {
                "nonce": B64.encode(approval_nonce),
                "expires_at_unix": expires_at_unix,
            }
        }]
    }));
    assert_eq!(grant_resp["ok"], true, "grant failed: {grant_resp}");

    // Protected TOTP via cached grant DEK.
    let prot_resp = call(json!({
        "type": "totp",
        "grant_id": grant_id,
        "name": "PROTECTED.totp",
        "tier": "protected",
        "envelope": protected_envelope,
    }));
    assert_eq!(prot_resp["ok"], true, "protected totp failed: {prot_resp}");
    let prot_code = prot_resp["result"]["code"].as_str().unwrap();
    assert_eq!(prot_code.len(), 6);
    assert!(prot_code.chars().all(|c| c.is_ascii_digit()));

    // Standard TOTP over resident agent.
    let std_resp = call(json!({
        "type": "totp",
        "grant_id": grant_id,
        "name": "STD.totp",
        "tier": "standard",
        "envelope": env_std,
    }));
    assert_eq!(std_resp["ok"], true, "standard totp failed: {std_resp}");
    assert_eq!(std_resp["result"]["code"].as_str().unwrap().len(), 6);

    // Missing grant fails closed.
    let denied = call(json!({
        "type": "totp",
        "grant_id": "gr_missing",
        "name": "PROTECTED.totp",
        "tier": "protected",
        "envelope": protected_envelope,
    }));
    assert_eq!(denied["ok"], false);

    let _ = agent.kill();
    let _ = agent.wait();
}
