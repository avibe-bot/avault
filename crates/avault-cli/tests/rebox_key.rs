//! End-to-end CLI integration tests for `avault rebox-key`.

use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use avault_core::{
    derive_hd_account, ed25519_public_key, generate_blind_box_keypair, secp256k1_public_key,
    BlindBox, BlindBoxContext, BIP39_SEED_BYTES, ED25519_PUBLIC_KEY_BYTES, KEY_BYTES,
    WRAP_META_VERSION, WRAP_SCHEME,
};
use base64::Engine;
use serde_json::{json, Value};
use std::{
    fs,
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
    if let Err(err) = child.stdin.take().unwrap().write_all(input) {
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

#[test]
fn rebox_key_cli_round_trip_all_three_modes_and_strict_rejections() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_home = tmp.path().join("empty-vault");
    let home = tmp.path().join("vault");
    let viewer = generate_blind_box_keypair();
    let viewer_pk: [u8; KEY_BYTES] = viewer.public_key_bytes().try_into().unwrap();

    // 1. Generate a Standard secp256k1 keypair via CLI.
    let gen_secp = run(
        &home,
        &[
            "keypair",
            "generate",
            "--name",
            "ETH_HOT",
            "--curve",
            "secp256k1",
        ],
        b"",
    );
    assert!(
        gen_secp.status.success(),
        "generate secp256k1 failed: {}",
        String::from_utf8_lossy(&gen_secp.stderr)
    );
    let secp_created: Value = serde_json::from_slice(&gen_secp.stdout).unwrap();
    let secp_env = secp_created["envelope"].clone();
    let secp_pk_hex = secp_created["public_key"].as_str().unwrap().to_string();
    let secp_pk_bytes: [u8; 33] = hex::decode(&secp_pk_hex).unwrap().try_into().unwrap();

    // Missing master key must fail (exit 70) and never create a master key on read.
    let missing_req = serde_json::to_vec(&json!({
        "request_id": "vop_rk_missing",
        "recipient_public_key": viewer.public_key_b64(),
        "mode": "keypair-secp256k1",
        "name": "ETH_HOT",
        "envelope": secp_env,
        "expected_public_key": secp_pk_hex,
    }))
    .unwrap();
    let missing_out = run(&empty_home, &["rebox-key"], &missing_req);
    assert_eq!(missing_out.status.code(), Some(70));
    assert!(missing_out.stdout.is_empty());
    assert!(!empty_home.join("machine.key").exists());

    // Happy path: keypair-secp256k1.
    let secp_req = serde_json::to_vec(&json!({
        "request_id": "vop_rk_secp_1",
        "recipient_public_key": viewer.public_key_b64(),
        "mode": "keypair-secp256k1",
        "name": "ETH_HOT",
        "envelope": secp_env,
        "expected_public_key": secp_pk_hex,
    }))
    .unwrap();
    let secp_out = run(&home, &["rebox-key"], &secp_req);
    assert!(
        secp_out.status.success(),
        "rebox-key secp256k1 failed: {}",
        String::from_utf8_lossy(&secp_out.stderr)
    );
    let secp_parsed: Value = serde_json::from_slice(&secp_out.stdout).unwrap();
    assert_eq!(secp_parsed["name"], "ETH_HOT");
    assert_eq!(secp_parsed["mode"], "keypair-secp256k1");
    let secp_box: BlindBox = serde_json::from_value(secp_parsed["blind_box"].clone()).unwrap();
    let secp_ctx = BlindBoxContext::standard_upgrade_keypair(
        "vop_rk_secp_1",
        "ETH_HOT",
        "secp256k1",
        &secp_pk_bytes,
        &viewer_pk,
    );
    let opened_secp = viewer.open(&secp_box, &secp_ctx).unwrap();
    assert_eq!(opened_secp.len(), KEY_BYTES);
    assert_eq!(
        secp256k1_public_key(&opened_secp.as_slice().try_into().unwrap()).unwrap(),
        secp_pk_bytes
    );
    // standard-reveal AAD must fail on rebox-key blind box.
    assert!(viewer
        .open(
            &secp_box,
            &BlindBoxContext::standard_reveal("vop_rk_secp_1", "ETH_HOT", &viewer_pk)
        )
        .is_err());

    // 2. Generate a Standard ed25519 (Solana) keypair via CLI.
    let gen_ed = run(
        &home,
        &[
            "keypair", "generate", "--name", "SOL_HOT", "--curve", "ed25519",
        ],
        b"",
    );
    assert!(gen_ed.status.success());
    let ed_created: Value = serde_json::from_slice(&gen_ed.stdout).unwrap();
    let ed_env = ed_created["envelope"].clone();
    let ed_pk_hex = ed_created["public_key"].as_str().unwrap().to_string();
    let ed_pk_bytes: [u8; ED25519_PUBLIC_KEY_BYTES] =
        hex::decode(&ed_pk_hex).unwrap().try_into().unwrap();

    let ed_req = serde_json::to_vec(&json!({
        "request_id": "vop_rk_ed_1",
        "recipient_public_key": viewer.public_key_b64(),
        "mode": "keypair-ed25519",
        "name": "SOL_HOT",
        "envelope": ed_env,
        "expected_public_key": ed_pk_hex,
    }))
    .unwrap();
    let ed_out = run(&home, &["rebox-key"], &ed_req);
    assert!(
        ed_out.status.success(),
        "rebox-key ed25519 failed: {}",
        String::from_utf8_lossy(&ed_out.stderr)
    );
    let ed_parsed: Value = serde_json::from_slice(&ed_out.stdout).unwrap();
    let ed_box: BlindBox = serde_json::from_value(ed_parsed["blind_box"].clone()).unwrap();
    let ed_ctx = BlindBoxContext::standard_upgrade_keypair(
        "vop_rk_ed_1",
        "SOL_HOT",
        "ed25519",
        &ed_pk_bytes,
        &viewer_pk,
    );
    let opened_ed = viewer.open(&ed_box, &ed_ctx).unwrap();
    assert_eq!(opened_ed.len(), KEY_BYTES);
    assert_eq!(
        ed25519_public_key(&opened_ed.as_slice().try_into().unwrap()),
        ed_pk_bytes
    );

    // 3. Import a Standard 64-byte HD seed via CLI.
    let hd_seed = [0x4bu8; BIP39_SEED_BYTES];
    let hd_seed_hex = hex::encode(hd_seed);
    let imp_hd = run(
        &home,
        &[
            "keypair", "import", "--name", "HD_MAIN", "--type", "hd-seed", "--format", "raw-seed",
        ],
        &hd_seed,
    );
    assert!(
        imp_hd.status.success(),
        "import hd-seed failed: {}",
        String::from_utf8_lossy(&imp_hd.stderr)
    );
    let hd_created: Value = serde_json::from_slice(&imp_hd.stdout).unwrap();
    let hd_env = hd_created["envelope"].clone();
    let acct0 = derive_hd_account(&hd_seed, 0).unwrap();

    // Existing `avault rebox` MUST still reject HD_SEED_WRAP_SCHEME.
    let old_rebox_hd = serde_json::to_vec(&json!({
        "request_id": "vop_old_rebox_hd",
        "recipient_public_key": viewer.public_key_b64(),
        "items": [{ "name": "HD_MAIN", "envelope": hd_env }],
    }))
    .unwrap();
    let old_rebox_out = run(&home, &["rebox"], &old_rebox_hd);
    assert_eq!(old_rebox_out.status.code(), Some(70));
    assert!(old_rebox_out.stdout.is_empty());

    // Happy path: hd-seed via `avault rebox-key`.
    let hd_req = serde_json::to_vec(&json!({
        "request_id": "vop_rk_hd_1",
        "recipient_public_key": viewer.public_key_b64(),
        "mode": "hd-seed",
        "name": "HD_MAIN",
        "envelope": hd_env,
        "expected_account0": {
            "evm": hex::encode(acct0.evm),
            "bitcoin": hex::encode(acct0.bitcoin),
            "solana": hex::encode(acct0.solana),
        },
    }))
    .unwrap();
    let hd_out = run(&home, &["rebox-key"], &hd_req);
    assert!(
        hd_out.status.success(),
        "rebox-key hd-seed failed: {}",
        String::from_utf8_lossy(&hd_out.stderr)
    );
    let hd_stdout_str = String::from_utf8_lossy(&hd_out.stdout);
    assert!(!hd_stdout_str.contains(&hd_seed_hex));
    let hd_parsed: Value = serde_json::from_slice(&hd_out.stdout).unwrap();
    assert_eq!(hd_parsed["name"], "HD_MAIN");
    assert_eq!(hd_parsed["mode"], "hd-seed");
    let hd_box: BlindBox = serde_json::from_value(hd_parsed["blind_box"].clone()).unwrap();
    let hd_ctx = BlindBoxContext::standard_upgrade_hd_seed(
        "vop_rk_hd_1",
        "HD_MAIN",
        &acct0.evm,
        &acct0.bitcoin,
        &acct0.solana,
        &viewer_pk,
    );
    let opened_hd = viewer.open(&hd_box, &hd_ctx).unwrap();
    assert_eq!(opened_hd.as_slice(), &hd_seed);
    assert!(viewer
        .open(
            &hd_box,
            &BlindBoxContext::standard_reveal("vop_rk_hd_1", "HD_MAIN", &viewer_pk)
        )
        .is_err());

    // 4. Negative cases — all must exit 70 with empty stdout and zero sentinel echo.
    let sentinel = "SENTINEL_REBOX_KEY_NEVER_ECHO";
    let mut wrong_sol = acct0.solana;
    wrong_sol[0] ^= 0x01;

    // Build a P0 empty-AAD envelope with 32 bytes to verify P0 rejection.
    let master_raw = fs::read(home.join("machine.key")).unwrap();
    let master_key: [u8; KEY_BYTES] = master_raw.try_into().unwrap();
    let dek = [0x77u8; KEY_BYTES];
    let dek_nonce = [0x11u8; 12];
    let val_nonce = [0x22u8; 12];
    let wrapped_dek = Aes256Gcm::new((&master_key).into())
        .encrypt(Nonce::from_slice(&dek_nonce), dek.as_slice())
        .unwrap();
    let p0_ct = Aes256Gcm::new((&dek).into())
        .encrypt(Nonce::from_slice(&val_nonce), opened_secp.as_slice())
        .unwrap();
    let p0_env = json!({
        "ciphertext": base64::engine::general_purpose::STANDARD.encode(&p0_ct),
        "nonce": base64::engine::general_purpose::STANDARD.encode(val_nonce),
        "wrap_meta": serde_json::to_string(&json!({
            "v": WRAP_META_VERSION,
            "scheme": WRAP_SCHEME,
            "wrapped_dek": base64::engine::general_purpose::STANDARD.encode(&wrapped_dek),
            "dek_nonce": base64::engine::general_purpose::STANDARD.encode(dek_nonce),
        })).unwrap(),
    });

    let bad_cases: Vec<Vec<u8>> = vec![
        // Mismatched expected_public_key (valid point, wrong key)
        serde_json::to_vec(&json!({
            "request_id": "vop_bad_pk",
            "recipient_public_key": viewer.public_key_b64(),
            "mode": "keypair-secp256k1",
            "name": "ETH_HOT",
            "envelope": secp_env,
            "expected_public_key": hex::encode(acct0.evm),
        }))
        .unwrap(),
        // Mismatched hd account0 solana pubkey
        serde_json::to_vec(&json!({
            "request_id": "vop_bad_hd_pk",
            "recipient_public_key": viewer.public_key_b64(),
            "mode": "hd-seed",
            "name": "HD_MAIN",
            "envelope": hd_env,
            "expected_account0": {
                "evm": hex::encode(acct0.evm),
                "bitcoin": hex::encode(acct0.bitcoin),
                "solana": hex::encode(wrong_sol),
            },
        }))
        .unwrap(),
        // Field-dot name rejected (signing keys are top-level only)
        serde_json::to_vec(&json!({
            "request_id": "vop_dot_name",
            "recipient_public_key": viewer.public_key_b64(),
            "mode": "keypair-secp256k1",
            "name": "ETH_HOT.sub",
            "envelope": secp_env,
            "expected_public_key": secp_pk_hex,
        }))
        .unwrap(),
        // sys.* rejected
        serde_json::to_vec(&json!({
            "request_id": "vop_sys_name",
            "recipient_public_key": viewer.public_key_b64(),
            "mode": "keypair-secp256k1",
            "name": "sys.secret",
            "envelope": secp_env,
            "expected_public_key": secp_pk_hex,
        }))
        .unwrap(),
        // Explicit null on mutually exclusive field rejected
        serde_json::to_vec(&json!({
            "request_id": "vop_null_field",
            "recipient_public_key": viewer.public_key_b64(),
            "mode": "keypair-secp256k1",
            "name": "ETH_HOT",
            "envelope": secp_env,
            "expected_public_key": secp_pk_hex,
            "expected_account0": null,
        }))
        .unwrap(),
        // Wrong mode for HD envelope
        serde_json::to_vec(&json!({
            "request_id": "vop_wrong_mode",
            "recipient_public_key": viewer.public_key_b64(),
            "mode": "keypair-secp256k1",
            "name": "HD_MAIN",
            "envelope": hd_env,
            "expected_public_key": hex::encode(acct0.evm),
        }))
        .unwrap(),
        // P0 empty-AAD envelope rejected
        serde_json::to_vec(&json!({
            "request_id": "vop_p0",
            "recipient_public_key": viewer.public_key_b64(),
            "mode": "keypair-secp256k1",
            "name": "ETH_HOT",
            "envelope": p0_env,
            "expected_public_key": secp_pk_hex,
        }))
        .unwrap(),
        // Positional JSON array rejected
        serde_json::to_vec(&json!([
            "vop_arr",
            viewer.public_key_b64(),
            "keypair-secp256k1",
            "ETH_HOT",
            secp_env,
            secp_pk_hex
        ]))
        .unwrap(),
        // Sentinel never echoed on malformed input
        serde_json::to_vec(&json!({
            "request_id": "vop_sentinel",
            "recipient_public_key": viewer.public_key_b64(),
            "mode": "keypair-secp256k1",
            "name": "ETH_HOT",
            "envelope": sentinel,
            "expected_public_key": secp_pk_hex,
        }))
        .unwrap(),
    ];

    for case in bad_cases {
        let out = run(&home, &["rebox-key"], &case);
        assert_eq!(out.status.code(), Some(70));
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains(sentinel));
    }

    // Extra CLI arg rejected.
    let extra_arg = run(&home, &["rebox-key", "--unexpected"], &secp_req);
    assert_eq!(extra_arg.status.code(), Some(70));
    assert!(extra_arg.stdout.is_empty());
}
