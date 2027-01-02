#![cfg(unix)]

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256, single_shot_seal, Deserializable,
    OpModeS, Serializable,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

#[path = "support/generate_secret.rs"]
mod generate_secret;
#[path = "support/system_secret_agent.rs"]
mod system_secret_agent;

#[test]
fn source_helper_reports_the_build_pin_without_store_or_stdin() {
    let root = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_avault"))
        .args(["--store", "file-passphrase", "source", "helper"])
        .env("AVAULT_HOME", root.path())
        .env("AVAULT_OP_HELPER_SHA256", "a".repeat(64))
        .output()
        .unwrap();
    assert!(out.status.success() && out.stderr.is_empty());
    let pin = option_env!("AVAULT_OP_HELPER_SHA256").filter(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    });
    let expected = serde_json::json!({"sha256":pin,"file":pin.map(|s|format!("avault-op-{}{}",&s[..12],std::env::consts::EXE_SUFFIX))});
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
        expected
    );
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

fn avault() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_avault"));
    command.arg("--store").arg("file");
    command
}

fn seal_secret(home: &std::path::Path, name: &str, value: &[u8]) -> serde_json::Value {
    let mut seal = avault()
        .arg("seal")
        .arg("--name")
        .arg(name)
        .env("AVAULT_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    seal.stdin.as_mut().unwrap().write_all(value).unwrap();
    let output = seal.wait_with_output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn write_p0_master(home: &std::path::Path) {
    fs::create_dir_all(home).unwrap();
    fs::set_permissions(home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        home.join("machine.key"),
        [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ],
    )
    .unwrap();
    fs::set_permissions(home.join("machine.key"), fs::Permissions::from_mode(0o600)).unwrap();
}

fn p0_no_aad_envelope() -> serde_json::Value {
    json!({
        "ciphertext": "gbSQ4CgEA//jJu56fOvXZE0hKkc9LktZoM+58v2Dsw==",
        "nonce": "MDEyMzQ1Njc4OTo7",
        "wrap_meta": json!({
            "v": 1,
            "scheme": "machine-aesgcm-v1",
            "wrapped_dek": "suj8cHJp0VSVnU1txzlNBBmnMD/TUGlEHy4kjvt+g7RlXgPlB6d7YQpDbhPKDEg7",
            "dek_nonce": "QEFCQ0RFRkdISUpL"
        }).to_string()
    })
}

struct TestBlindBoxAad<'a> {
    purpose: &'a str,
    name: &'a str,
    grant_id: &'a str,
    scheme: &'a str,
    digest: &'a [u8],
    approval_nonce: &'a [u8],
    approval_expires_at_unix: Option<u64>,
    operation_hash: &'a [u8],
}

fn blind_box_aad(context: TestBlindBoxAad<'_>) -> Vec<u8> {
    fn push_field(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"avault:blind-box:aad:v1");
    push_field(&mut out, context.purpose.as_bytes());
    push_field(&mut out, context.name.as_bytes());
    push_field(&mut out, b"machine-aesgcm-v1");
    push_field(&mut out, &[1]);
    push_field(&mut out, context.grant_id.as_bytes());
    push_field(&mut out, &[]);
    push_field(&mut out, context.scheme.as_bytes());
    push_field(&mut out, context.digest);
    push_field(&mut out, context.approval_nonce);
    match context.approval_expires_at_unix {
        Some(expires_at) => push_field(&mut out, &expires_at.to_be_bytes()),
        None => push_field(&mut out, &[]),
    }
    push_field(&mut out, context.operation_hash);
    out
}

fn aad_seal(name: &str) -> Vec<u8> {
    blind_box_aad(TestBlindBoxAad {
        purpose: "seal",
        name,
        grant_id: "",
        scheme: "",
        digest: &[],
        approval_nonce: &[],
        approval_expires_at_unix: None,
        operation_hash: &[],
    })
}

fn aad_deliver(
    name: &str,
    approval_nonce: &[u8],
    expires_at: u64,
    operation_hash: &[u8],
) -> Vec<u8> {
    blind_box_aad(TestBlindBoxAad {
        purpose: "deliver",
        name,
        grant_id: "",
        scheme: "",
        digest: &[],
        approval_nonce,
        approval_expires_at_unix: Some(expires_at),
        operation_hash,
    })
}

fn aad_agent_deliver(
    grant_id: &str,
    name: &str,
    approval_nonce: &[u8],
    expires_at: u64,
    ttl_secs: u64,
) -> Vec<u8> {
    let ttl_secs = ttl_secs.to_be_bytes();
    let operation_hash = operation_hash(&[b"agent-deliver", name.as_bytes(), ttl_secs.as_slice()]);
    blind_box_aad(TestBlindBoxAad {
        purpose: "agent-deliver",
        name,
        grant_id,
        scheme: "",
        digest: &[],
        approval_nonce,
        approval_expires_at_unix: Some(expires_at),
        operation_hash: &operation_hash,
    })
}

fn aad_sign(
    name: &str,
    scheme: &str,
    digest_hex: &str,
    approval_nonce: &[u8],
    expires_at: u64,
) -> Vec<u8> {
    let digest = hex::decode(digest_hex).unwrap();
    let operation_hash = operation_hash(&[b"sign", scheme.as_bytes(), digest.as_slice()]);
    blind_box_aad(TestBlindBoxAad {
        purpose: "sign",
        name,
        grant_id: "",
        scheme,
        digest: &digest,
        approval_nonce,
        approval_expires_at_unix: Some(expires_at),
        operation_hash: &operation_hash,
    })
}

struct TestGrantApproval<'a> {
    nonce: &'a [u8],
    expires_at: u64,
    ttl_secs: u64,
}

fn aad_agent_sign(
    grant_id: &str,
    name: &str,
    scheme: &str,
    digest: &[u8],
    approval: TestGrantApproval<'_>,
) -> Vec<u8> {
    let ttl_secs = approval.ttl_secs.to_be_bytes();
    let operation_hash = operation_hash(&[
        b"agent-sign",
        scheme.as_bytes(),
        digest,
        ttl_secs.as_slice(),
    ]);
    blind_box_aad(TestBlindBoxAad {
        purpose: "agent-sign",
        name,
        grant_id,
        scheme,
        digest,
        approval_nonce: approval.nonce,
        approval_expires_at_unix: Some(approval.expires_at),
        operation_hash: &operation_hash,
    })
}

fn operation_hash(fields: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for field in fields {
        hasher.update((field.len() as u32).to_be_bytes());
        hasher.update(field);
    }
    hasher.finalize().into()
}

fn approval_json(nonce: &[u8], expires_at: u64) -> serde_json::Value {
    json!({
        "nonce": base64::engine::general_purpose::STANDARD.encode(nonce),
        "expires_at_unix": expires_at
    })
}

fn future_expiry() -> u64 {
    expiry_after(3600)
}

fn expiry_after(seconds: u64) -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_secs() + u64::from(now.subsec_nanos() != 0) + seconds
}

fn run_operation_hash(env: &str, command: &[&str]) -> [u8; 32] {
    let cwd = std::env::current_dir().unwrap();
    let cwd = cwd.to_str().unwrap();
    let path = std::env::var("PATH").unwrap_or_default();
    run_operation_hash_with_context(env, command, cwd, &path)
}

fn run_operation_hash_with_context(env: &str, command: &[&str], cwd: &str, path: &str) -> [u8; 32] {
    let mut fields = Vec::with_capacity(4 + command.len());
    fields.push(b"deliver-run".as_slice());
    fields.push(env.as_bytes());
    fields.push(cwd.as_bytes());
    fields.push(path.as_bytes());
    fields.extend(command.iter().map(|arg| arg.as_bytes()));
    operation_hash(&fields)
}

fn push_operation_field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

fn fetch_operation_hash(request: &serde_json::Value) -> [u8; 32] {
    let method = request["method"].as_str().unwrap_or("");
    let url = request["url"].as_str().unwrap_or("");
    let empty = Vec::new();
    let hosts = request["allowed_hosts"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .map(|host| host.as_str().unwrap().to_ascii_lowercase())
        .collect::<Vec<_>>();
    let hosts = hosts.join("\0");
    let headers = request["headers"]
        .as_object()
        .map(|headers| {
            let mut out = Vec::new();
            for (name, value) in headers {
                push_operation_field(&mut out, name.as_bytes());
                push_operation_field(&mut out, value.as_str().unwrap().as_bytes());
            }
            out
        })
        .unwrap_or_default();
    let body = request["body"].as_str().unwrap_or("");
    let inject = match request.get("inject").and_then(|value| value.as_object()) {
        Some(inject) if inject.get("type").and_then(|v| v.as_str()) == Some("header") => {
            format!("header:{}", inject["name"].as_str().unwrap())
        }
        Some(inject) if inject.get("type").and_then(|v| v.as_str()) == Some("query") => {
            format!("query:{}", inject["name"].as_str().unwrap())
        }
        _ => "bearer".to_string(),
    };
    operation_hash(&[
        b"deliver-fetch",
        method.as_bytes(),
        url.as_bytes(),
        hosts.as_bytes(),
        headers.as_slice(),
        body.as_bytes(),
        inject.as_bytes(),
    ])
}

fn inject_operation_hash(target_name: &str, format: &str, path: &std::path::Path) -> [u8; 32] {
    let path = path.canonicalize().unwrap_or_else(|_| {
        let parent = path.parent().unwrap().canonicalize().unwrap();
        parent.join(path.file_name().unwrap())
    });
    operation_hash(&[
        b"deliver-inject",
        target_name.as_bytes(),
        format.as_bytes(),
        path.to_str().unwrap().as_bytes(),
    ])
}

fn fixed_blind_box(public_key: &str, plaintext: &[u8], aad: &[u8]) -> serde_json::Value {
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
            use sha2::Digest;
            let mut written = 0usize;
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

    let public_key_bytes = base64::engine::general_purpose::STANDARD
        .decode(public_key)
        .unwrap();
    let public_key =
        <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&public_key_bytes).unwrap();
    let mut rng = FixedRng([0x42u8; 32], 0);
    let (enc, ct) = single_shot_seal::<AesGcm256, HkdfSha256, X25519HkdfSha256, _>(
        &OpModeS::Base,
        &public_key,
        b"avault:blind-box:v1",
        plaintext,
        aad,
        &mut rng,
    )
    .unwrap();

    json!({
        "scheme": "hpke-x25519-hkdfsha256-aes256gcm-v1",
        "enc": base64::engine::general_purpose::STANDARD.encode(enc.to_bytes()),
        "ct": base64::engine::general_purpose::STANDARD.encode(ct)
    })
}

fn p2_vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../tests/vectors/p2_core_crypto.json")).unwrap()
}

fn envelope_encrypted_with_dek(name: &str, dek: &[u8; 32], value: &[u8]) -> serde_json::Value {
    let nonce = [0x11u8; 12];
    let mut aad = Vec::with_capacity(name.len() + "machine-aesgcm-v1".len() + 1);
    aad.extend_from_slice(name.as_bytes());
    aad.extend_from_slice(b"machine-aesgcm-v1");
    aad.push(1);
    let ciphertext = Aes256Gcm::new(dek.into())
        .encrypt(
            Nonce::from_slice(&nonce),
            aes_gcm::aead::Payload {
                msg: value,
                aad: &aad,
            },
        )
        .unwrap();
    json!({
        "ciphertext": base64::engine::general_purpose::STANDARD.encode(ciphertext),
        "nonce": base64::engine::general_purpose::STANDARD.encode(nonce),
        "wrap_meta": json!({
            "v": 1,
            "scheme": "machine-aesgcm-v1",
            "wrapped_dek": "",
            "dek_nonce": ""
        }).to_string()
    })
}

fn connect_agent(socket: &std::path::Path) -> UnixStream {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match UnixStream::connect(socket) {
            Ok(stream) => return stream,
            Err(err) if Instant::now() < deadline => {
                if err.kind() != std::io::ErrorKind::NotFound
                    && err.kind() != std::io::ErrorKind::ConnectionRefused
                {
                    panic!("failed to connect to agent: {err}");
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!("timed out connecting to agent: {err}"),
        }
    }
}

fn agent_request(stream: &mut UnixStream, request: serde_json::Value) -> serde_json::Value {
    let bytes = serde_json::to_vec(&request).unwrap();
    let len = u32::try_from(bytes.len()).unwrap().to_be_bytes();
    stream.write_all(&len).unwrap();
    stream.write_all(&bytes).unwrap();
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).unwrap();
    let response_len = u32::from_be_bytes(len_buf) as usize;
    let mut response = vec![0u8; response_len];
    stream.read_exact(&mut response).unwrap();
    serde_json::from_slice(&response).unwrap()
}

fn spawn_agent(socket: &std::path::Path, idle_timeout_secs: u64) -> std::process::Child {
    spawn_agent_command(socket, idle_timeout_secs)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn spawn_agent_command(socket: &std::path::Path, idle_timeout_secs: u64) -> Command {
    let mut command = avault();
    command
        .arg("agent")
        .arg("--socket")
        .arg(socket)
        .arg("--idle-timeout-secs")
        .arg(idle_timeout_secs.to_string());
    command
}

fn spawn_passphrase_agent(
    socket: &std::path::Path,
    idle_timeout_secs: u64,
    passphrase: &[u8],
    home: &std::path::Path,
) -> std::process::Child {
    let mut child = avault()
        .arg("agent")
        .arg("--store")
        .arg("file-passphrase")
        .arg("--unlock")
        .arg("--socket")
        .arg(socket)
        .arg("--idle-timeout-secs")
        .arg(idle_timeout_secs.to_string())
        .env("AVAULT_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(passphrase).unwrap();
    child.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
    drop(child.stdin.take());
    child
}

#[test]
fn seal_and_deliver_run_roundtrip() {
    let home = tempfile::tempdir().unwrap();

    let mut seal = avault()
        .arg("seal")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    seal.stdin.as_mut().unwrap().write_all(b"s3cr3t").unwrap();
    let seal_output = seal.wait_with_output().unwrap();
    assert!(seal_output.status.success());
    assert!(home.path().join("vault").join("machine.key").exists());
    assert!(!home.path().join("vault").join("master.key").exists());
    let sealed: serde_json::Value = serde_json::from_slice(&seal_output.stdout).unwrap();
    assert!(!sealed["ciphertext"].as_str().unwrap().is_empty());
    assert!(!sealed["nonce"].as_str().unwrap().is_empty());
    let meta: serde_json::Value =
        serde_json::from_str(sealed["wrap_meta"].as_str().unwrap()).unwrap();
    assert_eq!(meta["scheme"], "machine-aesgcm-v1");
    assert_eq!(meta["v"], 1);

    let mut deliver = avault()
        .arg("deliver")
        .arg("run")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .arg("--env")
        .arg("SECRET_VALUE")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(r#"test "$SECRET_VALUE" = "s3cr3t" && printf ok"#)
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&seal_output.stdout)
        .unwrap();
    let deliver_output = deliver.wait_with_output().unwrap();
    assert!(deliver_output.status.success());
    assert_eq!(deliver_output.stdout, b"ok");
}

#[test]
fn passphrase_store_seal_and_deliver_roundtrip() {
    let home = tempfile::tempdir().unwrap();
    let vault_home = home.path().join("vault");

    let mut seal = avault()
        .arg("--store")
        .arg("file-passphrase")
        .arg("seal")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    seal.stdin
        .as_mut()
        .unwrap()
        .write_all(b"correct horse battery staple\ns3cr3t")
        .unwrap();
    let seal_output = seal.wait_with_output().unwrap();
    assert!(seal_output.status.success());
    assert!(!vault_home.join("machine.key").exists());
    assert!(vault_home.join("machine.passphrase.json").exists());

    let request = json!([
        {
            "name": "OPENAI_API_KEY",
            "env": "SECRET_VALUE",
            "envelope": serde_json::from_slice::<serde_json::Value>(&seal_output.stdout).unwrap()
        }
    ]);
    let mut deliver = avault()
        .arg("--store")
        .arg("file-passphrase")
        .arg("deliver")
        .arg("run")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(r#"test "$SECRET_VALUE" = "s3cr3t" && printf ok"#)
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"correct horse battery staple\n")
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = deliver.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"ok");
}

#[test]
fn passphrase_store_wrong_passphrase_fails_without_plaintext_key_file() {
    let home = tempfile::tempdir().unwrap();
    let vault_home = home.path().join("vault");
    let mut seal = avault()
        .arg("--store")
        .arg("file-passphrase")
        .arg("seal")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    seal.stdin
        .as_mut()
        .unwrap()
        .write_all(b"correct horse battery staple\ns3cr3t")
        .unwrap();
    let seal_output = seal.wait_with_output().unwrap();
    assert!(seal_output.status.success());

    let mut deliver = avault()
        .arg("--store")
        .arg("file-passphrase")
        .arg("deliver")
        .arg("run")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .arg("--env")
        .arg("SECRET_VALUE")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg("exit 0")
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"wrong passphrase\n")
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&seal_output.stdout)
        .unwrap();
    let output = deliver.wait_with_output().unwrap();

    assert_eq!(output.status.code(), Some(70));
    assert!(!vault_home.join("machine.key").exists());
    assert!(vault_home.join("machine.passphrase.json").exists());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("failed to unlock passphrase master key"));
    assert!(!stderr.contains("s3cr3t"));
}

#[test]
fn pubkey_and_blind_box_seal_roundtrip() {
    let home = tempfile::tempdir().unwrap();
    write_p0_master(&home.path().join("vault"));

    let output = avault()
        .arg("pubkey")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdout(Stdio::piped())
        .output()
        .unwrap();
    assert!(output.status.success());
    let pubkey: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let vector = p2_vectors();
    assert_eq!(pubkey["public_key"], vector["blind_box"]["public_key"]);
    assert_eq!(pubkey["fingerprint"], vector["blind_box"]["fingerprint"]);

    let blind_box = fixed_blind_box(
        pubkey["public_key"].as_str().unwrap(),
        b"blind-value",
        &aad_seal("BLIND_SECRET"),
    );
    let mut seal = avault()
        .arg("seal")
        .arg("--name")
        .arg("BLIND_SECRET")
        .arg("--blind-box")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    seal.stdin
        .as_mut()
        .unwrap()
        .write_all(blind_box.to_string().as_bytes())
        .unwrap();
    let seal_output = seal.wait_with_output().unwrap();
    assert!(seal_output.status.success());

    let mut deliver = avault()
        .arg("deliver")
        .arg("run")
        .arg("--name")
        .arg("BLIND_SECRET")
        .arg("--env")
        .arg("SECRET_VALUE")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(r#"test "$SECRET_VALUE" = "blind-value" && printf ok"#)
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&seal_output.stdout)
        .unwrap();
    let deliver_output = deliver.wait_with_output().unwrap();
    assert!(deliver_output.status.success());
    assert_eq!(deliver_output.stdout, b"ok");
}

#[test]
fn sign_matches_shared_vectors_for_all_schemes() {
    let home = tempfile::tempdir().unwrap();
    write_p0_master(&home.path().join("vault"));
    let vector = p2_vectors();
    let signing = &vector["signing"];
    let private_key = hex::decode(signing["private_key_hex"].as_str().unwrap()).unwrap();
    let key_envelope = seal_secret(&home.path().join("vault"), "ETH_SIGNING_KEY", &private_key);

    for scheme in signing["schemes"].as_array().unwrap() {
        let request = json!({
            "name": "ETH_SIGNING_KEY",
            "key_envelope": key_envelope,
            "digest": signing["digest_hex"],
            "scheme": scheme["scheme"]
        });
        let mut sign = avault()
            .arg("sign")
            .env("AVAULT_HOME", home.path().join("vault"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        sign.stdin
            .as_mut()
            .unwrap()
            .write_all(request.to_string().as_bytes())
            .unwrap();
        let output = sign.wait_with_output().unwrap();
        assert!(output.status.success());
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        if scheme["scheme"] == "schnorr-secp256k1-bip340" {
            assert_eq!(response["signature"].as_str().unwrap().len(), 128);
            assert_eq!(response["recovery_id"], serde_json::Value::Null);
        } else {
            assert_eq!(response["signature"], scheme["signature_hex"]);
            assert_eq!(response["recovery_id"], scheme["recovery_id"]);
        }
    }
}

#[test]
fn one_shot_signs_raw_bip340_and_bip341_keypath_against_distinct_keys() {
    let home = tempfile::tempdir().unwrap();
    write_p0_master(&home.path().join("vault"));
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/vectors/bip341_wallet_test_vectors.json"
    ))
    .unwrap();
    let input = &vectors["keyPathSpending"][0]["inputSpending"][0];
    let private_key = hex::decode(input["given"]["internalPrivkey"].as_str().unwrap()).unwrap();
    let digest = input["intermediary"]["sigHash"].as_str().unwrap();
    let internal_x = input["intermediary"]["internalPubkey"].as_str().unwrap();
    let output_x = vectors["scriptPubKey"][0]["intermediary"]["tweakedPubkey"]
        .as_str()
        .unwrap();
    let key_envelope = seal_secret(&home.path().join("vault"), "TAPROOT_KEY", &private_key);
    let run_sign = |scheme: &str| {
        let request = json!({
            "name": "TAPROOT_KEY",
            "key_envelope": key_envelope,
            "digest": digest,
            "scheme": scheme
        });
        let mut sign = avault()
            .arg("sign")
            .env("AVAULT_HOME", home.path().join("vault"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        sign.stdin
            .as_mut()
            .unwrap()
            .write_all(request.to_string().as_bytes())
            .unwrap();
        let output = sign.wait_with_output().unwrap();
        assert!(output.status.success());
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };

    let digest_bytes: [u8; 32] = hex::decode(digest).unwrap().try_into().unwrap();
    let internal_verifier =
        k256::schnorr::VerifyingKey::from_bytes(&hex::decode(internal_x).unwrap()).unwrap();
    let output_verifier =
        k256::schnorr::VerifyingKey::from_bytes(&hex::decode(output_x).unwrap()).unwrap();

    let raw = run_sign("schnorr-secp256k1-bip340");
    let raw_signature = k256::schnorr::Signature::try_from(
        hex::decode(raw["signature"].as_str().unwrap())
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    k256::schnorr::signature::hazmat::PrehashVerifier::verify_prehash(
        &internal_verifier,
        &digest_bytes,
        &raw_signature,
    )
    .unwrap();
    assert!(
        k256::schnorr::signature::hazmat::PrehashVerifier::verify_prehash(
            &output_verifier,
            &digest_bytes,
            &raw_signature,
        )
        .is_err()
    );

    let keypath = run_sign("schnorr-secp256k1-bip341-keypath");
    assert_eq!(keypath["recovery_id"], serde_json::Value::Null);
    let keypath_signature = k256::schnorr::Signature::try_from(
        hex::decode(keypath["signature"].as_str().unwrap())
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    k256::schnorr::signature::hazmat::PrehashVerifier::verify_prehash(
        &output_verifier,
        &digest_bytes,
        &keypath_signature,
    )
    .unwrap();
}

#[test]
fn one_shot_sign_rejects_unsupported_taproot_tree_options() {
    let home = tempfile::tempdir().unwrap();
    write_p0_master(&home.path().join("vault"));
    let vector = p2_vectors();
    let signing = &vector["signing"];
    let private_key = hex::decode(signing["private_key_hex"].as_str().unwrap()).unwrap();
    let key_envelope = seal_secret(&home.path().join("vault"), "TREE_KEY", &private_key);
    let request = json!({
        "name": "TREE_KEY",
        "key_envelope": key_envelope,
        "digest": signing["digest_hex"],
        "scheme": "schnorr-secp256k1-bip341-keypath",
        "merkle_root": ""
    });
    let mut sign = avault()
        .arg("sign")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    sign.stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = sign.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown field"));
}

#[test]
fn one_shot_sign_rejects_protected_dek_blindbox() {
    let home = tempfile::tempdir().unwrap();
    write_p0_master(&home.path().join("vault"));
    let vector = p2_vectors();
    let signing = &vector["signing"];
    let private_key = hex::decode(signing["private_key_hex"].as_str().unwrap()).unwrap();
    let dek = [0x99u8; 32];
    let approval_nonce = b"protected-sign-1";
    let approval_expires_at = future_expiry();
    let key_envelope = envelope_encrypted_with_dek("PROTECTED_KEY", &dek, &private_key);

    let output = avault()
        .arg("pubkey")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdout(Stdio::piped())
        .output()
        .unwrap();
    assert!(output.status.success());
    let pubkey: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let dek_blindbox = fixed_blind_box(
        pubkey["public_key"].as_str().unwrap(),
        &dek,
        &aad_sign(
            "PROTECTED_KEY",
            "ecdsa-secp256k1-der",
            signing["digest_hex"].as_str().unwrap(),
            approval_nonce,
            approval_expires_at,
        ),
    );
    let request = json!({
        "name": "PROTECTED_KEY",
        "key_envelope": key_envelope,
        "digest": signing["digest_hex"],
        "scheme": "ecdsa-secp256k1-der",
        "dek_blindbox": dek_blindbox,
        "approval": approval_json(approval_nonce, approval_expires_at)
    });
    let mut sign = avault()
        .arg("sign")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    sign.stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = sign.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    assert!(String::from_utf8_lossy(&output.stderr).contains("resident agent"));
}

#[test]
fn one_shot_deliver_run_rejects_protected_dek_blindbox() {
    let home = tempfile::tempdir().unwrap();
    write_p0_master(&home.path().join("vault"));
    let dek = [0x7bu8; 32];
    let approval_nonce = b"protected-run-01";
    let approval_expires_at = future_expiry();
    let command = [
        "/bin/sh",
        "-c",
        r#"test "$SECRET_VALUE" = "protected-run" && printf ok"#,
    ];
    let envelope = envelope_encrypted_with_dek("PROTECTED_VALUE", &dek, b"protected-run");
    let pubkey_output = avault()
        .arg("pubkey")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdout(Stdio::piped())
        .output()
        .unwrap();
    assert!(pubkey_output.status.success());
    let pubkey: serde_json::Value = serde_json::from_slice(&pubkey_output.stdout).unwrap();
    let dek_blindbox = fixed_blind_box(
        pubkey["public_key"].as_str().unwrap(),
        &dek,
        &aad_deliver(
            "PROTECTED_VALUE",
            approval_nonce,
            approval_expires_at,
            &run_operation_hash("SECRET_VALUE", &command),
        ),
    );
    let request = json!([
        {
            "name": "PROTECTED_VALUE",
            "env": "SECRET_VALUE",
            "envelope": envelope,
            "dek_blindbox": dek_blindbox,
            "approval": approval_json(approval_nonce, approval_expires_at)
        }
    ]);

    let mut deliver = avault()
        .arg("deliver")
        .arg("run")
        .arg("--")
        .args(command)
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = deliver.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    assert!(String::from_utf8_lossy(&output.stderr).contains("resident agent"));
}

#[test]
fn agent_grant_deliver_inject_release_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let inject_path = tmp.path().join("delivered.env");
    let mut agent = spawn_agent(&socket, 60);
    let mut stream = connect_agent(&socket);

    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    assert_eq!(pubkey["ok"], true);
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x51u8; 32];
    let approval_nonce = b"agent-deliver-01";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "agent-test",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver("agent-test", "API_TOKEN", approval_nonce, approval_expires_at, 60)
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);
    assert_eq!(grant["result"]["granted"], 1);

    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"agent-secret");
    let delivered = agent_request(
        &mut stream,
        json!({
            "type": "deliver.inject",
            "grant_id": "agent-test",

            "path": inject_path,
            "format": "dotenv",
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "key": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    assert_eq!(delivered["ok"], true);
    assert_eq!(
        fs::read_to_string(&inject_path).unwrap(),
        "API_TOKEN='agent-secret'\n"
    );

    let released = agent_request(
        &mut stream,
        json!({"type": "release", "grant_id": "agent-test"}),
    );
    assert_eq!(released["ok"], true);
    assert_eq!(released["result"]["released"], true);

    let replayed_grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "agent-test",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver(
                            "agent-test",
                            "API_TOKEN",
                            approval_nonce,
                            approval_expires_at,
                            60
                        )
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(replayed_grant["ok"], false);
    assert!(replayed_grant["error"]
        .as_str()
        .unwrap()
        .contains("approval"));

    let denied = agent_request(
        &mut stream,
        json!({
            "type": "deliver.inject",
            "grant_id": "agent-test",

            "path": tmp.path().join("denied.env"),
            "format": "dotenv",
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "key": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    assert_eq!(denied["ok"], false);
    assert!(denied["error"].as_str().unwrap().contains("grant"));

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_rejects_empty_grant_id_and_excessive_ttl() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 60);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x55u8; 32];
    let approval_nonce = b"agent-bad-scope";
    let approval_expires_at = future_expiry();
    let dek_input = json!({
        "name": "API_TOKEN",
        "dek_blindbox": fixed_blind_box(
            public_key,
            &dek,
            &aad_agent_deliver("bad-test", "API_TOKEN", approval_nonce, approval_expires_at, 60)
        ),
        "approval": approval_json(approval_nonce, approval_expires_at)
    });

    let empty_scope = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "",
            "ttl_secs": 60,
            "deks": [dek_input.clone()]
        }),
    );
    assert_eq!(empty_scope["ok"], false);
    assert!(empty_scope["error"].as_str().unwrap().contains("grant_id"));

    let excessive_ttl = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "bad-test",
            "ttl_secs": u64::MAX,
            "deks": [dek_input]
        }),
    );
    assert_eq!(excessive_ttl["ok"], false);
    assert!(excessive_ttl["error"].as_str().unwrap().contains("ttl"));

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn second_agent_refuses_live_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 60);
    let _stream = connect_agent(&socket);

    let output = avault()
        .arg("agent")
        .arg("--socket")
        .arg(&socket)
        .env("AVAULT_HOME", tmp.path().join("vault-second"))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("already in use"));

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_closes_idle_partial_frame_and_accepts_next_client() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 60);
    let mut partial = connect_agent(&socket);
    partial.write_all(&10u32.to_be_bytes()).unwrap();
    drop(partial);

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut stream = connect_agent(&socket);
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            agent_request(&mut stream, json!({"type": "pubkey"}))
        })) {
            Ok(response) => {
                assert_eq!(response["ok"], true);
                break;
            }
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(200)),
            Err(_) => panic!("agent did not accept a new client after partial frame timeout"),
        }
    }

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_unlocks_passphrase_store_at_startup() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let vault_home = tmp.path().join("vault");
    let mut agent =
        spawn_passphrase_agent(&socket, 60, b"correct horse battery staple", &vault_home);
    let mut stream = connect_agent(&socket);

    let response = agent_request(&mut stream, json!({"type": "pubkey"}));
    assert_eq!(response["ok"], true);
    assert!(response["result"]["public_key"].as_str().unwrap().len() > 40);
    assert!(vault_home.join("machine.passphrase.json").exists());
    assert!(!vault_home.join("machine.key").exists());

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_expires_grants_by_ttl() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 60);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x52u8; 32];
    let approval_nonce = b"agent-ttl-test01";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "ttl-test",
            "ttl_secs": 1,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver("ttl-test", "API_TOKEN", approval_nonce, approval_expires_at, 1)
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);
    thread::sleep(Duration::from_millis(1200));

    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"expired");
    let denied = agent_request(
        &mut stream,
        json!({
            "type": "deliver.inject",
            "grant_id": "ttl-test",

            "path": tmp.path().join("expired.env"),
            "format": "dotenv",
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "key": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    assert_eq!(denied["ok"], false);
    assert!(denied["error"].as_str().unwrap().contains("grant"));

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_grant_uses_operation_ttl_but_expires_at_approval_deadline() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let inject_path = tmp.path().join("delivered.env");
    let mut agent = spawn_agent(&socket, 60);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x58u8; 32];
    let approval_nonce = b"binding-expiry01";
    let approval_expires_at = expiry_after(3);
    let operation_ttl_secs = 300;
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "binding-expiry",
            "ttl_secs": operation_ttl_secs,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver(
                            "binding-expiry",
                            "API_TOKEN",
                            approval_nonce,
                            approval_expires_at,
                            operation_ttl_secs
                        )
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);
    assert_eq!(grant["result"]["ttl_secs"], operation_ttl_secs);

    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"before-expiry");
    let delivered = agent_request(
        &mut stream,
        json!({
            "type": "deliver.inject",
            "grant_id": "binding-expiry",
            "path": inject_path,
            "format": "dotenv",
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "key": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    assert_eq!(delivered["ok"], true);

    use std::time::{SystemTime, UNIX_EPOCH};
    let deadline = UNIX_EPOCH + Duration::from_secs(approval_expires_at);
    if let Ok(remaining) = deadline.duration_since(SystemTime::now()) {
        thread::sleep(remaining + Duration::from_millis(50));
    }
    let denied = agent_request(
        &mut stream,
        json!({
            "type": "deliver.inject",
            "grant_id": "binding-expiry",
            "path": tmp.path().join("after-expiry.env"),
            "format": "dotenv",
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "key": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    assert_eq!(denied["ok"], false);
    assert!(denied["error"].as_str().unwrap().contains("grant"));

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_purges_grants_while_deliver_run_child_is_running() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 60);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x56u8; 32];
    let approval_nonce = b"agent-run-purge1";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "run-purge",
            "ttl_secs": 1,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver("run-purge", "API_TOKEN", approval_nonce, approval_expires_at, 1)
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);

    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"running");
    let delivered = agent_request(
        &mut stream,
        json!({
            "type": "deliver.run",
            "grant_id": "run-purge",

            "command": ["/bin/sh", "-c", "sleep 2"],
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "env": "API_TOKEN", "envelope": envelope.clone()}
            ]
        }),
    );
    assert_eq!(delivered["ok"], true);
    assert_eq!(delivered["result"]["exit_code"], 0);

    let denied = agent_request(
        &mut stream,
        json!({
            "type": "deliver.inject",
            "grant_id": "run-purge",

            "path": tmp.path().join("purged.env"),
            "format": "dotenv",
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "key": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    assert_eq!(denied["ok"], false);
    assert!(denied["error"].as_str().unwrap().contains("grant"));

    let _ = agent.kill();
    let _ = agent.wait();
}

/// A child command that passes only if a second child reaches the same rendezvous while it is
/// still running, which is impossible if the agent serializes requests.
fn rendezvous_command(dir: &std::path::Path, env: &str, expected: &str) -> serde_json::Value {
    // Each shell registers its own PID; do not infer its slot from a racing mkdir's exit code.
    json!([
        "/bin/sh",
        "-c",
        format!(
            "dir=$1; : > \"$dir/child-$$\" || exit 2; i=0; \
             while :; do set -- \"$dir\"/child-*; [ $# -eq 2 ] && break; \
             i=$((i+1)); [ $i -gt 500 ] && exit 3; sleep 0.02; done; \
             test \"${env}\" = '{expected}'"
        ),
        "rendezvous",
        dir
    ])
}

fn send_concurrently(
    socket: &std::path::Path,
    requests: Vec<serde_json::Value>,
) -> Vec<serde_json::Value> {
    let barrier = Arc::new(Barrier::new(requests.len()));
    requests
        .into_iter()
        .map(|request| {
            let socket = socket.to_path_buf();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let mut stream = connect_agent(&socket);
                barrier.wait();
                agent_request(&mut stream, request)
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect()
}

fn grant_protected_dek(
    stream: &mut UnixStream,
    public_key: &str,
    grant_id: &str,
    name: &str,
    dek: &[u8; 32],
    approval_nonce: &[u8],
) -> serde_json::Value {
    let approval_expires_at = future_expiry();
    agent_request(
        stream,
        json!({
            "type": "grant",
            "grant_id": grant_id,
            "ttl_secs": 60,
            "deks": [
                {
                    "name": name,
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        dek,
                        &aad_agent_deliver(grant_id, name, approval_nonce, approval_expires_at, 60)
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    )
}

#[test]
fn agent_runs_overlap_across_connections() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let rendezvous = tmp.path().join("rendezvous");
    fs::create_dir(&rendezvous).unwrap();
    let mut agent = spawn_agent(&socket, 60);
    let mut setup = connect_agent(&socket);
    let pubkey = agent_request(&mut setup, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x6au8; 32];
    let grant = grant_protected_dek(
        &mut setup,
        public_key,
        "parallel-run",
        "API_TOKEN",
        &dek,
        b"agent-parallel-1",
    );
    assert_eq!(grant["ok"], true);
    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"parallel-secret");
    let request = json!({
        "type": "deliver.run",
        "grant_id": "parallel-run",
        "command": rendezvous_command(&rendezvous, "API_TOKEN", "parallel-secret"),
        "secrets": [
            {"name": "API_TOKEN", "tier": "protected", "env": "API_TOKEN", "envelope": envelope}
        ]
    });

    let responses = send_concurrently(&socket, vec![request.clone(), request]);
    for response in responses {
        assert_eq!(response["ok"], true, "{response}");
        assert_eq!(response["result"]["exit_code"], 0, "runs were serialized");
    }

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_standard_runs_overlap_on_one_cached_master() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_home = tmp.path().join("vault");
    let socket = tmp.path().join("run").join("avault.sock");
    let rendezvous = tmp.path().join("rendezvous");
    fs::create_dir(&rendezvous).unwrap();
    let envelope = seal_secret(&vault_home, "STANDARD_TOKEN", b"parallel-standard");
    let mut command = spawn_agent_command(&socket, 60);
    command
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut agent = command.spawn().unwrap();
    let mut setup = connect_agent(&socket);
    let pubkey = agent_request(&mut setup, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let grant = grant_protected_dek(
        &mut setup,
        public_key,
        "parallel-standard",
        "UNUSED_PROTECTED",
        &[0x6bu8; 32],
        b"agent-standard-1",
    );
    assert_eq!(grant["ok"], true);
    let request = json!({
        "type": "deliver.run",
        "grant_id": "parallel-standard",
        "command": rendezvous_command(&rendezvous, "API_TOKEN", "parallel-standard"),
        "secrets": [
            {"name": "STANDARD_TOKEN", "tier": "standard", "env": "API_TOKEN", "envelope": envelope}
        ]
    });

    let responses = send_concurrently(&socket, vec![request.clone(), request]);
    for response in responses {
        assert_eq!(response["ok"], true, "{response}");
        assert_eq!(response["result"]["exit_code"], 0, "runs were serialized");
    }

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_fetches_overlap_across_connections() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 60);
    let mut setup = connect_agent(&socket);
    let pubkey = agent_request(&mut setup, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x6cu8; 32];
    let grant = grant_protected_dek(
        &mut setup,
        public_key,
        "parallel-fetch",
        "API_TOKEN",
        &dek,
        b"agent-parallel-f",
    );
    assert_eq!(grant["ok"], true);

    // The server answers only after both requests are open at once.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut clients = Vec::new();
        while clients.len() < 2 {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap();
                    assert!(String::from_utf8_lossy(&buf[..n])
                        .contains("Authorization: Bearer parallel-fetch-token"));
                    clients.push(stream);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "fetches were serialized");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("accept failed: {err}"),
            }
        }
        for mut stream in clients {
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
        }
    });
    let request = json!({
        "type": "deliver.fetch",
        "grant_id": "parallel-fetch",
        "auth": {
            "name": "API_TOKEN",
            "tier": "protected",
            "envelope": envelope_encrypted_with_dek("API_TOKEN", &dek, b"parallel-fetch-token")
        },
        "request": {
            "method": "GET",
            "url": format!("http://127.0.0.1:{port}/resource"),
            "allowed_hosts": ["127.0.0.1"],
            "inject": {"type": "bearer"}
        }
    });

    let responses = send_concurrently(&socket, vec![request.clone(), request]);
    server.join().unwrap();
    for response in responses {
        assert_eq!(response["ok"], true, "{response}");
        assert_eq!(response["result"]["body"], "ok");
    }

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_drops_idle_standard_master_and_reloads_from_store() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_home = tmp.path().join("vault");
    let socket = tmp.path().join("run").join("avault.sock");
    let envelope = seal_secret(&vault_home, "STANDARD_TOKEN", b"cached-standard");
    let mut command = spawn_agent_command(&socket, 2);
    command
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut agent = command.spawn().unwrap();
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap().to_string();
    let run = |stream: &mut UnixStream, grant_id: &str| {
        agent_request(
            stream,
            json!({
                "type": "deliver.run",
                "grant_id": grant_id,
                "command": ["/bin/sh", "-c", "test \"$API_TOKEN\" = cached-standard"],
                "secrets": [
                    {"name": "STANDARD_TOKEN", "tier": "standard", "env": "API_TOKEN", "envelope": envelope}
                ]
            }),
        )
    };
    let grant = grant_protected_dek(
        &mut stream,
        &public_key,
        "cache-first",
        "UNUSED_PROTECTED",
        &[0x6du8; 32],
        b"agent-cache-one1",
    );
    assert_eq!(grant["ok"], true);
    assert_eq!(run(&mut stream, "cache-first")["result"]["exit_code"], 0);

    // While in use the master comes from the agent cache, not the store.
    fs::remove_file(vault_home.join("machine.key")).unwrap();
    assert_eq!(run(&mut stream, "cache-first")["result"]["exit_code"], 0);

    // After the idle timeout the cached master is gone and the store is consulted again.
    thread::sleep(Duration::from_millis(2500));
    let grant = grant_protected_dek(
        &mut stream,
        &public_key,
        "cache-second",
        "UNUSED_PROTECTED",
        &[0x6eu8; 32],
        b"agent-cache-two1",
    );
    assert_eq!(grant["ok"], true);
    let reloaded = run(&mut stream, "cache-second");
    assert_eq!(reloaded["ok"], false);
    assert!(reloaded["error"]
        .as_str()
        .unwrap()
        .contains("failed to load standard master key"));

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_deliver_run_clears_inherited_env_and_delivers_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent_command(&socket, 60)
        .env("AVAULT_PARENT_ONLY", "must-not-leak")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x5au8; 32];
    let approval_nonce = b"agent-run-env-01";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "run-env",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver("run-env", "API_TOKEN", approval_nonce, approval_expires_at, 60)
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);

    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"agent-secret");
    let delivered = agent_request(
        &mut stream,
        json!({
            "type": "deliver.run",
            "grant_id": "run-env",

            "command": [
                "/bin/sh",
                "-c",
                r#"test "$API_TOKEN" = "agent-secret" && test -z "${AVAULT_PARENT_ONLY+x}""#
            ],
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "env": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    assert_eq!(delivered["ok"], true);
    assert_eq!(delivered["result"]["exit_code"], 0);

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_deliver_run_cancels_child_process_group_on_client_disconnect() {
    use std::io::Write;
    use std::net::Shutdown;
    use std::time::{Duration, Instant};

    fn pid_is_alive(pid: u32) -> bool {
        Command::new("/bin/kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    /// Distinguishes a live process from an unreaped orphan zombie (e.g. under a container PID 1
    /// that does not reap orphans on Linux). Direct children still use `pid_is_alive` to require
    /// reaping by `avault agent`.
    fn pid_is_running_non_zombie(pid: u32) -> bool {
        #[cfg(target_os = "linux")]
        {
            let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
                return false;
            };
            let Some((_, after_comm)) = stat.rsplit_once(')') else {
                return false;
            };
            let state = after_comm.trim_start().chars().next();
            !matches!(state, None | Some('Z') | Some('X'))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let Ok(output) = Command::new("/bin/ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
            else {
                return false;
            };
            if !output.status.success() {
                return false;
            }
            let stat = String::from_utf8_lossy(&output.stdout);
            let trimmed = stat.trim();
            !trimmed.is_empty() && !trimmed.starts_with('Z')
        }
    }

    fn wait_for_file(path: &std::path::Path, timeout: Duration) -> String {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(text) = fs::read_to_string(path) {
                if !text.trim().is_empty() {
                    return text;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("timed out waiting for {}", path.display());
    }

    fn wait_for_pid_reaped(pid: u32, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if !pid_is_alive(pid) {
                return;
            }
            thread::sleep(Duration::from_millis(25));
        }
        panic!(
            "direct child pid {pid} was still alive/unreaped after {:?}",
            timeout
        );
    }

    fn wait_for_descendant_stopped(pid: u32, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if !pid_is_running_non_zombie(pid) {
                return;
            }
            thread::sleep(Duration::from_millis(25));
        }
        panic!("descendant pid {pid} was still running after {:?}", timeout);
    }

    fn send_frame_only(stream: &mut UnixStream, body: serde_json::Value) {
        let bytes = serde_json::to_vec(&body).unwrap();
        let len = u32::try_from(bytes.len()).unwrap().to_be_bytes();
        stream.write_all(&len).unwrap();
        stream.write_all(&bytes).unwrap();
        stream.flush().unwrap();
    }

    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent_command(&socket, 60)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut control = connect_agent(&socket);
    let pubkey = agent_request(&mut control, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x6bu8; 32];
    let approval_nonce = b"agent-run-cancel-01";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut control,
        json!({
            "type": "grant",
            "grant_id": "run-cancel",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver("run-cancel", "API_TOKEN", approval_nonce, approval_expires_at, 60)
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);
    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"cancel-secret");
    drop(control);

    // 1. Mixed dispositions: leader exits immediately on SIGINT while its same-group descendant
    //    ignores both SIGINT and SIGTERM. The agent must keep the leader unreaped through full
    //    escalation so the descendant is still killed via SIGKILL, then reap the leader.
    let mixed_ready = tmp.path().join("mixed-ready.txt");
    let mixed_trap = tmp.path().join("mixed-trap.txt");
    let mut run1 = connect_agent(&socket);
    send_frame_only(
        &mut run1,
        json!({
            "type": "deliver.run",
            "grant_id": "run-cancel",
            "command": [
                "/bin/sh",
                "-c",
                format!(
                    "trap 'echo got_int > \"{}\"; exit 130' INT; /bin/sh -c \"trap '' INT TERM; sleep 60\" & sub=$!; printf '%s %s\\n' $$ \"$sub\" > \"{}\"; while true; do sleep 1; done",
                    mixed_trap.display(),
                    mixed_ready.display()
                )
            ],
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "env": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    let mixed_pids = wait_for_file(&mixed_ready, Duration::from_secs(5));
    let mut parts = mixed_pids.split_whitespace();
    let leader1_pid: u32 = parts.next().unwrap().parse().unwrap();
    let stubborn_descendant_pid: u32 = parts.next().unwrap().parse().unwrap();
    assert!(pid_is_alive(leader1_pid));
    assert!(pid_is_running_non_zombie(stubborn_descendant_pid));
    drop(run1);
    assert_eq!(
        wait_for_file(&mixed_trap, Duration::from_secs(3)).trim(),
        "got_int"
    );
    wait_for_descendant_stopped(stubborn_descendant_pid, Duration::from_secs(6));
    wait_for_pid_reaped(leader1_pid, Duration::from_secs(6));

    // 2. Both leader and descendant ignore SIGINT and SIGTERM -> both killed after grace.
    let stubborn_ready = tmp.path().join("stubborn-ready.txt");
    let mut run2 = connect_agent(&socket);
    send_frame_only(
        &mut run2,
        json!({
            "type": "deliver.run",
            "grant_id": "run-cancel",
            "command": [
                "/bin/sh",
                "-c",
                format!(
                    "trap '' INT TERM; sleep 60 & sub=$!; printf '%s %s\\n' $$ \"$sub\" > \"{}\"; wait",
                    stubborn_ready.display()
                )
            ],
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "env": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    let pids_text = wait_for_file(&stubborn_ready, Duration::from_secs(5));
    let mut parts2 = pids_text.split_whitespace();
    let child2_pid: u32 = parts2.next().unwrap().parse().unwrap();
    let grandchild2_pid: u32 = parts2.next().unwrap().parse().unwrap();
    assert!(pid_is_alive(child2_pid));
    assert!(pid_is_running_non_zombie(grandchild2_pid));
    drop(run2);
    wait_for_descendant_stopped(grandchild2_pid, Duration::from_secs(6));
    wait_for_pid_reaped(child2_pid, Duration::from_secs(6));

    // 3. Write-half-closed caller (shutdown(Write) while still reading response) must NOT be
    //    cancelled and must receive its normal response on a fresh connection.
    let mut half_closed = connect_agent(&socket);
    send_frame_only(
        &mut half_closed,
        json!({
            "type": "deliver.run",
            "grant_id": "run-cancel",
            "command": ["/bin/sh", "-c", r#"sleep 0.15; test "$API_TOKEN" = "cancel-secret""#],
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "env": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    half_closed.shutdown(Shutdown::Write).unwrap();
    let mut len_buf = [0u8; 4];
    half_closed.read_exact(&mut len_buf).unwrap();
    let mut resp_buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
    half_closed.read_exact(&mut resp_buf).unwrap();
    let half_closed_resp: serde_json::Value = serde_json::from_slice(&resp_buf).unwrap();
    assert_eq!(half_closed_resp["ok"], true);
    assert_eq!(half_closed_resp["result"]["exit_code"], 0);
    drop(half_closed);

    // 4. Fresh connection after all cancellations succeeds cleanly (admission & permit release).
    let mut fresh = connect_agent(&socket);
    let ok_run = agent_request(
        &mut fresh,
        json!({
            "type": "deliver.run",
            "grant_id": "run-cancel",
            "command": ["/bin/sh", "-c", r#"test "$API_TOKEN" = "cancel-secret""#],
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "env": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    assert_eq!(ok_run["ok"], true);
    assert_eq!(ok_run["result"]["exit_code"], 0);

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_deliver_run_mixes_standard_and_protected_in_one_child() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let vault_home = tmp.path().join("vault");
    let standard_envelope = seal_secret(&vault_home, "STANDARD_TOKEN", b"standard-secret");
    let mut agent = spawn_agent_command(&socket, 60)
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let protected_dek = [0x5cu8; 32];
    let approval_nonce = b"agent-mixed-run1";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "mixed-run",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "PROTECTED_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &protected_dek,
                        &aad_agent_deliver(
                            "mixed-run",
                            "PROTECTED_TOKEN",
                            approval_nonce,
                            approval_expires_at,
                            60
                        )
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);

    let protected_envelope =
        envelope_encrypted_with_dek("PROTECTED_TOKEN", &protected_dek, b"protected-secret");
    let delivered = agent_request(
        &mut stream,
        json!({
            "type": "deliver.run",
            "grant_id": "mixed-run",
            "command": [
                "/bin/sh",
                "-c",
                r#"test "$STANDARD_TOKEN" = "standard-secret" && test "$PROTECTED_TOKEN" = "protected-secret""#
            ],
            "secrets": [
                {
                    "name": "STANDARD_TOKEN",
                    "tier": "standard",
                    "env": "STANDARD_TOKEN",
                    "envelope": standard_envelope
                },
                {
                    "name": "PROTECTED_TOKEN",
                    "tier": "protected",
                    "env": "PROTECTED_TOKEN",
                    "envelope": protected_envelope
                }
            ]
        }),
    );
    assert_eq!(delivered["ok"], true);
    assert_eq!(delivered["result"]["exit_code"], 0);

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_delivers_protected_field_records_granted_under_record_names() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent_command(&socket, 60)
        .env("AVAULT_HOME", tmp.path().join("vault"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let approval_expires_at = future_expiry();
    // One protected item: the default record and an extra field record, each with its own DEK,
    // released under one grant keyed by record name.
    let records: [(&str, [u8; 32], &[u8; 16]); 2] = [
        ("GITHUB_LOGIN", [0x61u8; 32], b"field-grant-def1"),
        ("GITHUB_LOGIN.username", [0x62u8; 32], b"field-grant-usr1"),
    ];
    let deks: Vec<serde_json::Value> = records
        .iter()
        .map(|(name, dek, nonce)| {
            json!({
                "name": name,
                "dek_blindbox": fixed_blind_box(
                    public_key,
                    dek,
                    &aad_agent_deliver("field-grant", name, *nonce, approval_expires_at, 60)
                ),
                "approval": approval_json(*nonce, approval_expires_at)
            })
        })
        .collect();
    let grant = agent_request(
        &mut stream,
        json!({"type": "grant", "grant_id": "field-grant", "ttl_secs": 60, "deks": deks}),
    );
    assert_eq!(grant["ok"], true);
    assert_eq!(grant["result"]["granted"], 2);

    let default_envelope = envelope_encrypted_with_dek("GITHUB_LOGIN", &records[0].1, b"hunter2");
    let username_envelope =
        envelope_encrypted_with_dek("GITHUB_LOGIN.username", &records[1].1, b"octocat");
    let delivered = agent_request(
        &mut stream,
        json!({
            "type": "deliver.run",
            "grant_id": "field-grant",
            "command": [
                "/bin/sh",
                "-c",
                r#"test "$GH_PASS" = hunter2 && test "$GH_USER" = octocat"#
            ],
            "secrets": [
                {"name": "GITHUB_LOGIN", "tier": "protected", "env": "GH_PASS", "envelope": default_envelope},
                {"name": "GITHUB_LOGIN.username", "tier": "protected", "env": "GH_USER", "envelope": username_envelope}
            ]
        }),
    );
    assert_eq!(delivered["ok"], true);
    assert_eq!(delivered["result"]["exit_code"], 0);

    // A record the grant never released, and a field envelope presented as the default record.
    for wrong_name in ["GITHUB_LOGIN.password", "GITHUB_LOGIN"] {
        let rejected = agent_request(
            &mut stream,
            json!({
                "type": "deliver.run",
                "grant_id": "field-grant",
                "command": ["/bin/sh", "-c", "exit 0"],
                "secrets": [
                    {"name": wrong_name, "tier": "protected", "env": "X", "envelope": username_envelope}
                ]
            }),
        );
        assert_eq!(rejected["ok"], false, "{wrong_name} must not deliver");
    }

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_rejects_grant_ttl_escalation() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 60);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x57u8; 32];
    let approval_nonce = b"agent-ttl-bind1";
    let approval_expires_at = future_expiry();
    let approved_ttl_secs = 1;

    let escalated = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "ttl-bind",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver(
                            "ttl-bind",
                            "API_TOKEN",
                            approval_nonce,
                            approval_expires_at,
                            approved_ttl_secs
                        )
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(escalated["ok"], false);
    assert!(!escalated["error"].as_str().unwrap().is_empty());

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_deliver_rejects_one_shot_dek_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 60);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x59u8; 32];
    let approval_nonce = b"agent-mixed-0001";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "mixed-test",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver(
                            "mixed-test",
                            "API_TOKEN",
                            approval_nonce,
                            approval_expires_at,
                            60
                        )
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);

    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"agent-secret");
    let one_shot_nonce = b"agent-one-shot01";
    let rejected = agent_request(
        &mut stream,
        json!({
            "type": "deliver.run",
            "grant_id": "mixed-test",

            "command": ["/bin/sh", "-c", "printf should-not-run"],
            "secrets": [
                {
                    "name": "API_TOKEN",
                    "env": "API_TOKEN",
                    "envelope": envelope,
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_deliver(
                            "API_TOKEN",
                            one_shot_nonce,
                            approval_expires_at,
                            &run_operation_hash("API_TOKEN", &["/bin/sh", "-c", "printf should-not-run"])
                        )
                    ),
                    "approval": approval_json(one_shot_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(rejected["ok"], false);
    assert!(rejected["error"].as_str().unwrap().contains("one-shot"));

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_deliver_fetch_rejects_one_shot_dek_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 60);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x5au8; 32];
    let approval_nonce = b"agent-fetch-grnt";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "mixed-fetch",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver(
                            "mixed-fetch",
                            "API_TOKEN",
                            approval_nonce,
                            approval_expires_at,
                            60
                        )
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);

    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"agent-secret");
    let request_spec = json!({
        "method": "GET",
        "url": "http://127.0.0.1:9/resource",
        "allowed_hosts": ["127.0.0.1"],
        "inject": {"type": "bearer"}
    });
    let one_shot_nonce = b"agent-fetch-one";
    let rejected = agent_request(
        &mut stream,
        json!({
            "type": "deliver.fetch",
            "grant_id": "mixed-fetch",
            "auth": {
                "name": "API_TOKEN",
                "tier": "protected",
                "envelope": envelope,
                "dek_blindbox": fixed_blind_box(
                    public_key,
                    &dek,
                    &aad_deliver(
                        "API_TOKEN",
                        one_shot_nonce,
                        approval_expires_at,
                        &fetch_operation_hash(&request_spec)
                    )
                ),
                "approval": approval_json(one_shot_nonce, approval_expires_at)
            },
            "request": request_spec,
        }),
    );
    assert_eq!(rejected["ok"], false);
    assert!(!rejected["error"].as_str().unwrap().is_empty());

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_deliver_fetch_uses_grant_id_auth_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 60);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x5du8; 32];
    let approval_nonce = b"agent-fetch-use1";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "fetch-grant",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver(
                            "fetch-grant",
                            "API_TOKEN",
                            approval_nonce,
                            approval_expires_at,
                            60
                        )
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]);
        assert!(request.contains("Authorization: Bearer agent-fetch-token"));
        let body = b"ok";
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.write_all(body).unwrap();
    });

    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"agent-fetch-token\n");
    let response = agent_request(
        &mut stream,
        json!({
            "type": "deliver.fetch",
            "grant_id": "fetch-grant",
            "auth": {
                "name": "API_TOKEN",
                "tier": "protected",
                "envelope": envelope
            },
            "request": {
                "method": "GET",
                "url": format!("http://127.0.0.1:{}/resource", addr.port()),
                "allowed_hosts": ["127.0.0.1"],
                "inject": {"type": "bearer"}
            }
        }),
    );
    server.join().unwrap();
    assert_eq!(response["ok"], true);
    assert_eq!(response["result"]["status"], 200);
    assert_eq!(response["result"]["body"], "ok");

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_signs_with_cached_dek_grant() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 60);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let vector = p2_vectors();
    let signing = &vector["signing"];
    let private_key = hex::decode(signing["private_key_hex"].as_str().unwrap()).unwrap();
    let dek = [0x53u8; 32];
    let approval_nonce = b"agent-sign-test1";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "sign-test",
            "purpose": "sign",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "AGENT_SIGNING_KEY",
                    "scheme": "ecdsa-secp256k1-der",
                    "digest": signing["digest_hex"],
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_sign(
                            "sign-test",
                            "AGENT_SIGNING_KEY",
                            "ecdsa-secp256k1-der",
                            &hex::decode(signing["digest_hex"].as_str().unwrap()).unwrap(),
                            TestGrantApproval {
                                nonce: approval_nonce,
                                expires_at: approval_expires_at,
                                ttl_secs: 60
                            }
                        )
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);
    let key_envelope = envelope_encrypted_with_dek("AGENT_SIGNING_KEY", &dek, &private_key);
    let expected = signing["schemes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|scheme| scheme["scheme"] == "ecdsa-secp256k1-der")
        .unwrap();

    let response = agent_request(
        &mut stream,
        json!({
            "type": "sign",
            "grant_id": "sign-test",
            "name": "AGENT_SIGNING_KEY",
            "key_envelope": key_envelope,
            "digest": signing["digest_hex"],
            "scheme": "ecdsa-secp256k1-der"
        }),
    );
    assert_eq!(response["ok"], true);
    assert_eq!(response["result"]["signature"], expected["signature_hex"]);
    assert_eq!(response["result"]["recovery_id"], serde_json::Value::Null);

    let replayed = agent_request(
        &mut stream,
        json!({
            "type": "sign",
            "grant_id": "sign-test",
            "name": "AGENT_SIGNING_KEY",
            "key_envelope": key_envelope,
            "digest": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "scheme": "ecdsa-secp256k1-der"
        }),
    );
    assert_eq!(replayed["ok"], false);
    assert!(replayed["error"].as_str().unwrap().contains("grant"));

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_signs_bip341_keypath_for_odd_internal_key() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 60);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let private_key =
        hex::decode("41f41d69260df4cf277826a9b65a3717e4eeddbeedf637f212ca096576479361").unwrap();
    let digest = [0x42u8; 32];
    let scheme = "schnorr-secp256k1-bip341-keypath";
    let dek = [0x61u8; 32];
    let approval_nonce = b"agent-taproot-01";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "taproot-sign-test",
            "purpose": "sign",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "TAPROOT_KEY",
                    "scheme": scheme,
                    "digest": hex::encode(digest),
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_sign(
                            "taproot-sign-test",
                            "TAPROOT_KEY",
                            scheme,
                            &digest,
                            TestGrantApproval {
                                nonce: approval_nonce,
                                expires_at: approval_expires_at,
                                ttl_secs: 60
                            }
                        )
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);
    let key_envelope = envelope_encrypted_with_dek("TAPROOT_KEY", &dek, &private_key);
    let response = agent_request(
        &mut stream,
        json!({
            "type": "sign",
            "grant_id": "taproot-sign-test",
            "name": "TAPROOT_KEY",
            "key_envelope": key_envelope,
            "digest": hex::encode(digest),
            "scheme": scheme
        }),
    );
    assert_eq!(response["ok"], true);
    assert_eq!(response["result"]["recovery_id"], serde_json::Value::Null);
    let signature = k256::schnorr::Signature::try_from(
        hex::decode(response["result"]["signature"].as_str().unwrap())
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let output_verifier = k256::schnorr::VerifyingKey::from_bytes(
        &hex::decode("a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c").unwrap(),
    )
    .unwrap();
    k256::schnorr::signature::hazmat::PrehashVerifier::verify_prehash(
        &output_verifier,
        &digest,
        &signature,
    )
    .unwrap();

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_idle_timeout_clears_grants() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 1);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x54u8; 32];
    let approval_nonce = b"agent-idle-test1";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "idle-test",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver("idle-test", "API_TOKEN", approval_nonce, approval_expires_at, 60)
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);
    thread::sleep(Duration::from_millis(1200));

    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"idle-cleared");
    let denied = agent_request(
        &mut stream,
        json!({
            "type": "deliver.inject",
            "grant_id": "idle-test",

            "path": tmp.path().join("idle.env"),
            "format": "dotenv",
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "key": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    assert_eq!(denied["ok"], false);
    assert!(denied["error"].as_str().unwrap().contains("grant"));

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_pubkey_does_not_refresh_grant_idle_timeout() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 1);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x58u8; 32];
    let approval_nonce = b"agent-idle-pubky";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "idle-pubkey",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver(
                            "idle-pubkey",
                            "API_TOKEN",
                            approval_nonce,
                            approval_expires_at,
                            60
                        )
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);
    thread::sleep(Duration::from_millis(600));
    let pubkey_ping = agent_request(&mut stream, json!({"type": "pubkey"}));
    assert_eq!(pubkey_ping["ok"], true);
    thread::sleep(Duration::from_millis(700));

    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"idle-cleared");
    let denied = agent_request(
        &mut stream,
        json!({
            "type": "deliver.inject",
            "grant_id": "idle-pubkey",

            "path": tmp.path().join("idle-pubkey.env"),
            "format": "dotenv",
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "key": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    assert_eq!(denied["ok"], false);
    assert!(denied["error"].as_str().unwrap().contains("grant"));

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn agent_missing_release_does_not_refresh_grant_idle_timeout() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent(&socket, 1);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type": "pubkey"}));
    let public_key = pubkey["result"]["public_key"].as_str().unwrap();
    let dek = [0x5bu8; 32];
    let approval_nonce = b"agent-idle-rmss1";
    let approval_expires_at = future_expiry();
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant",
            "grant_id": "idle-release",
            "ttl_secs": 60,
            "deks": [
                {
                    "name": "API_TOKEN",
                    "dek_blindbox": fixed_blind_box(
                        public_key,
                        &dek,
                        &aad_agent_deliver(
                            "idle-release",
                            "API_TOKEN",
                            approval_nonce,
                            approval_expires_at,
                            60
                        )
                    ),
                    "approval": approval_json(approval_nonce, approval_expires_at)
                }
            ]
        }),
    );
    assert_eq!(grant["ok"], true);
    thread::sleep(Duration::from_millis(600));
    let missing_release = agent_request(
        &mut stream,
        json!({"type": "release", "grant_id": "missing-release"}),
    );
    assert_eq!(missing_release["ok"], true);
    assert_eq!(missing_release["result"]["released"], false);
    thread::sleep(Duration::from_millis(700));

    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"idle-cleared");
    let denied = agent_request(
        &mut stream,
        json!({
            "type": "deliver.inject",
            "grant_id": "idle-release",

            "path": tmp.path().join("idle-release.env"),
            "format": "dotenv",
            "secrets": [
                {"name": "API_TOKEN", "tier": "protected", "key": "API_TOKEN", "envelope": envelope}
            ]
        }),
    );
    assert_eq!(denied["ok"], false);
    assert!(denied["error"].as_str().unwrap().contains("grant"));

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn seal_creates_missing_relative_avault_home() {
    let workdir = tempfile::tempdir().unwrap();

    let mut seal = avault()
        .arg("seal")
        .arg("--name")
        .arg("RELATIVE_HOME_SECRET")
        .env("AVAULT_HOME", "vault")
        .current_dir(workdir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    seal.stdin.as_mut().unwrap().write_all(b"value").unwrap();
    let output = seal.wait_with_output().unwrap();

    assert!(output.status.success());
    assert!(workdir.path().join("vault").join("machine.key").exists());
}

#[test]
fn deliver_run_returns_child_exit_code() {
    let home = tempfile::tempdir().unwrap();

    let mut seal = avault()
        .arg("seal")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    seal.stdin.as_mut().unwrap().write_all(b"s3cr3t").unwrap();
    let seal_output = seal.wait_with_output().unwrap();
    assert!(seal_output.status.success());

    let mut deliver = avault()
        .arg("deliver")
        .arg("run")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .arg("--env")
        .arg("SECRET_VALUE")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg("exit 7")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&seal_output.stdout)
        .unwrap();
    let status = deliver.wait().unwrap();
    assert_eq!(status.code(), Some(7));
}

#[test]
fn deliver_run_accepts_multiple_secrets_for_one_child() {
    let home = tempfile::tempdir().unwrap();
    let first = seal_secret(
        home.path().join("vault").as_path(),
        "FIRST_SECRET",
        b"alpha",
    );
    let second = seal_secret(
        home.path().join("vault").as_path(),
        "SECOND_SECRET",
        b"beta",
    );
    let request = json!([
        {"name": "FIRST_SECRET", "env": "FIRST_ENV", "envelope": first},
        {"name": "SECOND_SECRET", "env": "SECOND_ENV", "envelope": second}
    ]);

    let mut deliver = avault()
        .arg("deliver")
        .arg("run")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(r#"test "$FIRST_ENV" = alpha && test "$SECOND_ENV" = beta && printf ok"#)
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = deliver.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"ok");
}

#[test]
fn deliver_run_binds_field_records_to_their_record_names() {
    // Avibe multi-field secrets: the default field is the record named by the bare secret name
    // and an extra field is `<secret>.<field>`. Both reach one child; a field envelope presented
    // under another record name must not open.
    let home = tempfile::tempdir().unwrap();
    let vault_home = home.path().join("vault");
    let default_field = seal_secret(vault_home.as_path(), "GITHUB_LOGIN", b"hunter2");
    let username = seal_secret(vault_home.as_path(), "GITHUB_LOGIN.username", b"octocat");
    let deliver = |request: serde_json::Value, script: &str| {
        let mut child = avault()
            .arg("deliver")
            .arg("run")
            .arg("--")
            .arg("/bin/sh")
            .arg("-c")
            .arg(script)
            .env("AVAULT_HOME", &vault_home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(request.to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    let output = deliver(
        json!([
            {"name": "GITHUB_LOGIN", "env": "GH_PASS", "envelope": default_field},
            {"name": "GITHUB_LOGIN.username", "env": "GH_USER", "envelope": username}
        ]),
        r#"test "$GH_PASS" = hunter2 && test "$GH_USER" = octocat && printf ok"#,
    );
    assert!(output.status.success());
    assert_eq!(output.stdout, b"ok");

    for wrong_name in ["GITHUB_LOGIN.password", "GITHUB_LOGIN"] {
        let output = deliver(
            json!([{"name": wrong_name, "env": "X", "envelope": username}]),
            "printf ran",
        );
        assert_eq!(output.status.code(), Some(70));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn deliver_run_rejects_empty_secret_list() {
    let home = tempfile::tempdir().unwrap();
    let mut deliver = avault()
        .arg("deliver")
        .arg("run")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg("printf should-not-run")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    deliver.stdin.as_mut().unwrap().write_all(b"[]").unwrap();
    let output = deliver.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("at least one secret"));
}

#[cfg(unix)]
#[test]
fn deliver_run_preserves_signal_exit_code() {
    let home = tempfile::tempdir().unwrap();
    let sealed = seal_secret(
        home.path().join("vault").as_path(),
        "OPENAI_API_KEY",
        b"s3cr3t",
    );
    let request = json!([
        {"name": "OPENAI_API_KEY", "env": "SECRET_VALUE", "envelope": sealed}
    ]);

    let mut deliver = avault()
        .arg("deliver")
        .arg("run")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg("kill -TERM $$")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let status = deliver.wait().unwrap();
    assert_eq!(status.code(), Some(143));
}

#[test]
fn envelope_file_preserves_child_stdin() {
    let home = tempfile::tempdir().unwrap();
    let input_file = home.path().join("child-input.txt");
    let envelope_file = home.path().join("envelope.json");
    fs::write(&input_file, b"child-stdin").unwrap();

    let mut seal = avault()
        .arg("seal")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    seal.stdin.as_mut().unwrap().write_all(b"s3cr3t").unwrap();
    let seal_output = seal.wait_with_output().unwrap();
    assert!(seal_output.status.success());
    fs::write(&envelope_file, &seal_output.stdout).unwrap();

    let output = avault()
        .arg("deliver")
        .arg("run")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .arg("--env")
        .arg("SECRET_VALUE")
        .arg("--envelope-file")
        .arg(&envelope_file)
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(r#"read line; test "$SECRET_VALUE" = "s3cr3t" && printf "$line""#)
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(fs::File::open(&input_file).unwrap())
        .stdout(Stdio::piped())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"child-stdin");
}

#[test]
fn child_exit_2_is_distinct_from_avault_internal_failure() {
    let home = tempfile::tempdir().unwrap();

    let mut seal = avault()
        .arg("seal")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    seal.stdin.as_mut().unwrap().write_all(b"s3cr3t").unwrap();
    let seal_output = seal.wait_with_output().unwrap();
    assert!(seal_output.status.success());

    let mut deliver = avault()
        .arg("deliver")
        .arg("run")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .arg("--env")
        .arg("SECRET_VALUE")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg("exit 2")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&seal_output.stdout)
        .unwrap();
    assert_eq!(deliver.wait().unwrap().code(), Some(2));

    let mut failed_open = avault()
        .arg("deliver")
        .arg("run")
        .arg("--name")
        .arg("WRONG_NAME")
        .arg("--env")
        .arg("SECRET_VALUE")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg("exit 0")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    failed_open
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&seal_output.stdout)
        .unwrap();
    assert_eq!(failed_open.wait().unwrap().code(), Some(70));
}

#[test]
fn deliver_run_rejects_name_mismatch() {
    let home = tempfile::tempdir().unwrap();

    let mut seal = avault()
        .arg("seal")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    seal.stdin.as_mut().unwrap().write_all(b"s3cr3t").unwrap();
    let seal_output = seal.wait_with_output().unwrap();
    assert!(seal_output.status.success());

    let mut deliver = avault()
        .arg("deliver")
        .arg("run")
        .arg("--name")
        .arg("ANTHROPIC_API_KEY")
        .arg("--env")
        .arg("SECRET_VALUE")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg("exit 0")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&seal_output.stdout)
        .unwrap();
    let output = deliver.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(70));
}

#[test]
fn deliver_fetch_injects_bearer_to_loopback_and_returns_response_json() {
    let home = tempfile::tempdir().unwrap();
    let sealed = seal_secret(
        home.path().join("vault").as_path(),
        "API_TOKEN",
        b"token-123\n",
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]);
        assert!(request.starts_with("GET /resource HTTP/1.1"));
        assert!(request.contains("Authorization: Bearer token-123"));
        stream
            .write_all(
                b"HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nContent-Length: 8\r\n\r\naccepted",
            )
            .unwrap();
    });
    let request = json!({
        "name": "API_TOKEN",
        "envelope": sealed,
        "request": {
            "method": "GET",
            "url": format!("http://127.0.0.1:{}/resource", addr.port()),
            "allowed_hosts": ["127.0.0.1"],
            "inject": {"type": "bearer"}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    server.join().unwrap();
    assert!(output.status.success());
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["status"], 201);
    assert_eq!(response["body"], "accepted");
}

#[test]
fn deliver_fetch_redacts_verbatim_echoed_credential() {
    let home = tempfile::tempdir().unwrap();
    let sealed = seal_secret(
        home.path().join("vault").as_path(),
        "API_TOKEN",
        b"token-echo\n",
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).unwrap();
        let body = b"prefix token-echo suffix token-echo";
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.write_all(body).unwrap();
    });
    let request = json!({
        "name": "API_TOKEN",
        "envelope": sealed,
        "request": {
            "method": "GET",
            "url": format!("http://127.0.0.1:{}/resource", addr.port()),
            "allowed_hosts": ["127.0.0.1"],
            "inject": {"type": "bearer"}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    server.join().unwrap();
    assert!(output.status.success());
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        response["body"],
        "prefix [avault-redacted] suffix [avault-redacted]"
    );
}

#[test]
fn deliver_fetch_redacts_verbatim_echoed_credential_header() {
    let home = tempfile::tempdir().unwrap();
    let sealed = seal_secret(
        home.path().join("vault").as_path(),
        "API_TOKEN",
        b"token-header\n",
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nX-Echo: token-header\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let request = json!({
        "name": "API_TOKEN",
        "envelope": sealed,
        "request": {
            "method": "GET",
            "url": format!("http://127.0.0.1:{}/resource", addr.port()),
            "allowed_hosts": ["127.0.0.1"],
            "inject": {"type": "bearer"}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    server.join().unwrap();
    assert!(output.status.success());
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(response["headers"]
        .as_object()
        .unwrap()
        .values()
        .any(|value| value == "[avault-redacted]"));
    assert_eq!(response["body"], "ok");
}

#[test]
fn deliver_fetch_redacts_credential_echoed_in_header_name() {
    let home = tempfile::tempdir().unwrap();
    let sealed = seal_secret(
        home.path().join("vault").as_path(),
        "API_TOKEN",
        b"tokenname\n",
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ntokenname: yes\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let request = json!({
        "name": "API_TOKEN",
        "envelope": sealed,
        "request": {
            "method": "GET",
            "url": format!("http://127.0.0.1:{}/resource", addr.port()),
            "allowed_hosts": ["127.0.0.1"],
            "inject": {"type": "bearer"}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    server.join().unwrap();
    assert!(output.status.success());
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let headers = response["headers"].as_object().unwrap();
    assert!(headers.keys().all(|name| !name.contains("tokenname")));
    assert!(headers.contains_key("[avault-redacted]"));
    assert_eq!(response["body"], "ok");
}

#[test]
fn deliver_fetch_redacts_url_encoded_query_credential() {
    let home = tempfile::tempdir().unwrap();
    let sealed = seal_secret(
        home.path().join("vault").as_path(),
        "API_TOKEN",
        b"a/b token",
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]);
        assert!(request.starts_with("GET /resource?api_key=a%2Fb+token HTTP/1.1"));
        let body = b"uri=/resource?api_key=a%2Fb+token";
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nLocation: /resource?api_key=a%2Fb+token\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.write_all(body).unwrap();
    });
    let request = json!({
        "name": "API_TOKEN",
        "envelope": sealed,
        "request": {
            "method": "GET",
            "url": format!("http://127.0.0.1:{}/resource", addr.port()),
            "allowed_hosts": ["127.0.0.1"],
            "inject": {"type": "query", "name": "api_key"}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    server.join().unwrap();
    assert!(output.status.success());
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let body = response["body"].as_str().unwrap();
    assert!(body.contains("[avault-redacted]"));
    assert!(!body.contains("a%2Fb+token"));
    let headers = response["headers"].as_object().unwrap();
    assert!(headers
        .values()
        .all(|value| !value.as_str().unwrap().contains("a%2Fb+token")));
}

#[test]
fn one_shot_deliver_fetch_rejects_protected_dek_blindbox() {
    let home = tempfile::tempdir().unwrap();
    write_p0_master(&home.path().join("vault"));
    let dek = [0x7du8; 32];
    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"protected-token\n");
    let pubkey_output = avault()
        .arg("pubkey")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdout(Stdio::piped())
        .output()
        .unwrap();
    assert!(pubkey_output.status.success());
    let pubkey: serde_json::Value = serde_json::from_slice(&pubkey_output.stdout).unwrap();
    let request_spec = json!({
        "method": "GET",
        "url": "http://127.0.0.1:9/resource",
        "allowed_hosts": ["127.0.0.1"],
        "inject": {"type": "bearer"}
    });
    let approval_nonce = b"fetch-reject-001";
    let approval_expires_at = future_expiry();
    let dek_blindbox = fixed_blind_box(
        pubkey["public_key"].as_str().unwrap(),
        &dek,
        &aad_deliver(
            "API_TOKEN",
            approval_nonce,
            approval_expires_at,
            &fetch_operation_hash(&request_spec),
        ),
    );
    let request = json!({
        "name": "API_TOKEN",
        "envelope": envelope,
        "dek_blindbox": dek_blindbox,
        "approval": approval_json(approval_nonce, approval_expires_at),
        "request": request_spec
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    assert!(String::from_utf8_lossy(&output.stderr).contains("resident agent"));
}

#[test]
fn one_shot_deliver_inject_rejects_protected_dek_blindbox() {
    let home = tempfile::tempdir().unwrap();
    write_p0_master(&home.path().join("vault"));
    let output_path = home.path().join("protected.env");
    let dek = [0x7eu8; 32];
    let envelope = envelope_encrypted_with_dek("API_TOKEN", &dek, b"protected-inject");
    let pubkey_output = avault()
        .arg("pubkey")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdout(Stdio::piped())
        .output()
        .unwrap();
    assert!(pubkey_output.status.success());
    let pubkey: serde_json::Value = serde_json::from_slice(&pubkey_output.stdout).unwrap();
    let approval_nonce = b"inject-protected";
    let approval_expires_at = future_expiry();
    let dek_blindbox = fixed_blind_box(
        pubkey["public_key"].as_str().unwrap(),
        &dek,
        &aad_deliver(
            "API_TOKEN",
            approval_nonce,
            approval_expires_at,
            &inject_operation_hash("API_TOKEN", "dotenv", &output_path),
        ),
    );
    let request = json!({
        "path": output_path,
        "format": "dotenv",
        "secrets": [
            {
                "name": "API_TOKEN",
                "key": "API_TOKEN",
                "envelope": envelope,
                "dek_blindbox": dek_blindbox,
                "approval": approval_json(approval_nonce, approval_expires_at)
            }
        ]
    });

    let mut inject = avault()
        .arg("deliver")
        .arg("inject")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    inject
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = inject.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    assert!(String::from_utf8_lossy(&output.stderr).contains("resident agent"));
    assert!(!output_path.exists());
}

#[test]
fn deliver_fetch_rejects_plaintext_non_loopback_before_opening() {
    let home = tempfile::tempdir().unwrap();
    let request = json!({
        "name": "API_TOKEN",
        "envelope": {
            "ciphertext": "not-base64",
            "nonce": "not-base64",
            "wrap_meta": "{}"
        },
        "request": {
            "method": "GET",
            "url": "http://example.com/resource",
            "allowed_hosts": ["example.com"]
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    assert!(String::from_utf8_lossy(&output.stderr).contains("plaintext HTTP"));
}

#[test]
fn deliver_fetch_requires_allowed_hosts_before_opening() {
    let home = tempfile::tempdir().unwrap();
    let request = json!({
        "name": "API_TOKEN",
        "envelope": {
            "ciphertext": "not-base64",
            "nonce": "not-base64",
            "wrap_meta": "{}"
        },
        "request": {
            "method": "GET",
            "url": "https://api.example.com/resource"
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("allowed_hosts is required"));
    assert!(!stderr.contains("open failed"));
}

#[test]
fn deliver_fetch_rejects_unapproved_host_before_opening() {
    let home = tempfile::tempdir().unwrap();
    let request = json!({
        "name": "API_TOKEN",
        "envelope": {
            "ciphertext": "not-base64",
            "nonce": "not-base64",
            "wrap_meta": "{}"
        },
        "request": {
            "method": "GET",
            "url": "https://evil.example.com/resource",
            "allowed_hosts": ["api.example.com"]
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("host is not allowed"));
    assert!(!stderr.contains("open failed"));
}

#[test]
fn deliver_fetch_rejects_injected_header_conflict_before_opening() {
    let home = tempfile::tempdir().unwrap();
    let request = json!({
        "name": "API_TOKEN",
        "envelope": {
            "ciphertext": "not-base64",
            "nonce": "not-base64",
            "wrap_meta": "{}"
        },
        "request": {
            "method": "GET",
            "url": "https://api.example.com/resource",
            "allowed_hosts": ["API.EXAMPLE.COM"],
            "headers": {"authorization": "Bearer placeholder"},
            "inject": {"type": "bearer"}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("already contains injected header"));
    assert!(!stderr.contains("open failed"));
}

#[test]
fn deliver_fetch_rejects_nul_header_value_before_opening() {
    let home = tempfile::tempdir().unwrap();
    let request = json!({
        "name": "API_TOKEN",
        "envelope": {
            "ciphertext": "not-base64",
            "nonce": "not-base64",
            "wrap_meta": "{}"
        },
        "request": {
            "method": "GET",
            "url": "https://api.example.com/resource",
            "allowed_hosts": ["api.example.com"],
            "headers": {"X-Test": "prefix\u{0000}suffix"},
            "inject": {"type": "bearer"}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid fetch header value"));
    assert!(!stderr.contains("open failed"));
}

#[test]
fn deliver_fetch_rejects_invalid_injected_header_name_before_opening() {
    let home = tempfile::tempdir().unwrap();
    let request = json!({
        "name": "API_TOKEN",
        "envelope": {
            "ciphertext": "not-base64",
            "nonce": "not-base64",
            "wrap_meta": "{}"
        },
        "request": {
            "method": "GET",
            "url": "https://api.example.com/resource",
            "allowed_hosts": ["api.example.com"],
            "inject": {"type": "header", "name": "X Api Key"}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid fetch header name"));
    assert!(!stderr.contains("open failed"));
}

#[test]
fn deliver_fetch_rejects_empty_injected_header_name_before_opening() {
    let home = tempfile::tempdir().unwrap();
    let request = json!({
        "name": "API_TOKEN",
        "envelope": {
            "ciphertext": "not-base64",
            "nonce": "not-base64",
            "wrap_meta": "{}"
        },
        "request": {
            "method": "GET",
            "url": "https://api.example.com/resource",
            "allowed_hosts": ["api.example.com"],
            "inject": {"type": "header", "name": ""}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid fetch header name"));
    assert!(!stderr.contains("open failed"));
}

#[test]
fn deliver_fetch_rejects_injected_query_conflict_before_opening() {
    let home = tempfile::tempdir().unwrap();
    let request = json!({
        "name": "API_TOKEN",
        "envelope": {
            "ciphertext": "not-base64",
            "nonce": "not-base64",
            "wrap_meta": "{}"
        },
        "request": {
            "method": "GET",
            "url": "https://api.example.com/resource?api_key=placeholder",
            "allowed_hosts": ["api.example.com"],
            "inject": {"type": "query", "name": "api_key"}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("already contains injected query parameter"));
    assert!(!stderr.contains("open failed"));
}

#[test]
fn deliver_fetch_rejects_invalid_header_credential_before_request() {
    let home = tempfile::tempdir().unwrap();
    let sealed = seal_secret(
        home.path().join("vault").as_path(),
        "API_TOKEN",
        b"token\tbad",
    );
    let request = json!({
        "name": "API_TOKEN",
        "envelope": sealed,
        "request": {
            "method": "GET",
            "url": "http://127.0.0.1:9/resource",
            "allowed_hosts": ["127.0.0.1"],
            "inject": {"type": "header", "name": "X-Api-Key"}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid HTTP header byte"));
    assert!(!stderr.contains("HTTP transport failed"));
    assert!(!stderr.contains("token"));
}

#[test]
fn deliver_fetch_rejects_non_ascii_header_credential_before_request() {
    let home = tempfile::tempdir().unwrap();
    let sealed = seal_secret(
        home.path().join("vault").as_path(),
        "API_TOKEN",
        "tokén".as_bytes(),
    );
    let request = json!({
        "name": "API_TOKEN",
        "envelope": sealed,
        "request": {
            "method": "GET",
            "url": "http://127.0.0.1:9/resource",
            "allowed_hosts": ["127.0.0.1"],
            "inject": {"type": "header", "name": "X-Api-Key"}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("non-ASCII byte"));
    assert!(!stderr.contains("HTTP transport failed"));
    assert!(!stderr.contains("tok"));
}

#[test]
fn deliver_fetch_sanitizes_transport_errors_after_query_injection() {
    let home = tempfile::tempdir().unwrap();
    let sealed = seal_secret(
        home.path().join("vault").as_path(),
        "API_TOKEN",
        b"token-123",
    );
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let request = json!({
        "name": "API_TOKEN",
        "envelope": sealed,
        "request": {
            "method": "GET",
            "url": format!("http://127.0.0.1:{}/resource", port),
            "allowed_hosts": ["127.0.0.1"],
            "inject": {"type": "query", "name": "api_key"}
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("HTTP transport failed"));
    assert!(!stderr.contains("token-123"));
    assert!(!stderr.contains("api_key"));
    assert!(!stderr.contains("127.0.0.1"));
    assert!(!stderr.contains("/resource"));
}

#[test]
fn deliver_fetch_rejects_oversized_response_body() {
    let home = tempfile::tempdir().unwrap();
    let sealed = seal_secret(
        home.path().join("vault").as_path(),
        "API_TOKEN",
        b"token-123",
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).unwrap();
        let body_len = 8 * 1024 * 1024 + 1;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\n\r\n"
        )
        .unwrap();
        stream.write_all(&vec![b'a'; body_len]).unwrap();
    });
    let request = json!({
        "name": "API_TOKEN",
        "envelope": sealed,
        "request": {
            "method": "GET",
            "url": format!("http://127.0.0.1:{}/large", addr.port()),
            "allowed_hosts": ["127.0.0.1"]
        }
    });

    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(70));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("response body exceeds size limit"));
    assert!(!stderr.contains("token-123"));
}

#[test]
fn deliver_inject_writes_dotenv_and_json_as_0600() {
    let home = tempfile::tempdir().unwrap();
    let alpha = seal_secret(home.path().join("vault").as_path(), "A_KEY", b"alpha-1");
    let beta = seal_secret(home.path().join("vault").as_path(), "B_KEY", b"beta-2");
    let inject_dir = home.path().join("inject");
    let dotenv_path = inject_dir.join("secrets.env");
    let json_path = inject_dir.join("secrets.json");

    let dotenv = json!({
        "path": dotenv_path,
        "format": "dotenv",
        "secrets": [
            {"name": "A_KEY", "key": "A_KEY", "envelope": alpha.clone()},
            {"name": "B_KEY", "key": "B_KEY", "envelope": beta.clone()}
        ]
    });
    let mut inject = avault()
        .arg("deliver")
        .arg("inject")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    inject
        .stdin
        .as_mut()
        .unwrap()
        .write_all(dotenv.to_string().as_bytes())
        .unwrap();
    let output = inject.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"{\"ok\":true}\n");
    assert_eq!(
        fs::metadata(&dotenv_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_to_string(&dotenv_path).unwrap(),
        "A_KEY='alpha-1'\nB_KEY='beta-2'\n"
    );

    let json_request = json!({
        "path": json_path,
        "format": "json",
        "secrets": [
            {"name": "A_KEY", "key": "A_KEY", "envelope": alpha},
            {"name": "B_KEY", "key": "B_KEY", "envelope": beta}
        ]
    });
    let mut inject = avault()
        .arg("deliver")
        .arg("inject")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    inject
        .stdin
        .as_mut()
        .unwrap()
        .write_all(json_request.to_string().as_bytes())
        .unwrap();
    assert!(inject.wait().unwrap().success());
    assert_eq!(
        fs::metadata(&json_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
    assert_eq!(parsed, json!({"A_KEY": "alpha-1", "B_KEY": "beta-2"}));
}

#[test]
fn deliver_inject_writes_into_existing_project_directory() {
    let home = tempfile::tempdir().unwrap();
    let sealed = seal_secret(home.path().join("vault").as_path(), "A_KEY", b"alpha-1");
    let project_dir = home.path().join("project");
    fs::create_dir(&project_dir).unwrap();
    fs::set_permissions(&project_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let inject_path = project_dir.join("secrets.env");
    let request = json!({
        "path": inject_path,
        "format": "dotenv",
        "secrets": [
            {"name": "A_KEY", "key": "A_KEY", "envelope": sealed}
        ]
    });

    let mut inject = avault()
        .arg("deliver")
        .arg("inject")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    inject
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = inject.wait_with_output().unwrap();

    assert!(output.status.success());
    assert_eq!(
        fs::metadata(&project_dir).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        fs::metadata(&inject_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn deliver_inject_preserves_relative_output_path() {
    let home = tempfile::tempdir().unwrap();
    let workdir = tempfile::tempdir().unwrap();
    let sealed = seal_secret(home.path().join("vault").as_path(), "A_KEY", b"alpha-1");
    let request = json!({
        "path": "secrets.env",
        "format": "dotenv",
        "secrets": [
            {"name": "A_KEY", "key": "A_KEY", "envelope": sealed}
        ]
    });

    let mut inject = avault()
        .arg("deliver")
        .arg("inject")
        .env("AVAULT_HOME", home.path().join("vault"))
        .current_dir(workdir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    inject
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = inject.wait_with_output().unwrap();
    let inject_path = workdir.path().join("secrets.env");

    assert!(output.status.success());
    assert_eq!(
        fs::metadata(&inject_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_to_string(inject_path).unwrap(),
        "A_KEY='alpha-1'\n"
    );
}

#[test]
fn p0_no_aad_blob_opens_via_new_delivery_paths() {
    let home = tempfile::tempdir().unwrap();
    write_p0_master(home.path().join("vault").as_path());
    let sealed = p0_no_aad_envelope();

    let run_request = json!([
        {"name": "OPENAI_API_KEY", "env": "SECRET_VALUE", "envelope": sealed.clone()}
    ]);
    let mut run = avault()
        .arg("deliver")
        .arg("run")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(r#"test "$SECRET_VALUE" = "p0-python-value""#)
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    run.stdin
        .as_mut()
        .unwrap()
        .write_all(run_request.to_string().as_bytes())
        .unwrap();
    assert!(run.wait().unwrap().success());

    let inject_path = home.path().join("inject").join("p0.env");
    let inject_request = json!({
        "path": inject_path,
        "format": "dotenv",
        "secrets": [
            {"name": "OPENAI_API_KEY", "key": "OPENAI_API_KEY", "envelope": sealed.clone()}
        ]
    });
    let mut inject = avault()
        .arg("deliver")
        .arg("inject")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    inject
        .stdin
        .as_mut()
        .unwrap()
        .write_all(inject_request.to_string().as_bytes())
        .unwrap();
    assert!(inject.wait().unwrap().success());
    assert_eq!(
        fs::read_to_string(&inject_path).unwrap(),
        "OPENAI_API_KEY='p0-python-value'\n"
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]);
        assert!(request.contains("Authorization: Bearer p0-python-value"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let fetch_request = json!({
        "name": "OPENAI_API_KEY",
        "envelope": sealed,
        "request": {
            "method": "GET",
            "url": format!("http://127.0.0.1:{}/p0", addr.port()),
            "allowed_hosts": ["127.0.0.1"]
        }
    });
    let mut fetch = avault()
        .arg("deliver")
        .arg("fetch")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    fetch
        .stdin
        .as_mut()
        .unwrap()
        .write_all(fetch_request.to_string().as_bytes())
        .unwrap();
    let output = fetch.wait_with_output().unwrap();
    server.join().unwrap();
    assert!(output.status.success());
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["body"], "ok");
}

#[test]
fn key_export_and_import_interoperate_between_stores() {
    let source_home = tempfile::tempdir().unwrap();
    let target_home = tempfile::tempdir().unwrap();

    let mut seal = avault()
        .arg("seal")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .env("AVAULT_HOME", source_home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    seal.stdin.as_mut().unwrap().write_all(b"s3cr3t").unwrap();
    assert!(seal.wait().unwrap().success());

    let source_key = fs::read(source_home.path().join("vault").join("machine.key")).unwrap();

    let mut export = avault()
        .arg("key")
        .arg("export")
        .env("AVAULT_HOME", source_home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    export
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"correct horse battery staple\n")
        .unwrap();
    let export_output = export.wait_with_output().unwrap();
    assert!(export_output.status.success());
    let blob: serde_json::Value = serde_json::from_slice(&export_output.stdout).unwrap();
    assert_eq!(blob["scheme"], "machine-key-export-v1");

    let request = json!({
        "passphrase": "correct horse battery staple",
        "blob": blob
    });
    let mut import = avault()
        .arg("key")
        .arg("import")
        .env("AVAULT_HOME", target_home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    import
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let import_output = import.wait_with_output().unwrap();
    assert!(import_output.status.success());
    assert_eq!(import_output.stdout, b"{\"ok\":true}\n");
    assert_eq!(
        fs::read(target_home.path().join("vault").join("machine.key")).unwrap(),
        source_key
    );
}

#[test]
fn key_authorize_verifies_the_existing_key_without_creating_one() {
    let home = tempfile::tempdir().unwrap();
    let vault_home = home.path().join("vault");

    let missing = avault()
        .arg("key")
        .arg("authorize")
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("master key"));
    assert!(!vault_home.join("machine.key").exists());

    seal_secret(&vault_home, "API_TOKEN", b"value");
    let authorized = avault()
        .arg("key")
        .arg("authorize")
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(authorized.status.success());
    let output: serde_json::Value = serde_json::from_slice(&authorized.stdout).unwrap();
    assert_eq!(output["ok"], true);

    let extra = avault()
        .arg("key")
        .arg("authorize")
        .arg("--force")
        .env("AVAULT_HOME", &vault_home)
        .output()
        .unwrap();
    assert!(!extra.status.success());
}

#[test]
fn key_export_requires_existing_master_key() {
    let home = tempfile::tempdir().unwrap();
    let mut export = avault()
        .arg("key")
        .arg("export")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    export
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"passphrase")
        .unwrap();
    let output = export.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(!home.path().join("vault").join("machine.key").exists());
}

#[test]
fn key_import_rejects_malformed_json() {
    let home = tempfile::tempdir().unwrap();
    let mut import = avault()
        .arg("key")
        .arg("import")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    import
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"passphrase":"secret","#)
        .unwrap();
    let output = import.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    assert!(!home.path().join("vault").join("machine.key").exists());
}

#[test]
fn refuses_group_or_world_accessible_key_file() {
    let home = tempfile::tempdir().unwrap();
    let vault_home = home.path().join("vault");
    fs::create_dir_all(&vault_home).unwrap();
    fs::set_permissions(&vault_home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(vault_home.join("machine.key"), [1u8; 32]).unwrap();
    fs::set_permissions(
        vault_home.join("machine.key"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();

    let mut export = avault()
        .arg("key")
        .arg("export")
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    export
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"passphrase")
        .unwrap();
    let output = export.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(70));
    let mode = fs::metadata(vault_home.join("machine.key"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o644);
}

#[test]
fn python_aad_reference_opens_rust_envelope_and_rust_opens_python_envelope() {
    if Command::new("python3")
        .arg("-c")
        .arg("from cryptography.hazmat.primitives.ciphers.aead import AESGCM")
        .status()
        .map(|status| !status.success())
        .unwrap_or(true)
    {
        eprintln!("python cryptography is unavailable; skipping cross-language CLI vector");
        return;
    }

    let home = tempfile::tempdir().unwrap();
    let mut seal = avault()
        .arg("seal")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    seal.stdin
        .as_mut()
        .unwrap()
        .write_all(b"rust-value")
        .unwrap();
    let seal_output = seal.wait_with_output().unwrap();
    assert!(seal_output.status.success());

    let python_open = Command::new("python3")
        .arg("-c")
        .arg(PYTHON_AAD_REFERENCE)
        .arg("open")
        .arg(home.path().join("vault").join("machine.key"))
        .arg("OPENAI_API_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(&seal_output.stdout)?;
            child.wait_with_output()
        })
        .unwrap();
    assert!(python_open.status.success());
    assert_eq!(python_open.stdout, b"rust-value");

    let python_seal = Command::new("python3")
        .arg("-c")
        .arg(PYTHON_AAD_REFERENCE)
        .arg("seal")
        .arg(home.path().join("vault").join("machine.key"))
        .arg("OPENAI_API_KEY")
        .arg("python-value")
        .stdout(Stdio::piped())
        .output()
        .unwrap();
    assert!(python_seal.status.success());

    let mut deliver = avault()
        .arg("deliver")
        .arg("run")
        .arg("--name")
        .arg("OPENAI_API_KEY")
        .arg("--env")
        .arg("SECRET_VALUE")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(r#"test "$SECRET_VALUE" = "python-value""#)
        .env("AVAULT_HOME", home.path().join("vault"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    deliver
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&python_seal.stdout)
        .unwrap();
    assert!(deliver.wait().unwrap().success());
}

#[test]
fn solana_keypair_generation_import_and_exact_message_signing() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let home = tempfile::tempdir().unwrap();
    let vault_home = home.path().join("vault");
    let generated = avault()
        .arg("keypair")
        .arg("generate")
        .arg("--name")
        .arg("SOLANA_GENERATED")
        .arg("--curve")
        .arg("ed25519")
        .env("AVAULT_HOME", &vault_home)
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let generated: serde_json::Value = serde_json::from_slice(&generated.stdout).unwrap();
    assert_eq!(generated["curve"], "ed25519");
    assert_eq!(generated["chain"], "solana");
    assert_eq!(generated["public_key"].as_str().unwrap().len(), 64);
    assert!(!generated["address"].as_str().unwrap().is_empty());
    assert!(generated["envelope"]["ciphertext"].as_str().unwrap().len() > 20);

    let seed = [7u8; 32];
    let public_key = avault_core::ed25519_public_key(&seed);
    let mut secret = Vec::from(seed);
    secret.extend_from_slice(&public_key);
    let secret_json = serde_json::to_vec(&secret).unwrap();
    let imported_json = avault()
        .arg("keypair")
        .arg("import")
        .arg("--name")
        .arg("SOLANA_IMPORTED_JSON")
        .arg("--curve")
        .arg("ed25519")
        .arg("--format")
        .arg("solana-cli-json")
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut imported_json = imported_json;
    imported_json
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&secret_json)
        .unwrap();
    let imported_json = imported_json.wait_with_output().unwrap();
    assert!(imported_json.status.success());
    let imported_json: serde_json::Value = serde_json::from_slice(&imported_json.stdout).unwrap();
    assert_eq!(imported_json["public_key"], hex::encode(public_key));
    assert_eq!(
        imported_json["address"],
        bs58::encode(public_key).into_string()
    );

    let secret_base58 = bs58::encode(&secret).into_string();
    let imported_base58 = avault()
        .arg("keypair")
        .arg("import")
        .arg("--name")
        .arg("SOLANA_IMPORTED_BASE58")
        .arg("--curve")
        .arg("ed25519")
        .arg("--format")
        .arg("base58-secret")
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut imported_base58 = imported_base58;
    imported_base58
        .stdin
        .as_mut()
        .unwrap()
        .write_all(secret_base58.as_bytes())
        .unwrap();
    let imported_base58 = imported_base58.wait_with_output().unwrap();
    assert!(imported_base58.status.success());
    let imported_base58: serde_json::Value =
        serde_json::from_slice(&imported_base58.stdout).unwrap();
    assert_eq!(imported_base58["public_key"], hex::encode(public_key));

    let message = b"serialized Solana message bytes";
    for (name, keypair) in [
        ("SOLANA_GENERATED", &generated),
        ("SOLANA_IMPORTED_JSON", &imported_json),
        ("SOLANA_IMPORTED_BASE58", &imported_base58),
    ] {
        let signed = avault()
            .arg("sign")
            .env("AVAULT_HOME", &vault_home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut signed = signed;
        signed
            .stdin
            .as_mut()
            .unwrap()
            .write_all(
                &serde_json::to_vec(&json!({
                    "name": name,
                    "key_envelope": keypair["envelope"].clone(),
                    "scheme": "ed25519",
                    "message_hex": hex::encode(message),
                }))
                .unwrap(),
            )
            .unwrap();
        let signed = signed.wait_with_output().unwrap();
        assert!(
            signed.status.success(),
            "{}",
            String::from_utf8_lossy(&signed.stderr)
        );
        let signed: serde_json::Value = serde_json::from_slice(&signed.stdout).unwrap();
        let signature =
            Signature::from_slice(&hex::decode(signed["signature"].as_str().unwrap()).unwrap())
                .unwrap();
        let public_key = hex::decode(keypair["public_key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        VerifyingKey::from_bytes(&public_key)
            .unwrap()
            .verify(message, &signature)
            .unwrap();
    }

    let bad = avault()
        .arg("sign")
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut bad = bad;
    bad.stdin
        .as_mut()
        .unwrap()
        .write_all(
            &serde_json::to_vec(&json!({
                "name": "SOLANA_GENERATED",
                "key_envelope": generated["envelope"].clone(),
                "scheme": "ed25519",
                "digest": "00".repeat(32),
            }))
            .unwrap(),
        )
        .unwrap();
    let bad = bad.wait_with_output().unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("--message-hex"));
}

#[path = "support/stdin.rs"]
mod stdin_support;

fn solana_cli_input(home: &std::path::Path, args: &[&str], input: &[u8]) -> std::process::Output {
    let mut child = avault()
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

#[test]
fn solana_signing_accepts_empty_and_maximum_message_and_rejects_invalid_inputs() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let home = tempfile::tempdir().unwrap();
    let vault_home = home.path().join("vault");
    let seed = [7u8; 32];
    let envelope = seal_secret(&vault_home, "SOLANA_KEY", &seed);
    let verifier = VerifyingKey::from_bytes(&avault_core::ed25519_public_key(&seed)).unwrap();
    for message in [
        Vec::new(),
        vec![0xab; avault_core::MAX_ED25519_MESSAGE_BYTES],
    ] {
        let output = solana_cli_input(
            &vault_home,
            &["sign"],
            &serde_json::to_vec(&json!({
                "name": "SOLANA_KEY", "key_envelope": envelope, "scheme": "ed25519",
                "message_hex": hex::encode(&message),
            }))
            .unwrap(),
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let signed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let signature =
            Signature::from_slice(&hex::decode(signed["signature"].as_str().unwrap()).unwrap())
                .unwrap();
        verifier.verify(&message, &signature).unwrap();
        assert!(signed["recovery_id"].is_null());
        assert!(verifier.verify(b"different message", &signature).is_err());
    }
    for (scheme, digest, message, error) in [
        (
            "ed25519",
            None,
            "ab".repeat(avault_core::MAX_ED25519_MESSAGE_BYTES + 1),
            "1 MiB",
        ),
        ("ed25519", None, "0".into(), "valid hex"),
        ("ed25519", None, "zz".into(), "valid hex"),
        (
            "ed25519",
            Some("00".repeat(32)),
            "ab".into(),
            "--message-hex",
        ),
        (
            "ecdsa-secp256k1-der",
            Some("00".repeat(32)),
            "ab".into(),
            "only valid for ed25519",
        ),
    ] {
        let output = solana_cli_input(
            &vault_home,
            &["sign"],
            &serde_json::to_vec(&json!({
                "name": "SOLANA_KEY", "key_envelope": envelope, "scheme": scheme,
                "digest": digest, "message_hex": message,
            }))
            .unwrap(),
        );
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(error));
    }
}

#[test]
fn solana_blind_box_import_binds_name_curve_format_and_sanitizes_errors() {
    let home = tempfile::tempdir().unwrap();
    let vault_home = home.path().join("vault");
    let pubkey = solana_cli_input(&vault_home, &["pubkey"], b"");
    assert!(pubkey.status.success());
    let pubkey: serde_json::Value = serde_json::from_slice(&pubkey.stdout).unwrap();
    let public_key = pubkey["public_key"].as_str().unwrap();
    let seed = [7u8; 32];
    let public = avault_core::ed25519_public_key(&seed);
    let mut secret = Vec::from(seed);
    secret.extend_from_slice(&public);
    for (format, plaintext) in [
        ("solana-cli-json", serde_json::to_vec(&secret).unwrap()),
        (
            "base58-secret",
            bs58::encode(&secret).into_string().into_bytes(),
        ),
    ] {
        let args = [
            "keypair",
            "import",
            "--name",
            "SOLANA_KEY",
            "--curve",
            "ed25519",
            "--format",
            format,
            "--blind-box",
        ];
        for (name, curve, bound_format, valid) in [
            ("SOLANA_KEY", "ed25519", format, true),
            ("OTHER_KEY", "ed25519", format, false),
            ("SOLANA_KEY", "secp256k1", format, false),
            ("SOLANA_KEY", "ed25519", "other-format", false),
        ] {
            let aad = blind_box_aad(TestBlindBoxAad {
                purpose: "keypair-import",
                name,
                grant_id: "",
                scheme: &format!("{curve}:{bound_format}"),
                digest: &[],
                approval_nonce: &[],
                approval_expires_at_unix: None,
                operation_hash: &[],
            });
            let blind_box = fixed_blind_box(public_key, &plaintext, &aad);
            let output =
                solana_cli_input(&vault_home, &args, &serde_json::to_vec(&blind_box).unwrap());
            assert_eq!(
                output.status.success(),
                valid,
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            if valid {
                let keypair: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(keypair["public_key"], hex::encode(public));
                assert_eq!(keypair["address"], bs58::encode(public).into_string());
            } else {
                assert!(output.stdout.is_empty());
                assert!(String::from_utf8_lossy(&output.stderr).contains("blind-box open failed"));
            }
        }
    }
    let marker = "private-key-test-marker";
    let input = format!("[7,7,7,\"{marker}\"]");
    let aad = blind_box_aad(TestBlindBoxAad {
        purpose: "keypair-import",
        name: "SOLANA_KEY",
        grant_id: "",
        scheme: "ed25519:solana-cli-json",
        digest: &[],
        approval_nonce: &[],
        approval_expires_at_unix: None,
        operation_hash: &[],
    });
    let blind_box = fixed_blind_box(public_key, input.as_bytes(), &aad);
    for (blind, bytes) in [
        (false, input.into_bytes()),
        (true, serde_json::to_vec(&blind_box).unwrap()),
        (true, format!("\"{marker}\"").into_bytes()),
    ] {
        let mut args = vec![
            "keypair",
            "import",
            "--name",
            "SOLANA_KEY",
            "--curve",
            "ed25519",
            "--format",
            "solana-cli-json",
        ];
        if blind {
            args.push("--blind-box");
        }
        let output = solana_cli_input(&vault_home, &args, &bytes);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(marker));
    }
}

#[test]
fn hd_seed_agent_delivery_rejects_standard_and_released_dek_paths() {
    let home = tempfile::tempdir().unwrap();
    let vault_home = home.path().join("vault");
    let socket = home.path().join("run/avault.sock");
    let imported = solana_cli_input(
        &vault_home,
        &[
            "keypair",
            "import",
            "--name",
            "HD_VECTOR",
            "--type",
            "hd-seed",
            "--format",
            "raw-seed",
        ],
        &[42; 64],
    );
    assert!(imported.status.success());
    let imported: serde_json::Value = serde_json::from_slice(&imported.stdout).unwrap();
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/vectors/hd_wallets.json")).unwrap();
    let dek: [u8; 32] = hex::decode(fixture["envelope"]["dek"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut agent = spawn_agent_command(&socket, 60)
        .env("AVAULT_HOME", &vault_home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, json!({"type":"pubkey"}));
    let grant = grant_protected_dek(
        &mut stream,
        pubkey["result"]["public_key"].as_str().unwrap(),
        "hd-refusal",
        "HD_VECTOR",
        &dek,
        b"hd-refusal-nonce-1",
    );
    let path = home.path().join("must-not-write");
    let mut responses = Vec::new();
    for (tier, envelope) in [
        ("standard", &imported["envelope"]),
        ("protected", &fixture["envelope"]["sealed"]),
    ] {
        let secret =
            json!({"name":"HD_VECTOR", "tier":tier, "env":"HD_VECTOR", "envelope":envelope});
        for request in [
            json!({"type":"deliver.run","grant_id":"hd-refusal","command":["must-not-start"],"secrets":[secret]}),
            json!({"type":"deliver.inject","grant_id":"hd-refusal","path":path,"format":"dotenv","secrets":[secret]}),
            json!({"type":"deliver.fetch","grant_id":"hd-refusal","auth":{"name":"HD_VECTOR","tier":tier,"envelope":envelope},"request":{
                "method":"GET","url":"http://127.0.0.1:9/","allowed_hosts":["127.0.0.1"]
            }}),
        ] {
            responses.push(agent_request(&mut stream, request));
        }
    }
    let _ = agent.kill();
    let _ = agent.wait();
    assert_eq!(grant["ok"], true, "{grant}");
    assert!(!path.exists());
    for response in responses {
        assert_eq!(response["ok"], false, "{response}");
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains("unsupported wrap scheme"),
            "{response}"
        );
        assert!(response.get("result").is_none());
    }
}

#[test]
fn hd_seed_blind_box_import_binds_name_type_format_purpose_and_exact_length() {
    let home = tempfile::tempdir().unwrap();
    let vault_home = home.path().join("vault");
    let output = solana_cli_input(&vault_home, &["pubkey"], b"");
    assert!(output.status.success());
    let public: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let args = [
        "keypair",
        "import",
        "--name",
        "HD_SEED",
        "--type",
        "hd-seed",
        "--format",
        "raw-seed",
        "--blind-box",
    ];
    let raw = solana_cli_input(&vault_home, &args[..args.len() - 1], &[42; 64]);
    assert!(raw.status.success());
    let expected: serde_json::Value = serde_json::from_slice(&raw.stdout).unwrap();
    for (name, scheme, purpose, length, valid) in [
        ("HD_SEED", "hd-seed:raw-seed", "keypair-import", 64, true),
        ("OTHER", "hd-seed:raw-seed", "keypair-import", 64, false),
        ("HD_SEED", "ed25519:raw-seed", "keypair-import", 64, false),
        ("HD_SEED", "hd-seed:seed-hex", "keypair-import", 64, false),
        ("HD_SEED", "hd-seed:raw-seed", "seal", 64, false),
        ("HD_SEED", "hd-seed:raw-seed", "keypair-import", 32, false),
        ("HD_SEED", "hd-seed:raw-seed", "keypair-import", 65, false),
    ] {
        // Independently assemble the browser AAD, not the production context helper.
        let aad = blind_box_aad(TestBlindBoxAad {
            purpose,
            name,
            grant_id: "",
            scheme,
            digest: &[],
            approval_nonce: &[],
            approval_expires_at_unix: None,
            operation_hash: &[],
        });
        let blind = fixed_blind_box(
            public["public_key"].as_str().unwrap(),
            &vec![42; length],
            &aad,
        );
        for extended in [false, true] {
            let mut requested_args = args.to_vec();
            if extended {
                requested_args.extend(["--profile", "bitcoin-address-types-v1"]);
            }
            let output = solana_cli_input(
                &vault_home,
                &requested_args,
                &serde_json::to_vec(&blind).unwrap(),
            );
            assert_eq!(
                output.status.success(),
                valid,
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            if valid {
                let imported: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(imported["type"], "hd-seed");
                if extended {
                    assert_eq!(imported["profile"], "bitcoin-address-types-v1");
                    let request = json!({"name":"HD_SEED","key_envelope":imported["envelope"],"profile":"bitcoin-address-types-v1"});
                    let derived = solana_cli_input(
                        &vault_home,
                        &["keypair", "derive-public"],
                        request.to_string().as_bytes(),
                    );
                    assert!(derived.status.success());
                    let derived: serde_json::Value =
                        serde_json::from_slice(&derived.stdout).unwrap();
                    assert_eq!(derived["accounts"], imported["accounts"]);
                    assert!(derived.get("envelope").is_none());
                    for i in 0..20 {
                        for field in ["account", "evm", "bitcoin", "solana"] {
                            assert_eq!(
                                imported["accounts"][i][field],
                                expected["accounts"][i][field]
                            );
                        }
                    }
                } else {
                    assert_eq!(imported["accounts"], expected["accounts"]);
                    assert!(imported.get("profile").is_none());
                }
            } else {
                assert!(output.stdout.is_empty());
            }
        }
    }
    let marker = b"never-echo-this-seed-input";
    let output = solana_cli_input(&vault_home, &args, &serde_json::to_vec(marker).unwrap());
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("never-echo"));
}

#[test]
fn solana_protected_grants_and_signatures_are_refused_before_key_open() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("run").join("avault.sock");
    let mut agent = spawn_agent_command(&socket, 60)
        .env("AVAULT_HOME", tmp.path().join("vault"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stream = connect_agent(&socket);
    // Intentionally invalid ciphertext proves refusal happens before any open.
    let grant = agent_request(
        &mut stream,
        json!({
            "type": "grant", "grant_id": "solana-denied", "purpose": "sign", "ttl_secs": 60,
            "deks": [{"name": "SOLANA_KEY", "scheme": "ed25519", "digest": "00".repeat(32),
                "dek_blindbox": {"scheme": "invalid", "enc": "", "ct": ""},
                "approval": approval_json(b"solana-approval01", future_expiry())}]
        }),
    );
    let sign = agent_request(
        &mut stream,
        json!({
            "type": "sign", "grant_id": "solana-denied", "name": "SOLANA_KEY",
            "key_envelope": {"ciphertext": "", "nonce": "", "wrap_meta": ""},
            "scheme": "ed25519", "digest": "00".repeat(32),
        }),
    );
    let _ = agent.kill();
    let _ = agent.wait();
    for response in [grant, sign] {
        assert_eq!(response["ok"], false);
        assert!(response["error"]
            .as_str()
            .unwrap()
            .contains("protected ed25519 signing is not supported"));
        assert!(response["result"].is_null());
    }
}

#[cfg(unix)]
#[test]
fn agent_exits_cleanly_when_socket_is_unlinked() {
    let dir = tempfile::tempdir().unwrap();
    let run_dir = dir.path().join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let socket = run_dir.join("avault.sock");
    let mut agent = spawn_agent(&socket, 3600);
    let mut stream = connect_agent(&socket);
    let pubkey = agent_request(&mut stream, serde_json::json!({"type": "pubkey"}));
    assert_eq!(pubkey["ok"], true, "{pubkey}");
    drop(stream);

    // Unlink the socket path: the orphaned agent must detect socket loss and exit cleanly.
    std::fs::remove_file(&socket).unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let status = loop {
        if let Some(status) = agent.try_wait().unwrap() {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "agent did not exit after its socket was unlinked"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert!(
        status.success(),
        "expected clean exit 0 after socket unlink, got {status}"
    );
}

#[cfg(unix)]
#[test]
fn superseded_agent_exits_cleanly_without_touching_replacement_socket() {
    let dir = tempfile::tempdir().unwrap();
    let run_dir = dir.path().join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let socket = run_dir.join("avault.sock");
    let mut old_agent = spawn_agent(&socket, 3600);
    let mut stream1 = connect_agent(&socket);
    let pub1 = agent_request(&mut stream1, serde_json::json!({"type": "pubkey"}));
    assert_eq!(pub1["ok"], true, "{pub1}");
    let fp1 = pub1["result"]["fingerprint"].as_str().unwrap().to_string();
    drop(stream1);

    // Simulate rotation: unlink the socket and immediately start a replacement agent on the same path.
    std::fs::remove_file(&socket).unwrap();
    let mut new_agent = spawn_agent(&socket, 3600);
    let mut stream2 = connect_agent(&socket);
    let pub2 = agent_request(&mut stream2, serde_json::json!({"type": "pubkey"}));
    assert_eq!(pub2["ok"], true, "{pub2}");
    let fp2 = pub2["result"]["fingerprint"].as_str().unwrap().to_string();
    assert_ne!(fp1, fp2);
    drop(stream2);

    // Old superseded agent must exit cleanly with status 0.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let status = loop {
        if let Some(status) = old_agent.try_wait().unwrap() {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "superseded agent did not exit after replacement agent bound the socket"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert!(
        status.success(),
        "expected clean exit 0 for superseded agent, got {status}"
    );

    // Replacement agent and its socket must remain intact and responsive.
    assert!(new_agent.try_wait().unwrap().is_none());
    let mut stream3 = UnixStream::connect(&socket).unwrap();
    let pub3 = agent_request(&mut stream3, serde_json::json!({"type": "pubkey"}));
    assert_eq!(pub3["ok"], true, "{pub3}");
    assert_eq!(pub3["result"]["fingerprint"].as_str().unwrap(), fp2);
    drop(stream3);

    let _ = new_agent.kill();
    let _ = new_agent.wait();
}

#[cfg(unix)]
#[test]
fn superseded_agent_exits_promptly_even_with_idle_open_client_connection() {
    let dir = tempfile::tempdir().unwrap();
    let run_dir = dir.path().join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let socket = run_dir.join("avault.sock");
    let mut agent = spawn_agent(&socket, 3600);
    let mut kept_open = connect_agent(&socket);
    let pubkey = agent_request(&mut kept_open, serde_json::json!({"type": "pubkey"}));
    assert_eq!(pubkey["ok"], true, "{pubkey}");

    // Keep the authenticated stream open while unlinking the socket.
    // The worker blocked in read_exact_agent must wake up on shutdown rather than
    // holding Arc<AgentShared> across the full 6-second read timeout.
    std::fs::remove_file(&socket).unwrap();

    let started = std::time::Instant::now();
    let deadline = started + std::time::Duration::from_secs(3);
    let status = loop {
        if let Some(status) = agent.try_wait().unwrap() {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "agent did not exit promptly while an idle client connection remained open"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert!(
        status.success(),
        "expected clean exit 0 with idle open client, got {status}"
    );
    drop(kept_open);
}

const PYTHON_AAD_REFERENCE: &str = r#"
import base64, json, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

scheme = "machine-aesgcm-v1"
version = 1

def b64(raw):
    return base64.b64encode(raw).decode("ascii")

def unb64(text):
    return base64.b64decode(text.encode("ascii"))

def aad(name):
    return name.encode() + scheme.encode() + bytes([version])

mode, key_path, name = sys.argv[1:4]
master = open(key_path, "rb").read()
if mode == "open":
    sealed = json.load(sys.stdin)
    meta = json.loads(sealed["wrap_meta"])
    dek = AESGCM(master).decrypt(unb64(meta["dek_nonce"]), unb64(meta["wrapped_dek"]), None)
    value = AESGCM(dek).decrypt(unb64(sealed["nonce"]), unb64(sealed["ciphertext"]), aad(name))
    sys.stdout.buffer.write(value)
elif mode == "seal":
    value = sys.argv[4].encode()
    dek = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, value, aad(name))
    dek_nonce = os.urandom(12)
    wrapped_dek = AESGCM(master).encrypt(dek_nonce, dek, None)
    print(json.dumps({
        "ciphertext": b64(ciphertext),
        "nonce": b64(nonce),
        "wrap_meta": json.dumps({
            "v": version,
            "scheme": scheme,
            "wrapped_dek": b64(wrapped_dek),
            "dek_nonce": b64(dek_nonce),
        }),
    }))
else:
    raise SystemExit(2)
"#;
