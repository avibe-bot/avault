//! `avault` — the binary. Avibe's only path to key material.
//!
//! One-shot CLI: control via argv/JSON, bulk blobs via stdin, results via stdout.

mod browser_channel;
#[cfg(unix)]
mod delivery;
#[cfg(unix)]
use delivery::Delivery;
mod mail;
#[cfg(unix)]
mod source;
mod system;

use anyhow::{anyhow, bail, Context};
#[cfg(unix)]
use avault_core::BlindBoxKeypair;
use avault_core::{
    generate_totp_at, BlindBox, BlindBoxContext, ExportBlob, LocalSignerProvider, Sealed,
    SecretGeneration, SignatureScheme, SignerProvider, TotpSpec,
};
#[cfg(unix)]
use avault_store::BootInstant;
use avault_store::{Backend, MasterKey, PassphraseFileStore};
#[cfg(unix)]
use base64::engine::general_purpose::STANDARD as B64;
#[cfg(unix)]
use base64::Engine;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::collections::HashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::str::FromStr;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(unix)]
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
#[cfg(unix)]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

const MAX_STDIN_SECRET_BYTES: usize = 1024 * 1024;
const MAX_STDIN_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;
const MAX_STDIN_SIGN_REQUEST_BYTES: usize =
    MAX_STDIN_ENVELOPE_BYTES + (2 * avault_core::MAX_ED25519_MESSAGE_BYTES) + 128 * 1024;
const MAX_STDIN_PASSPHRASE_BYTES: usize = 64 * 1024;
const STDIN_READ_CHUNK_BYTES: usize = 8192;
/// A `verify` request is a few hundred bytes: three short hex strings and a scheme name.
const MAX_VERIFY_REQUEST_BYTES: usize = 4096;
/// One small typed envelope plus its record name and public-response profile.
const MAX_DERIVE_PUBLIC_REQUEST_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const MAX_AGENT_FRAME_BYTES: usize = 2 * 1024 * 1024;
#[cfg(unix)]
const MAX_AGENT_RUN_SECRETS: usize = 1024;
#[cfg(unix)]
const MAX_AGENT_RUN_ENV_NAME_BYTES: usize = 4096;
#[cfg(unix)]
const AGENT_RUN_HELPER_MAGIC: &[u8] = b"avault-agent-run-env-v1\0";
const FETCH_CONNECT_TIMEOUT_SECS: u64 = 10;
const FETCH_TOTAL_TIMEOUT_SECS: u64 = 30;
const MAX_FETCH_BODY_BYTES: usize = 8 * 1024 * 1024;
#[cfg(unix)]
const DEFAULT_AGENT_GRANT_TTL_SECS: u64 = 300;
#[cfg(unix)]
const MAX_AGENT_GRANT_TTL_SECS: u64 = 24 * 60 * 60;
#[cfg(unix)]
const DEFAULT_AGENT_IDLE_TIMEOUT_SECS: u64 = 300;
#[cfg(unix)]
const AGENT_POLL_INTERVAL: Duration = Duration::from_millis(200);
#[cfg(unix)]
const MAX_AGENT_READ_TIMEOUTS: u8 = 30;
#[cfg(unix)]
const MAX_AGENT_CONNECTIONS: usize = 64;
#[cfg(unix)]
const MIN_APPROVAL_NONCE_BYTES: usize = 16;
#[cfg(unix)]
const MAX_APPROVAL_NONCE_BYTES: usize = 128;
const FETCH_REDACTION: &str = "[avault-redacted]";
const MAX_TOTP_MIN_TTL_SECS: u64 = 60;
const MAX_TOTP_BATCH_WAIT_SECS: u64 = 120;
const MAX_TOTP_WAIT_ITERATIONS: usize = 64;
const MAX_REBOX_ITEMS: usize = 128;
const MAX_REBOX_REQUEST_ID_LEN: usize = 128;

const USAGE: &str = "\
avault — Avibe Vaults custody core

USAGE:
    avault [--store auto|keychain|tpm|file|file-passphrase] COMMAND ...
    avault seal --name NAME
    avault seal --name NAME --blind-box
    avault system seal --key sys.im.example.default.token < value
    avault system unseal --key sys.im.example.default.token < envelope.json
    avault browser-channel provision < browser-key-request.json
    avault browser-channel respond < browser-handshake-request.json
    avault mail provision
    avault mail attest
    avault mail seal
    avault mail open
    avault mail seal-piece
    avault mail open-piece
    avault generate-secret --name NAME --type password --length N [--no-digits] [--no-symbols] [--no-lookalikes]
    avault generate-secret --name NAME --type hex|base64 --bytes N
    avault deliver run --name NAME --env VAR [--envelope-file PATH] -- COMMAND [ARGS...]
    avault deliver run -- COMMAND [ARGS...] < run-secrets.json
    avault deliver fetch < fetch-request.json
    avault deliver inject < inject-request.json
    avault key export
    avault key import [--force]
    avault key authorize
    avault keypair generate --name NAME --curve ed25519|secp256k1
    avault keypair import --name NAME --curve ed25519 --format solana-cli-json|base58-secret [--blind-box]
    avault keypair import --name NAME --type hd-seed --format raw-seed [--blind-box] [--profile bitcoin-address-types-v1]
    avault keypair derive-public < derive-public-request.json
    avault pubkey
    avault sign < sign-request.json
    avault totp < totp-request.json
    avault rebox < rebox-request.json
    avault rebox-key < rebox-key-request.json
    avault verify < verify-request.json
    avault source helper
    avault agent [--store auto|keychain|tpm|file|file-passphrase] [--unlock] [--socket PATH] [--idle-timeout-secs SECS]
    avault version

P1 reads secret values, envelopes, and passphrases from stdin. Plaintext never belongs in argv.
deliver fetch requires request.allowed_hosts before attaching a credential.
auto uses macOS Keychain on macOS, Linux TPM when available, and the file store elsewhere.
file-passphrase is opt-in. Its unlock passphrase is read from the first stdin line.
Only `key authorize` may show macOS Keychain UI; run it when another command asks for it
with exit status 77 (keychain_authorization_required).

verify checks a public signature and is keyless: it reads no key, store, or passphrase
(--store and AVAULT_STORE are parsed but never used) and returns no private material.
stdin is one JSON request:
    {\"scheme\":\"ecdsa-secp256k1-der\",\"public_key\":\"<hex SEC1 point, 33 or 65 bytes>\",
     \"digest\":\"<hex, exactly 32 bytes>\",\"signature\":\"<hex DER ECDSA signature>\"}
stdout is {\"valid\":true} with exit status 0, or {\"valid\":false} with exit status 1 when the
request is well formed but the signature does not verify. A malformed request exits 70.
It says only whether the signature matches; trusting the key and computing the digest are
the caller's job.
";

/// Error code for "macOS Keychain needs `avault key authorize`". The one-shot CLI exits with
/// [`EXIT_KEYCHAIN_AUTHORIZATION_REQUIRED`] and the resident agent puts it in the error frame's
/// `code`, so callers act on it without parsing message text (DESIGN Appendix C).
const KEYCHAIN_AUTHORIZATION_REQUIRED: &str = "keychain_authorization_required";
/// One-shot exit status for [`KEYCHAIN_AUTHORIZATION_REQUIRED`] (`EX_NOPERM`).
const EXIT_KEYCHAIN_AUTHORIZATION_REQUIRED: u8 = 77;
/// One-shot exit status for every other avault failure (`EX_SOFTWARE`).
const EXIT_FAILURE: u8 = 70;
/// `verify` exit status for a well-formed request whose signature does not verify. Exit
/// status 0 therefore always means "verified", also for a caller that never reads stdout.
const EXIT_VERIFY_INVALID: u8 = 1;

fn main() -> ExitCode {
    match run(env::args_os().skip(1).collect()) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("avault: {err:#}");
            ExitCode::from(error_exit_status(&err))
        }
    }
}

/// The stable code of an error that callers are expected to act on, if it has one.
fn error_code(err: &anyhow::Error) -> Option<&'static str> {
    avault_store::is_keychain_authorization_required(err).then_some(KEYCHAIN_AUTHORIZATION_REQUIRED)
}

fn error_exit_status(err: &anyhow::Error) -> u8 {
    match error_code(err) {
        Some(KEYCHAIN_AUTHORIZATION_REQUIRED) => EXIT_KEYCHAIN_AUTHORIZATION_REQUIRED,
        _ => EXIT_FAILURE,
    }
}

// Stdin/Stdout's global buffered readers/writers may retain a copy of a credential even
// after a read/flush. Use unbuffered handles for this plaintext pipe protocol (also binary
// on Windows); only our own zeroizing buffers should stage the value.
#[cfg(unix)]
fn unbuffered(handle: impl std::os::fd::AsFd) -> io::Result<fs::File> {
    Ok(fs::File::from(handle.as_fd().try_clone_to_owned()?))
}
#[cfg(windows)]
fn unbuffered(handle: impl std::os::windows::io::AsHandle) -> io::Result<fs::File> {
    Ok(fs::File::from(handle.as_handle().try_clone_to_owned()?))
}

fn run(args: Vec<OsString>) -> anyhow::Result<u8> {
    avault_store::harden_process_memory();
    let (config, args) = parse_global_options(args)?;
    let mut stdin = io::stdin();

    let Some(cmd) = args.first().and_then(|s| s.to_str()) else {
        print!("{USAGE}");
        return Ok(0);
    };

    match cmd {
        "version" | "--version" | "-V" => {
            println!("avault {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(0)
        }
        "system" => system::command(&args[1..], &config),
        "browser-channel" => browser_channel::command(&args[1..], &config),
        "mail" => mail::command(&args[1..], &config),
        "seal" => seal_cmd(&args[1..], &config, &mut stdin),
        "generate-secret" => generate_secret_cmd(&args[1..], &config, &mut stdin),
        "deliver" => deliver_cmd(&args[1..], &config, &mut stdin),
        "key" => key_cmd(&args[1..], &config, &mut stdin),
        "keypair" => keypair_cmd(&args[1..], &config, &mut stdin),
        "pubkey" => pubkey_cmd(&args[1..], &config, &mut stdin),
        "sign" => sign_cmd(&args[1..], &config, &mut stdin),
        "totp" => totp_cmd(&args[1..], &config, &mut stdin),
        "rebox" => rebox_cmd(&args[1..], &config, &mut stdin),
        "rebox-key" => rebox_key_cmd(&args[1..], &config, &mut stdin),
        // Keyless: `verify` is not given the store selection, so it cannot reach a store.
        "verify" => verify_cmd(&args[1..], &mut stdin),
        "source" if args.len() == 2 && args[1] == "helper" => {
            let sha256 = op_helper_pin();
            let file = sha256.map(op_helper_file);
            println!("{}", serde_json::json!({"file":file,"sha256":sha256}));
            Ok(0)
        }
        "agent" => agent_cmd(&args[1..], &config, &mut stdin),
        #[cfg(unix)]
        "__agent-run-helper" => agent_run_helper_cmd(&args[1..], &mut stdin),
        other => {
            eprintln!("avault: unknown command '{other}'\n");
            print!("{USAGE}");
            Ok(64)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CliConfig {
    store: StoreSelection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoreSelection {
    Auto,
    Keychain,
    Tpm,
    File,
    FilePassphrase,
}

impl StoreSelection {
    fn parse(value: &str) -> anyhow::Result<Self> {
        match value {
            "auto" => Ok(Self::Auto),
            "keychain" => Ok(Self::Keychain),
            "tpm" | "tpm2" => Ok(Self::Tpm),
            "file" => Ok(Self::File),
            "file-passphrase" | "file+passphrase" | "passphrase" => Ok(Self::FilePassphrase),
            _ => bail!("unknown store backend"),
        }
    }
}

enum StoreUnlock {
    Standard(Backend),
    FilePassphrase(Zeroizing<Vec<u8>>),
}

fn parse_global_options(args: Vec<OsString>) -> anyhow::Result<(CliConfig, Vec<OsString>)> {
    let mut store = match env::var("AVAULT_STORE") {
        Ok(value) => StoreSelection::parse(&value)?,
        Err(env::VarError::NotPresent) => StoreSelection::Auto,
        Err(env::VarError::NotUnicode(_)) => bail!("AVAULT_STORE must be valid UTF-8"),
    };
    let mut index = 0;
    while index < args.len() {
        let Some(flag) = args[index].to_str() else {
            break;
        };
        match flag {
            "--store" => {
                let value = args
                    .get(index + 1)
                    .and_then(|s| s.to_str())
                    .context("--store requires a value")?;
                store = StoreSelection::parse(value)?;
                index += 2;
            }
            _ => break,
        }
    }
    Ok((CliConfig { store }, args[index..].to_vec()))
}

fn read_store_unlock(config: &CliConfig, input: &mut impl Read) -> anyhow::Result<StoreUnlock> {
    match config.store {
        StoreSelection::Auto => Ok(StoreUnlock::Standard(Backend::Auto)),
        StoreSelection::Keychain => Ok(StoreUnlock::Standard(Backend::Keychain)),
        StoreSelection::Tpm => Ok(StoreUnlock::Standard(Backend::Tpm)),
        StoreSelection::File => Ok(StoreUnlock::Standard(Backend::File)),
        StoreSelection::FilePassphrase => Ok(StoreUnlock::FilePassphrase(
            read_passphrase_line(input).context("failed to read store passphrase from stdin")?,
        )),
    }
}

fn load_existing_master_from_unlock(unlock: &StoreUnlock) -> anyhow::Result<MasterKey> {
    match unlock {
        StoreUnlock::Standard(backend) => avault_store::load_master_key(*backend),
        StoreUnlock::FilePassphrase(passphrase) => {
            avault_store::load_passphrase_master_key(passphrase.as_slice())
                .context("failed to unlock passphrase master key")
        }
    }
}

fn load_or_create_master_from_unlock(unlock: &StoreUnlock) -> anyhow::Result<MasterKey> {
    match unlock {
        StoreUnlock::Standard(backend) => avault_store::load_or_create_master_key(*backend),
        StoreUnlock::FilePassphrase(passphrase) => {
            avault_store::load_or_create_passphrase_master_key(passphrase.as_slice())
                .context("failed to unlock passphrase master key")
        }
    }
}

fn import_master_with_unlock(
    unlock: &StoreUnlock,
    key: &[u8; avault_store::MASTER_KEY_BYTES],
    force: bool,
) -> anyhow::Result<()> {
    match unlock {
        StoreUnlock::Standard(backend) => avault_store::import_master_key(*backend, key, force),
        StoreUnlock::FilePassphrase(passphrase) => {
            PassphraseFileStore::new(avault_store::default_passphrase_master_key_path()?)
                .import(key, passphrase.as_slice(), force)
                .context("failed to store imported passphrase master key")
        }
    }
}

fn seal_cmd(args: &[OsString], config: &CliConfig, input: &mut impl Read) -> anyhow::Result<u8> {
    let options = parse_seal_options(args)?;
    let unlock = read_store_unlock(config, input)?;
    let (sealed, mut value) = if options.blind_box {
        let input = read_json_input(input, "failed to read blind-box JSON from stdin")?;
        let blind_box: BlindBox =
            serde_json::from_slice(input.as_slice()).context("blind-box JSON is invalid")?;
        let master = load_existing_master_from_unlock(&unlock)?;
        let keypair = avault_core::derive_blind_box_keypair_from_master(master.as_bytes());
        let value = keypair
            .open(&blind_box, &BlindBoxContext::seal(&options.name))
            .context("blind-box open failed")?;
        drop(keypair);
        let sealed = avault_core::seal(master.as_bytes(), &options.name, value.as_slice())
            .context("seal failed")?;
        drop(master);
        (sealed, value)
    } else {
        let value = read_stdin_zeroizing_from(input)
            .context("failed to read plaintext value from stdin")?;
        let master = load_or_create_master_from_unlock(&unlock)?;
        let sealed = avault_core::seal(master.as_bytes(), &options.name, value.as_slice())
            .context("seal failed")?;
        drop(master);
        (sealed, value)
    };
    value.zeroize();
    drop(unlock);
    serde_json::to_writer(io::stdout(), &sealed).context("failed to write envelope JSON")?;
    println!();
    Ok(0)
}

#[derive(Debug)]
struct SealOptions {
    name: String,
    blind_box: bool,
}

fn parse_seal_options(args: &[OsString]) -> anyhow::Result<SealOptions> {
    let mut name = None;
    let mut blind_box = false;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index]
            .to_str()
            .context("seal options must be valid UTF-8")?;
        match flag {
            "--name" => {
                if name.is_some() {
                    bail!("--name was provided more than once");
                }
                let value = args
                    .get(index + 1)
                    .and_then(|s| s.to_str())
                    .context("--name requires a value")?;
                name = Some(value.to_string());
                index += 2;
            }
            "--blind-box" => {
                if blind_box {
                    bail!("--blind-box was provided more than once");
                }
                blind_box = true;
                index += 1;
            }
            other => bail!("unknown seal option: {other}"),
        }
    }
    Ok(SealOptions {
        name: name.context("--name is required")?,
        blind_box,
    })
}

#[derive(Debug)]
struct GenerateSecretOptions {
    name: String,
    recipe: SecretGeneration,
}

fn generate_secret_cmd(
    args: &[OsString],
    config: &CliConfig,
    input: &mut impl Read,
) -> anyhow::Result<u8> {
    // Parse and validate the complete recipe before unlocking or creating the master key. An
    // invalid request therefore cannot create a store record or produce partial output.
    let options = parse_generate_secret_options(args)?;
    let unlock = read_store_unlock(config, input)?;
    let master = load_or_create_master_from_unlock(&unlock)?;
    let sealed =
        avault_core::generate_sealed_secret(master.as_bytes(), &options.name, options.recipe)
            .context("secret generation or seal failed")?;
    drop(master);
    drop(unlock);
    serde_json::to_writer(io::stdout(), &sealed).context("failed to write envelope JSON")?;
    println!();
    Ok(0)
}

fn parse_generate_secret_options(args: &[OsString]) -> anyhow::Result<GenerateSecretOptions> {
    let mut name = None;
    let mut secret_type = None;
    let mut length = None;
    let mut bytes = None;
    let mut no_digits = false;
    let mut no_symbols = false;
    let mut no_lookalikes = false;
    let mut index = 0;

    while index < args.len() {
        let flag = args[index]
            .to_str()
            .context("generate-secret options must be valid UTF-8")?;
        match flag {
            "--name" => {
                if name.is_some() {
                    bail!("--name was provided more than once");
                }
                let value = args
                    .get(index + 1)
                    .and_then(|s| s.to_str())
                    .context("--name requires a value")?;
                name = Some(value.to_string());
                index += 2;
            }
            "--type" => {
                if secret_type.is_some() {
                    bail!("--type was provided more than once");
                }
                let value = args
                    .get(index + 1)
                    .and_then(|s| s.to_str())
                    .context("--type requires a value")?;
                secret_type = Some(value.to_string());
                index += 2;
            }
            "--length" => {
                if length.is_some() {
                    bail!("--length was provided more than once");
                }
                let value = args
                    .get(index + 1)
                    .and_then(|s| s.to_str())
                    .context("--length requires a value")?;
                length = Some(
                    value
                        .parse::<usize>()
                        .with_context(|| "--length must be a decimal integer")?,
                );
                index += 2;
            }
            "--bytes" => {
                if bytes.is_some() {
                    bail!("--bytes was provided more than once");
                }
                let value = args
                    .get(index + 1)
                    .and_then(|s| s.to_str())
                    .context("--bytes requires a value")?;
                bytes = Some(
                    value
                        .parse::<usize>()
                        .with_context(|| "--bytes must be a decimal integer")?,
                );
                index += 2;
            }
            "--no-digits" => {
                if no_digits {
                    bail!("--no-digits was provided more than once");
                }
                no_digits = true;
                index += 1;
            }
            "--no-symbols" => {
                if no_symbols {
                    bail!("--no-symbols was provided more than once");
                }
                no_symbols = true;
                index += 1;
            }
            "--no-lookalikes" => {
                if no_lookalikes {
                    bail!("--no-lookalikes was provided more than once");
                }
                no_lookalikes = true;
                index += 1;
            }
            other => bail!("unknown generate-secret option: {other}"),
        }
    }

    let secret_type = secret_type.context("--type is required")?;
    let recipe = match secret_type.as_str() {
        "password" => {
            if bytes.is_some() {
                bail!("password type does not accept --bytes");
            }
            let length = length.context("password type requires --length")?;
            if !(8..=128).contains(&length) {
                bail!("password length must be between 8 and 128");
            }
            SecretGeneration::Password {
                length,
                digits: !no_digits,
                symbols: !no_symbols,
                no_lookalikes,
            }
        }
        "hex" | "base64" => {
            if length.is_some() {
                bail!("{secret_type} type does not accept --length");
            }
            if no_digits || no_symbols || no_lookalikes {
                bail!("{secret_type} type does not accept password flags");
            }
            let bytes = bytes.with_context(|| format!("{secret_type} type requires --bytes"))?;
            if !(16..=64).contains(&bytes) {
                bail!("{secret_type} byte count must be between 16 and 64");
            }
            if secret_type == "hex" {
                SecretGeneration::Hex { bytes }
            } else {
                SecretGeneration::Base64 { bytes }
            }
        }
        other => bail!("unsupported secret type '{other}'; expected password, hex, or base64"),
    };

    Ok(GenerateSecretOptions {
        name: name.context("--name is required")?,
        recipe,
    })
}

#[derive(Debug, Serialize)]
struct PubkeyOutput {
    public_key: String,
    fingerprint: String,
}

fn pubkey_cmd(args: &[OsString], config: &CliConfig, input: &mut impl Read) -> anyhow::Result<u8> {
    if !args.is_empty() {
        bail!("pubkey takes no options");
    }
    let unlock = read_store_unlock(config, input)?;
    let master = load_or_create_master_from_unlock(&unlock)?;
    let keypair = avault_core::derive_blind_box_keypair_from_master(master.as_bytes());
    let output = PubkeyOutput {
        public_key: keypair.public_key_b64(),
        fingerprint: keypair.fingerprint_hex(),
    };
    drop(keypair);
    drop(master);
    drop(unlock);
    serde_json::to_writer(io::stdout(), &output).context("failed to write pubkey JSON")?;
    println!();
    Ok(0)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignInput {
    name: String,
    key_envelope: Sealed,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    message_hex: Option<String>,
    #[serde(default)]
    scheme: Option<String>,
    #[serde(default)]
    derivation: Option<DerivationInput>,
    #[serde(default)]
    dek_blindbox: Option<BlindBox>,
    #[serde(default)]
    approval: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DerivationInput {
    chain: String,
    #[serde(default)]
    account: u32,
    #[serde(default, deserialize_with = "present_string")]
    address_type: Option<String>,
}

// Optional means absent, not an explicitly null/malformed new selector.
fn present_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

#[derive(Debug, Serialize)]
struct SignOutput {
    signature: String,
    recovery_id: Option<u8>,
}

fn sign_cmd(args: &[OsString], config: &CliConfig, input: &mut impl Read) -> anyhow::Result<u8> {
    if !args.is_empty() {
        bail!("sign reads its JSON request from stdin and takes no options");
    }
    let unlock = read_store_unlock(config, input)?;
    let input = read_sign_json_input(input)?;
    let request: SignInput =
        serde_json::from_slice(input.as_slice()).context("sign JSON is invalid")?;
    let (scheme, derivation) = validate_sign_request(&request)?;
    let (digest, message) = match scheme {
        SignatureScheme::Ed25519 => {
            if request.digest.is_some() {
                bail!("--digest is not valid for ed25519; use --message-hex");
            }
            let message_hex = request
                .message_hex
                .as_deref()
                .context("ed25519 requires message_hex")?;
            (None, Some(decode_hex_message(message_hex)?))
        }
        _ => {
            if request.message_hex.is_some() {
                bail!("message_hex is only valid for ed25519");
            }
            let digest = request.digest.as_deref().context("digest is required")?;
            (Some(decode_hex_32(digest, "digest")?), None)
        }
    };

    reject_one_shot_protected_fields(request.dek_blindbox.as_ref(), request.approval.as_ref())?;
    let envelope_kind = avault_core::envelope_kind(&request.key_envelope)?;
    match (envelope_kind, derivation.is_some()) {
        (avault_core::EnvelopeKind::Legacy, true) => {
            bail!("legacy keypairs do not accept derivation")
        }
        (avault_core::EnvelopeKind::HdSeed, false) => {
            bail!("HD seed signing requires derivation")
        }
        _ => {}
    }
    let master = load_existing_master_from_unlock(&unlock)?;
    let key_plaintext = if derivation.is_some() {
        avault_core::open_hd_seed(master.as_bytes(), &request.name, &request.key_envelope)
            .context("HD seed envelope open failed")?
    } else {
        avault_core::open(master.as_bytes(), &request.name, &request.key_envelope)
            .context("key envelope open failed")?
    };
    drop(master);
    drop(unlock);
    let private_key = if let Some(derivation) = derivation {
        let seed = zeroizing_vec_to_seed64(key_plaintext)?;
        avault_core::derive_hd_private_key_with_address_type(
            &seed,
            derivation.chain,
            derivation.account,
            derivation.address_type,
        )
        .context("HD seed derivation failed")?
    } else {
        zeroizing_vec_to_key32(key_plaintext, "signing key")?
    };
    let output = match (digest, message) {
        (Some(digest), None) => sign_digest_with_private_key(scheme, &digest, private_key)?,
        (None, Some(message)) => sign_message_with_private_key(scheme, &message, private_key)?,
        _ => unreachable!("scheme input validation must select one signing input"),
    };
    serde_json::to_writer(io::stdout(), &output).context("failed to write signature JSON")?;
    println!();
    Ok(0)
}

#[derive(Debug, Clone, Copy)]
struct ValidatedDerivation {
    chain: avault_core::HdChain,
    account: u32,
    address_type: Option<avault_core::BitcoinAddressType>,
    scheme: SignatureScheme,
}

fn validate_sign_request(
    request: &SignInput,
) -> anyhow::Result<(SignatureScheme, Option<ValidatedDerivation>)> {
    let derivation = request
        .derivation
        .as_ref()
        .map(|input| -> anyhow::Result<ValidatedDerivation> {
            let chain = avault_core::HdChain::from_str(&input.chain)?;
            avault_core::validate_account(input.account)?;
            let address_type = input
                .address_type
                .as_deref()
                .map(avault_core::BitcoinAddressType::from_str)
                .transpose()?;
            let scheme = chain.signing_scheme_for(address_type)?;
            Ok(ValidatedDerivation {
                chain,
                account: input.account,
                address_type,
                scheme,
            })
        })
        .transpose()?;
    let scheme = match (&request.scheme, derivation) {
        (Some(name), _) => SignatureScheme::from_str(name)?,
        (None, Some(derivation)) => derivation.scheme,
        (None, None) => bail!("scheme is required"),
    };
    if let Some(derivation) = derivation {
        if scheme != derivation.scheme {
            bail!("signing scheme does not match derivation chain");
        }
    }
    Ok((scheme, derivation))
}

#[cfg(unix)]
fn sign_digest_with_key(
    scheme: SignatureScheme,
    digest: &[u8; 32],
    key_plaintext: Zeroizing<Vec<u8>>,
) -> anyhow::Result<SignOutput> {
    let private_key = zeroizing_vec_to_key32(key_plaintext, "signing key")?;
    sign_digest_with_private_key(scheme, digest, private_key)
}

fn sign_digest_with_private_key(
    scheme: SignatureScheme,
    digest: &[u8; 32],
    mut private_key: Zeroizing<[u8; 32]>,
) -> anyhow::Result<SignOutput> {
    let signer = LocalSignerProvider;
    let result = signer
        .sign_digest(scheme, &private_key, digest)
        .context("signing failed")?;
    private_key.zeroize();
    Ok(SignOutput {
        signature: hex::encode(result.signature),
        recovery_id: result.recovery_id,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyInput {
    scheme: String,
    public_key: String,
    digest: String,
    signature: String,
}

#[derive(Debug, Serialize)]
struct VerifyOutput {
    valid: bool,
}

/// `avault verify`: check a public signature against a public key and digest.
///
/// Keyless by construction: it takes no [`CliConfig`], so it never selects, unlocks, or
/// reads a store, and never reads a store passphrase from stdin. Its errors never repeat
/// request bytes, so input sent here by mistake cannot reach stderr.
fn verify_cmd(args: &[OsString], input: &mut impl Read) -> anyhow::Result<u8> {
    if !args.is_empty() {
        bail!("verify reads its JSON request from stdin and takes no options");
    }
    let request = read_zeroizing_to_cap(input, MAX_VERIFY_REQUEST_BYTES).map_err(|err| {
        if err.is::<io::Error>() {
            err.context("failed to read verify JSON from stdin")
        } else {
            anyhow!("verify JSON exceeds the supported size limit")
        }
    })?;
    let valid = verify_request(request.as_slice())?;
    drop(request);
    serde_json::to_writer(io::stdout(), &VerifyOutput { valid })
        .context("failed to write verify JSON")?;
    println!();
    Ok(if valid { 0 } else { EXIT_VERIFY_INVALID })
}

fn verify_request(input: &[u8]) -> anyhow::Result<bool> {
    let request: VerifyInput = serde_json::from_slice(input).map_err(|err| {
        // serde_json messages can quote request content, so report only the failure class
        // and where it was detected.
        let class = match err.classify() {
            serde_json::error::Category::Syntax => "malformed JSON",
            serde_json::error::Category::Eof => "empty or truncated JSON",
            serde_json::error::Category::Data => {
                "unexpected shape (a missing, unknown, duplicate, or non-string field)"
            }
            serde_json::error::Category::Io => "unreadable JSON",
        };
        anyhow!(
            "verify JSON is invalid: {class} at line {} column {}",
            err.line(),
            err.column()
        )
    })?;
    if request.scheme != avault_core::SIGN_SCHEME_ECDSA_SECP256K1_DER {
        bail!(
            "unsupported verification scheme: verify accepts only {}",
            avault_core::SIGN_SCHEME_ECDSA_SECP256K1_DER
        );
    }
    let public_key = decode_verify_hex(&request.public_key, "public_key")?;
    let digest: [u8; 32] = decode_verify_hex(&request.digest, "digest")?
        .try_into()
        .map_err(|_| anyhow!("digest must be exactly 32 bytes of hex"))?;
    let signature = decode_verify_hex(&request.signature, "signature")?;
    avault_core::verify_ecdsa_secp256k1_der(&public_key, &digest, &signature)
}

/// Decode a `verify` hex field. The `hex` error names the offending character, so it is
/// dropped: the message says which field is malformed, never what it contained.
fn decode_verify_hex(text: &str, label: &str) -> anyhow::Result<Vec<u8>> {
    hex::decode(text).map_err(|_| anyhow!("{label} is not valid hex"))
}

fn sign_message_with_private_key(
    scheme: SignatureScheme,
    message: &[u8],
    mut private_key: Zeroizing<[u8; 32]>,
) -> anyhow::Result<SignOutput> {
    let signer = LocalSignerProvider;
    let result = signer
        .sign_message(scheme, &private_key, message)
        .context("signing failed")?;
    private_key.zeroize();
    Ok(SignOutput {
        signature: hex::encode(result.signature),
        recovery_id: result.recovery_id,
    })
}

fn decode_hex_message(text: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let bytes = hex::decode(text).context("message_hex is not valid hex")?;
    if bytes.len() > avault_core::MAX_ED25519_MESSAGE_BYTES {
        bail!("message_hex exceeds the 1 MiB limit");
    }
    Ok(Zeroizing::new(bytes))
}

fn zeroizing_vec_to_seed64(
    value: Zeroizing<Vec<u8>>,
) -> anyhow::Result<Zeroizing<[u8; avault_core::BIP39_SEED_BYTES]>> {
    zeroizing_vec_to_array(value, "HD seed")
}

fn decode_hex_32(text: &str, label: &str) -> anyhow::Result<[u8; 32]> {
    if text.len() != 64 {
        bail!("{label} must be 32 bytes of hex");
    }
    let bytes = hex::decode(text).with_context(|| format!("{label} is not valid hex"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("{label} must be 32 bytes of hex"))
}

fn zeroizing_vec_to_key32(
    value: Zeroizing<Vec<u8>>,
    label: &str,
) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    zeroizing_vec_to_array(value, label)
}

fn zeroizing_vec_to_array<const N: usize>(
    mut value: Zeroizing<Vec<u8>>,
    label: &str,
) -> anyhow::Result<Zeroizing<[u8; N]>> {
    if value.len() != N {
        value.zeroize();
        bail!("{label} has invalid length");
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.as_mut().copy_from_slice(value.as_slice());
    value.zeroize();
    Ok(out)
}

#[cfg(unix)]
fn parse_approval_context(input: &ApprovalContextInput) -> anyhow::Result<ApprovalContext> {
    let nonce = B64
        .decode(input.nonce.as_bytes())
        .context("approval nonce is not valid base64")?;
    if nonce.len() < MIN_APPROVAL_NONCE_BYTES || nonce.len() > MAX_APPROVAL_NONCE_BYTES {
        bail!("approval nonce has invalid length");
    }
    Ok(ApprovalContext {
        nonce,
        expires_at_unix: input.expires_at_unix,
    })
}

#[cfg(unix)]
fn approval_expiry_instant(expires_at_unix: u64) -> anyhow::Result<BootInstant> {
    let now_instant = BootInstant::now();
    let now = SystemTime::now();
    let expires_at = UNIX_EPOCH
        .checked_add(Duration::from_secs(expires_at_unix))
        .context("approval expiration is invalid")?;
    let remaining = expires_at
        .duration_since(now)
        .map_err(|_| anyhow!("approval is expired"))?;
    now_instant
        .checked_add(remaining)
        .context("approval expiration is invalid")
}

#[cfg(unix)]
fn validate_approval_not_expired(expires_at_unix: u64) -> anyhow::Result<()> {
    let now = current_unix_secs()?;
    if expires_at_unix <= now {
        bail!("approval is expired");
    }
    Ok(())
}

#[cfg(unix)]
fn current_unix_secs() -> anyhow::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before Unix epoch")?
        .as_secs())
}

#[cfg(unix)]
fn agent_deliver_operation_hash(name: &str, ttl_secs: u64) -> [u8; 32] {
    let ttl_secs = ttl_secs.to_be_bytes();
    BlindBoxContext::operation_hash(&[b"agent-deliver", name.as_bytes(), ttl_secs.as_slice()])
}

#[cfg(unix)]
fn agent_sign_operation_hash(scheme: &str, digest: &[u8; 32], ttl_secs: u64) -> [u8; 32] {
    let ttl_secs = ttl_secs.to_be_bytes();
    BlindBoxContext::operation_hash(&[
        b"agent-sign",
        scheme.as_bytes(),
        digest.as_slice(),
        ttl_secs.as_slice(),
    ])
}

// One source of truth for release verification and the resident launcher.
fn op_helper_pin() -> Option<&'static str> {
    option_env!("AVAULT_OP_HELPER_SHA256").filter(|sum| {
        sum.len() == 64
            && sum
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    })
}
fn op_helper_file(pin: &str) -> String {
    format!("avault-op-{}", &pin[..12])
}

fn deliver_cmd(args: &[OsString], config: &CliConfig, input: &mut impl Read) -> anyhow::Result<u8> {
    let Some(subcmd) = args.first().and_then(|s| s.to_str()) else {
        bail!("missing deliver subcommand");
    };
    match subcmd {
        "run" => deliver_run_cmd(&args[1..], config, input),
        "fetch" => deliver_fetch_cmd(&args[1..], config, input),
        "inject" => deliver_inject_cmd(&args[1..], config, input),
        other => bail!("unknown deliver subcommand: {other}"),
    }
}

fn deliver_run_cmd(
    args: &[OsString],
    config: &CliConfig,
    input: &mut impl Read,
) -> anyhow::Result<u8> {
    let split = args
        .iter()
        .position(|arg| arg == "--")
        .context("deliver run requires -- before the command")?;
    let options = &args[..split];
    let command = &args[split + 1..];
    if command.is_empty() {
        bail!("deliver run requires a command");
    }
    let unlock = read_store_unlock(config, input)?;

    if options.is_empty() {
        let input = read_json_input(input, "failed to read deliver run JSON from stdin")?;
        let secrets: Vec<EnvSecretInput> =
            serde_json::from_slice(input.as_slice()).context("deliver run JSON is invalid")?;
        if secrets.is_empty() {
            bail!("deliver run requires at least one secret");
        }
        let entries = open_env_secrets(secrets, &unlock)?;
        drop(unlock);
        let opened = materialize_opened_entries(entries)?;
        run_child_with_opened_env(command, opened, true)
    } else {
        let run_options = parse_deliver_run_options(options)?;
        let envelope_stdin = run_options.envelope_file.is_none();
        let envelope = read_envelope(run_options.envelope_file.as_deref(), input)?;
        let sealed: Sealed =
            serde_json::from_slice(envelope.as_slice()).context("envelope JSON is invalid")?;
        let secrets = vec![EnvSecretInput {
            name: run_options.name,
            env: run_options.env_name,
            material: Material::Local {
                tier: SecretTier::Standard,
                envelope: sealed,
            },
            totp: false,
            min_ttl_secs: None,
            dek_blindbox: None,
            approval: None,
        }];
        let entries = open_env_secrets(secrets, &unlock)?;
        drop(unlock);
        let opened = materialize_opened_entries(entries)?;
        run_child_with_opened_env(command, opened, envelope_stdin)
    }
}

#[derive(Debug, Deserialize)]
struct EnvSecretInput {
    name: String,
    env: String,
    #[serde(flatten)]
    material: Material,
    #[serde(default)]
    totp: bool,
    #[serde(default)]
    min_ttl_secs: Option<u64>,
    #[serde(default)]
    dek_blindbox: Option<BlindBox>,
    #[serde(default)]
    approval: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct NamedSecretInput {
    name: String,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(flatten)]
    material: Material,
    #[serde(default)]
    totp: bool,
    #[serde(default)]
    min_ttl_secs: Option<u64>,
    #[serde(default)]
    dek_blindbox: Option<BlindBox>,
    #[serde(default)]
    approval: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct TotpRequest {
    name: String,
    #[serde(flatten)]
    material: Material,
    #[serde(default)]
    min_ttl_secs: Option<u64>,
    #[serde(default)]
    dek_blindbox: Option<BlindBox>,
    #[serde(default)]
    approval: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct TotpOutput {
    code: String,
    period: u64,
    remaining_seconds: u64,
    expires_at_unix: u64,
}

#[derive(Debug, Deserialize)]
struct FetchInput {
    name: String,
    #[serde(flatten)]
    material: Material,
    #[serde(default)]
    dek_blindbox: Option<BlindBox>,
    #[serde(default)]
    approval: Option<serde_json::Value>,
    request: FetchRequest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SecretTier {
    Standard,
    Protected,
}

// Flatten this closed union into each delivery input. Each arm rejects any
// leftover keys, including an explicit null or a second arm's fields.
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Material {
    Local {
        #[serde(default = "default_secret_tier")]
        tier: SecretTier,
        envelope: Sealed,
    },
    // Non-Unix one-shot builds parse this arm only to refuse it.
    #[cfg_attr(not(unix), allow(dead_code))]
    Source {
        #[serde(rename = "tier")]
        _tier: SourceTier,
        source_envelope: Box<avault_core::external_source::SourceEnvelope>,
        vault_id: String,
        item_id: String,
        field_id: String,
    },
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SourceTier {
    Source,
}
impl std::fmt::Debug for Material {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<delivery input>")
    }
}
impl Material {
    fn one_shot(&self) -> anyhow::Result<&Sealed> {
        match self {
            Self::Local {
                tier: SecretTier::Standard,
                envelope,
            } => Ok(envelope),
            Self::Local { .. } => bail!("one-shot delivery is standard-tier only"),
            Self::Source { .. } => bail!("agent_required"),
        }
    }
}

fn default_secret_tier() -> SecretTier {
    SecretTier::Standard
}

#[cfg(unix)]
#[derive(Debug, Clone, Deserialize)]
struct ApprovalContextInput {
    nonce: String,
    expires_at_unix: u64,
}

#[cfg(unix)]
struct ApprovalContext {
    nonce: Vec<u8>,
    expires_at_unix: u64,
}

#[derive(Debug, Deserialize)]
struct FetchRequest {
    method: String,
    url: String,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default = "default_fetch_inject")]
    inject: FetchInject,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum FetchInject {
    Bearer,
    Header { name: String },
    Query { name: String },
}

#[derive(Debug, Serialize)]
struct FetchOutput {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InjectInput {
    path: PathBuf,
    #[serde(default = "default_inject_format")]
    format: String,
    secrets: Vec<NamedSecretInput>,
}

struct OpenedSecret {
    name: String,
    plaintext: Zeroizing<Vec<u8>>,
}

enum OpenedEntry {
    Plain(OpenedSecret),
    Totp {
        name: String,
        spec: TotpSpec,
        min_ttl_secs: Option<u64>,
    },
}

fn validate_totp_min_ttl(min_ttl_secs: Option<u64>, period: Option<u64>) -> anyhow::Result<u64> {
    let min = min_ttl_secs.unwrap_or(0);
    if min > MAX_TOTP_MIN_TTL_SECS {
        bail!("min_ttl_secs exceeds maximum ({MAX_TOTP_MIN_TTL_SECS})");
    }
    if let Some(period) = period {
        if min >= period {
            bail!("min_ttl_secs must be less than TOTP period ({period}s)");
        }
    }
    Ok(min)
}

fn current_unix_duration() -> anyhow::Result<Duration> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before UNIX_EPOCH")
}

fn current_unix_seconds() -> anyhow::Result<u64> {
    Ok(current_unix_duration()?.as_secs())
}

fn parse_totp_entry(
    plaintext: Zeroizing<Vec<u8>>,
    min_ttl_secs: Option<u64>,
) -> anyhow::Result<TotpSpec> {
    validate_totp_min_ttl(min_ttl_secs, None)?;
    let raw = secret_utf8(plaintext.as_slice(), "TOTP seed")?;
    let spec = TotpSpec::parse(raw)?;
    validate_totp_min_ttl(min_ttl_secs, Some(spec.period()))?;
    drop(plaintext);
    Ok(spec)
}

/// Find the earliest Unix second `>= now_secs` where every TOTP entry in a batch simultaneously
/// satisfies its `min_ttl_secs` constraint (so no later wait can expire an earlier entry's code).
fn plan_totp_target_unix(now_secs: u64, constraints: &[(u64, u64)]) -> anyhow::Result<u64> {
    let mut target = now_secs;
    for _ in 0..MAX_TOTP_WAIT_ITERATIONS {
        let mut next_target = target;
        for &(period, min_ttl) in constraints {
            let remaining = period - (target % period);
            if min_ttl > 0 && remaining < min_ttl {
                next_target = next_target.max(target.saturating_add(remaining));
            }
        }
        if next_target == target {
            return Ok(target);
        }
        if next_target.saturating_sub(now_secs) > MAX_TOTP_BATCH_WAIT_SECS {
            bail!(
                "no shared TOTP delivery window satisfies all min_ttl_secs within {MAX_TOTP_BATCH_WAIT_SECS}s"
            );
        }
        target = next_target;
    }
    bail!("could not align TOTP delivery windows for batch")
}

/// Compute a single TOTP code, dropping `spec` before any `min_ttl_secs` sleep so no decrypted
/// TOTP seed stays live in memory while waiting for the next window.
fn compute_totp_now(spec: TotpSpec, min_ttl_secs: Option<u64>) -> anyhow::Result<TotpOutput> {
    let min_ttl = validate_totp_min_ttl(min_ttl_secs, Some(spec.period()))?;
    let now = current_unix_duration()?;
    let now_secs = now.as_secs();
    let target_secs = plan_totp_target_unix(now_secs, &[(spec.period(), min_ttl)])?;
    let mut output = {
        let totp = generate_totp_at(&spec, target_secs);
        TotpOutput {
            code: totp.code,
            period: totp.period,
            remaining_seconds: totp.remaining_seconds,
            expires_at_unix: totp.expires_at_unix,
        }
    };
    // Drop and zeroize the TOTP seed before sleeping into the target window.
    drop(spec);

    if target_secs > now_secs {
        let target_dur = Duration::from_secs(target_secs);
        let sleep_dur = target_dur
            .saturating_sub(now)
            .saturating_add(Duration::from_millis(25));
        std::thread::sleep(sleep_dur);
        let after_secs = current_unix_seconds()?;
        let window_start = output.expires_at_unix.saturating_sub(output.period);
        if after_secs < window_start || after_secs >= output.expires_at_unix {
            bail!("system clock shifted outside the planned TOTP window during wait");
        }
        let actual_remaining = output.expires_at_unix - after_secs;
        if min_ttl > 0 && actual_remaining < min_ttl {
            bail!("TOTP remaining TTL fell below min_ttl_secs after wait");
        }
        output.remaining_seconds = actual_remaining;
    }
    Ok(output)
}

fn materialize_opened_entries(entries: Vec<OpenedEntry>) -> anyhow::Result<Vec<OpenedSecret>> {
    let mut constraints: Vec<(u64, u64)> = Vec::new();
    for entry in &entries {
        if let OpenedEntry::Totp {
            spec, min_ttl_secs, ..
        } = entry
        {
            let min_ttl = validate_totp_min_ttl(*min_ttl_secs, Some(spec.period()))?;
            constraints.push((spec.period(), min_ttl));
        }
    }
    let now = if constraints.is_empty() {
        Duration::ZERO
    } else {
        current_unix_duration()?
    };
    let now_secs = now.as_secs();
    let target_secs = if constraints.is_empty() {
        0
    } else {
        plan_totp_target_unix(now_secs, &constraints)?
    };

    let mut opened = Vec::with_capacity(entries.len());
    let mut planned_totps: Vec<(u64, u64, u64)> = Vec::new(); // (period, expires_at_unix, min_ttl)
    for entry in entries {
        match entry {
            OpenedEntry::Plain(secret) => opened.push(secret),
            OpenedEntry::Totp {
                name,
                spec,
                min_ttl_secs,
            } => {
                let min_ttl = min_ttl_secs.unwrap_or(0);
                let totp = generate_totp_at(&spec, target_secs);
                drop(spec);
                planned_totps.push((totp.period, totp.expires_at_unix, min_ttl));
                opened.push(OpenedSecret {
                    name,
                    plaintext: Zeroizing::new(totp.code.into_bytes()),
                });
            }
        }
    }

    // All TOTP seeds are already dropped & zeroized before sleeping into the shared window.
    if !planned_totps.is_empty() && target_secs > now_secs {
        let target_dur = Duration::from_secs(target_secs);
        let sleep_dur = target_dur
            .saturating_sub(now)
            .saturating_add(Duration::from_millis(25));
        std::thread::sleep(sleep_dur);
        let after_secs = match current_unix_seconds() {
            Ok(secs) => secs,
            Err(err) => {
                opened.zeroize();
                return Err(err);
            }
        };
        for (period, expires_at_unix, min_ttl) in planned_totps {
            let window_start = expires_at_unix.saturating_sub(period);
            if after_secs < window_start
                || after_secs >= expires_at_unix
                || (min_ttl > 0 && expires_at_unix - after_secs < min_ttl)
            {
                opened.zeroize();
                bail!("system clock shifted outside the planned TOTP window during batch wait");
            }
        }
    }
    Ok(opened)
}

fn totp_cmd(args: &[OsString], config: &CliConfig, input: &mut impl Read) -> anyhow::Result<u8> {
    if !args.is_empty() {
        bail!("totp reads its JSON request from stdin and takes no options");
    }
    let unlock = read_store_unlock(config, input)?;
    let raw = read_json_input(input, "failed to read totp JSON from stdin")?;
    let request: TotpRequest =
        serde_json::from_slice(raw.as_slice()).context("totp JSON is invalid")?;
    let envelope = request.material.one_shot()?;
    validate_totp_min_ttl(request.min_ttl_secs, None)?;
    let plaintext = open_one_shot_secret(
        &request.name,
        envelope,
        request.dek_blindbox.as_ref(),
        request.approval.as_ref(),
        &unlock,
        None,
    )
    .with_context(|| format!("open failed for {}", request.name))?;
    drop(unlock);
    let spec = parse_totp_entry(plaintext, request.min_ttl_secs)?;
    let output = compute_totp_now(spec, request.min_ttl_secs)?;
    println!(
        "{}",
        serde_json::to_string(&output).context("failed to encode totp output")?
    );
    Ok(0)
}

#[derive(Debug)]
struct ReboxRequest {
    request_id: String,
    recipient_public_key: String,
    items: Vec<ReboxItemRequest>,
}

impl<'de> Deserialize<'de> for ReboxRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ReboxRequest;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a rebox request JSON object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut request_id = None;
                let mut recipient_public_key = None;
                let mut items = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "request_id" => {
                            if request_id.is_some() {
                                return Err(serde::de::Error::duplicate_field("request_id"));
                            }
                            request_id = Some(map.next_value()?);
                        }
                        "recipient_public_key" => {
                            if recipient_public_key.is_some() {
                                return Err(serde::de::Error::duplicate_field(
                                    "recipient_public_key",
                                ));
                            }
                            recipient_public_key = Some(map.next_value()?);
                        }
                        "items" => {
                            if items.is_some() {
                                return Err(serde::de::Error::duplicate_field("items"));
                            }
                            items = Some(map.next_value()?);
                        }
                        _ => return Err(serde::de::Error::custom("unknown rebox request field")),
                    }
                }
                Ok(ReboxRequest {
                    request_id: request_id
                        .ok_or_else(|| serde::de::Error::missing_field("request_id"))?,
                    recipient_public_key: recipient_public_key
                        .ok_or_else(|| serde::de::Error::missing_field("recipient_public_key"))?,
                    items: items.ok_or_else(|| serde::de::Error::missing_field("items"))?,
                })
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

#[derive(Debug, Clone)]
struct ReboxSealedInput {
    ciphertext: String,
    nonce: String,
    wrap_meta: String,
}

impl<'de> Deserialize<'de> for ReboxSealedInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ReboxSealedInput;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a rebox envelope JSON object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut ciphertext = None;
                let mut nonce = None;
                let mut wrap_meta = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "ciphertext" => {
                            if ciphertext.is_some() {
                                return Err(serde::de::Error::duplicate_field("ciphertext"));
                            }
                            ciphertext = Some(map.next_value()?);
                        }
                        "nonce" => {
                            if nonce.is_some() {
                                return Err(serde::de::Error::duplicate_field("nonce"));
                            }
                            nonce = Some(map.next_value()?);
                        }
                        "wrap_meta" => {
                            if wrap_meta.is_some() {
                                return Err(serde::de::Error::duplicate_field("wrap_meta"));
                            }
                            wrap_meta = Some(map.next_value()?);
                        }
                        _ => return Err(serde::de::Error::custom("unknown rebox envelope field")),
                    }
                }
                Ok(ReboxSealedInput {
                    ciphertext: ciphertext
                        .ok_or_else(|| serde::de::Error::missing_field("ciphertext"))?,
                    nonce: nonce.ok_or_else(|| serde::de::Error::missing_field("nonce"))?,
                    wrap_meta: wrap_meta
                        .ok_or_else(|| serde::de::Error::missing_field("wrap_meta"))?,
                })
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

impl ReboxSealedInput {
    fn to_sealed(&self) -> avault_core::Sealed {
        avault_core::Sealed {
            ciphertext: self.ciphertext.clone(),
            nonce: self.nonce.clone(),
            wrap_meta: self.wrap_meta.clone(),
        }
    }
}

#[derive(Debug)]
struct ReboxItemRequest {
    name: String,
    envelope: ReboxSealedInput,
}

impl<'de> Deserialize<'de> for ReboxItemRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ReboxItemRequest;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a rebox item JSON object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut name = None;
                let mut envelope = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "name" => {
                            if name.is_some() {
                                return Err(serde::de::Error::duplicate_field("name"));
                            }
                            name = Some(map.next_value()?);
                        }
                        "envelope" => {
                            if envelope.is_some() {
                                return Err(serde::de::Error::duplicate_field("envelope"));
                            }
                            envelope = Some(map.next_value()?);
                        }
                        _ => return Err(serde::de::Error::custom("unknown rebox item field")),
                    }
                }
                Ok(ReboxItemRequest {
                    name: name.ok_or_else(|| serde::de::Error::missing_field("name"))?,
                    envelope: envelope
                        .ok_or_else(|| serde::de::Error::missing_field("envelope"))?,
                })
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

#[derive(Debug, Serialize)]
struct ReboxOutput {
    items: Vec<ReboxItemOutput>,
}

#[derive(Debug, Serialize)]
struct ReboxItemOutput {
    name: String,
    blind_box: BlindBox,
}

fn validate_rebox_request_id(request_id: &str) -> anyhow::Result<()> {
    if request_id.is_empty() || request_id.len() > MAX_REBOX_REQUEST_ID_LEN {
        bail!("rebox request_id must be 1..={MAX_REBOX_REQUEST_ID_LEN} ASCII characters");
    }
    if !request_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        bail!("rebox request_id contains invalid characters");
    }
    Ok(())
}

fn validate_rebox_record_name(name: &str) -> anyhow::Result<()> {
    if name.starts_with("sys.") {
        bail!("rebox does not accept runtime system credentials");
    }
    let (base, field) = match name.split_once('.') {
        Some((b, f)) => (b, Some(f)),
        None => (name, None),
    };
    let valid_base = !base.is_empty()
        && base
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && base.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid_base {
        bail!("invalid secret name in rebox request");
    }
    if let Some(field) = field {
        let valid_field = !field.is_empty()
            && field.len() <= 64
            && field.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && field
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !valid_field {
            bail!("invalid field name in rebox request");
        }
    }
    Ok(())
}

fn validate_rebox_request(request: &ReboxRequest) -> anyhow::Result<[u8; avault_core::KEY_BYTES]> {
    validate_rebox_request_id(&request.request_id)?;
    let recipient_pubkey = avault_core::parse_blind_box_public_key(&request.recipient_public_key)?;
    if request.items.is_empty() || request.items.len() > MAX_REBOX_ITEMS {
        bail!("rebox requires 1..={MAX_REBOX_ITEMS} items");
    }
    let mut seen_names = std::collections::HashSet::with_capacity(request.items.len());
    for item in &request.items {
        validate_rebox_record_name(&item.name)?;
        if !seen_names.insert(item.name.as_str()) {
            bail!("duplicate record name in rebox request: {}", item.name);
        }
        avault_core::validate_standard_wrap_meta(&item.envelope.wrap_meta)?;
    }
    Ok(recipient_pubkey)
}

fn rebox_items_with_master(
    master_key: &[u8; avault_core::KEY_BYTES],
    request: &ReboxRequest,
) -> anyhow::Result<ReboxOutput> {
    let recipient_pubkey = validate_rebox_request(request)?;

    let mut sealed_items = Vec::with_capacity(request.items.len());
    for item in &request.items {
        let sealed = item.envelope.to_sealed();
        let mut plaintext = avault_core::open_strict_name(master_key, &item.name, &sealed)
            .with_context(|| format!("open failed for {}", item.name))?;
        let context =
            BlindBoxContext::standard_reveal(&request.request_id, &item.name, &recipient_pubkey);
        let box_result = avault_core::seal_blind_box(
            &request.recipient_public_key,
            plaintext.as_slice(),
            &context,
        );
        plaintext.zeroize();
        drop(plaintext);
        let blind_box =
            box_result.with_context(|| format!("rebox seal failed for {}", item.name))?;
        sealed_items.push(ReboxItemOutput {
            name: item.name.clone(),
            blind_box,
        });
    }
    Ok(ReboxOutput {
        items: sealed_items,
    })
}

fn rebox_cmd(args: &[OsString], config: &CliConfig, input: &mut impl Read) -> anyhow::Result<u8> {
    if !args.is_empty() {
        bail!("rebox reads its JSON request from stdin and takes no options");
    }
    let unlock = read_store_unlock(config, input)?;
    let raw = read_json_input(input, "failed to read rebox JSON from stdin")?;
    let request: ReboxRequest =
        serde_json::from_slice(raw.as_slice()).map_err(|_| anyhow!("rebox JSON is invalid"))?;
    validate_rebox_request(&request)?;
    let master = load_existing_master_from_unlock(&unlock)?;
    let output = rebox_items_with_master(master.as_bytes(), &request);
    drop(master);
    drop(unlock);
    let output = output?;
    serde_json::to_writer(io::stdout(), &output).context("failed to write rebox output")?;
    println!();
    Ok(0)
}

#[derive(Debug)]
struct ExpectedAccount0Input {
    evm: String,
    bitcoin: String,
    solana: String,
}

impl<'de> Deserialize<'de> for ExpectedAccount0Input {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ExpectedAccount0Input;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an expected_account0 JSON object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut evm = None;
                let mut bitcoin = None;
                let mut solana = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "evm" => {
                            if evm.is_some() {
                                return Err(serde::de::Error::duplicate_field("evm"));
                            }
                            evm = Some(map.next_value()?);
                        }
                        "bitcoin" => {
                            if bitcoin.is_some() {
                                return Err(serde::de::Error::duplicate_field("bitcoin"));
                            }
                            bitcoin = Some(map.next_value()?);
                        }
                        "solana" => {
                            if solana.is_some() {
                                return Err(serde::de::Error::duplicate_field("solana"));
                            }
                            solana = Some(map.next_value()?);
                        }
                        _ => {
                            return Err(serde::de::Error::custom("unknown expected_account0 field"))
                        }
                    }
                }
                Ok(ExpectedAccount0Input {
                    evm: evm.ok_or_else(|| serde::de::Error::missing_field("evm"))?,
                    bitcoin: bitcoin.ok_or_else(|| serde::de::Error::missing_field("bitcoin"))?,
                    solana: solana.ok_or_else(|| serde::de::Error::missing_field("solana"))?,
                })
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

#[derive(Debug)]
struct ReboxKeyRequest {
    request_id: String,
    recipient_public_key: String,
    mode: String,
    name: String,
    envelope: ReboxSealedInput,
    expected_public_key: Option<String>,
    expected_account0: Option<ExpectedAccount0Input>,
}

impl<'de> Deserialize<'de> for ReboxKeyRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ReboxKeyRequest;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a rebox-key request JSON object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut request_id = None;
                let mut recipient_public_key = None;
                let mut mode = None;
                let mut name = None;
                let mut envelope = None;
                let mut expected_public_key = None;
                let mut expected_account0 = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "request_id" => {
                            if request_id.is_some() {
                                return Err(serde::de::Error::duplicate_field("request_id"));
                            }
                            request_id = Some(map.next_value()?);
                        }
                        "recipient_public_key" => {
                            if recipient_public_key.is_some() {
                                return Err(serde::de::Error::duplicate_field(
                                    "recipient_public_key",
                                ));
                            }
                            recipient_public_key = Some(map.next_value()?);
                        }
                        "mode" => {
                            if mode.is_some() {
                                return Err(serde::de::Error::duplicate_field("mode"));
                            }
                            mode = Some(map.next_value()?);
                        }
                        "name" => {
                            if name.is_some() {
                                return Err(serde::de::Error::duplicate_field("name"));
                            }
                            name = Some(map.next_value()?);
                        }
                        "envelope" => {
                            if envelope.is_some() {
                                return Err(serde::de::Error::duplicate_field("envelope"));
                            }
                            envelope = Some(map.next_value()?);
                        }
                        "expected_public_key" => {
                            if expected_public_key.is_some() {
                                return Err(serde::de::Error::duplicate_field(
                                    "expected_public_key",
                                ));
                            }
                            expected_public_key = Some(map.next_value()?);
                        }
                        "expected_account0" => {
                            if expected_account0.is_some() {
                                return Err(serde::de::Error::duplicate_field("expected_account0"));
                            }
                            expected_account0 = Some(map.next_value()?);
                        }
                        _ => {
                            return Err(serde::de::Error::custom("unknown rebox-key request field"))
                        }
                    }
                }
                Ok(ReboxKeyRequest {
                    request_id: request_id
                        .ok_or_else(|| serde::de::Error::missing_field("request_id"))?,
                    recipient_public_key: recipient_public_key
                        .ok_or_else(|| serde::de::Error::missing_field("recipient_public_key"))?,
                    mode: mode.ok_or_else(|| serde::de::Error::missing_field("mode"))?,
                    name: name.ok_or_else(|| serde::de::Error::missing_field("name"))?,
                    envelope: envelope
                        .ok_or_else(|| serde::de::Error::missing_field("envelope"))?,
                    expected_public_key,
                    expected_account0,
                })
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

#[derive(Debug, Serialize)]
struct ReboxKeyOutput {
    name: String,
    mode: String,
    blind_box: BlindBox,
}

enum ValidatedReboxKeyTarget {
    KeypairSecp256k1([u8; 33]),
    KeypairEd25519([u8; avault_core::ED25519_PUBLIC_KEY_BYTES]),
    HdSeed {
        evm: [u8; 33],
        bitcoin: [u8; 33],
        solana: [u8; avault_core::ED25519_PUBLIC_KEY_BYTES],
    },
}

fn decode_exact_lower_hex<const N: usize>(value: &str, label: &str) -> anyhow::Result<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        bail!("{label} must be {} lowercase hex characters", N * 2);
    }
    let decoded = hex::decode(value).map_err(|_| anyhow!("invalid hex in {label}"))?;
    decoded
        .try_into()
        .map_err(|_| anyhow!("invalid byte length for {label}"))
}

fn validate_rebox_key_name(name: &str) -> anyhow::Result<()> {
    if name.starts_with("sys.") {
        bail!("rebox-key does not accept runtime system credentials");
    }
    if name.contains('.') {
        bail!("rebox-key requires a top-level signing key name without field suffix");
    }
    let valid = !name.is_empty()
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid {
        bail!("invalid signing key name in rebox-key request");
    }
    Ok(())
}

fn validate_rebox_key_request(
    request: &ReboxKeyRequest,
) -> anyhow::Result<ValidatedReboxKeyTarget> {
    validate_rebox_request_id(&request.request_id)?;
    avault_core::parse_blind_box_public_key(&request.recipient_public_key)?;
    validate_rebox_key_name(&request.name)?;
    match request.mode.as_str() {
        "keypair-secp256k1" => {
            if request.expected_account0.is_some() {
                bail!("keypair-secp256k1 does not accept expected_account0");
            }
            let expected_hex = request
                .expected_public_key
                .as_deref()
                .ok_or_else(|| anyhow!("keypair-secp256k1 requires expected_public_key"))?;
            let raw = decode_exact_lower_hex::<33>(expected_hex, "expected_public_key")?;
            let pk = avault_core::validate_secp256k1_compressed_public_key(&raw)?;
            avault_core::validate_standard_wrap_meta(&request.envelope.wrap_meta)?;
            Ok(ValidatedReboxKeyTarget::KeypairSecp256k1(pk))
        }
        "keypair-ed25519" => {
            if request.expected_account0.is_some() {
                bail!("keypair-ed25519 does not accept expected_account0");
            }
            let expected_hex = request
                .expected_public_key
                .as_deref()
                .ok_or_else(|| anyhow!("keypair-ed25519 requires expected_public_key"))?;
            let pk = decode_exact_lower_hex::<{ avault_core::ED25519_PUBLIC_KEY_BYTES }>(
                expected_hex,
                "expected_public_key",
            )?;
            avault_core::validate_standard_wrap_meta(&request.envelope.wrap_meta)?;
            Ok(ValidatedReboxKeyTarget::KeypairEd25519(pk))
        }
        "hd-seed" => {
            if request.expected_public_key.is_some() {
                bail!("hd-seed does not accept expected_public_key");
            }
            let acct0 = request
                .expected_account0
                .as_ref()
                .ok_or_else(|| anyhow!("hd-seed requires expected_account0"))?;
            let evm_raw = decode_exact_lower_hex::<33>(&acct0.evm, "expected_account0.evm")?;
            let evm = avault_core::validate_secp256k1_compressed_public_key(&evm_raw)?;
            let btc_raw =
                decode_exact_lower_hex::<33>(&acct0.bitcoin, "expected_account0.bitcoin")?;
            let bitcoin = avault_core::validate_secp256k1_compressed_public_key(&btc_raw)?;
            let solana = decode_exact_lower_hex::<{ avault_core::ED25519_PUBLIC_KEY_BYTES }>(
                &acct0.solana,
                "expected_account0.solana",
            )?;
            avault_core::validate_hd_seed_wrap_meta(&request.envelope.wrap_meta)?;
            Ok(ValidatedReboxKeyTarget::HdSeed {
                evm,
                bitcoin,
                solana,
            })
        }
        _ => bail!("unsupported rebox-key mode"),
    }
}

fn rebox_key_with_master(
    master_key: &[u8; avault_core::KEY_BYTES],
    request: &ReboxKeyRequest,
) -> anyhow::Result<ReboxKeyOutput> {
    let target = validate_rebox_key_request(request)?;
    let sealed = request.envelope.to_sealed();
    let blind_box = match target {
        ValidatedReboxKeyTarget::KeypairSecp256k1(pk) => {
            avault_core::rebox_standard_keypair_secp256k1(
                master_key,
                &request.request_id,
                &request.name,
                &sealed,
                &pk,
                &request.recipient_public_key,
            )?
        }
        ValidatedReboxKeyTarget::KeypairEd25519(pk) => avault_core::rebox_standard_keypair_ed25519(
            master_key,
            &request.request_id,
            &request.name,
            &sealed,
            &pk,
            &request.recipient_public_key,
        )?,
        ValidatedReboxKeyTarget::HdSeed {
            evm,
            bitcoin,
            solana,
        } => avault_core::rebox_standard_hd_seed(
            master_key,
            &request.request_id,
            &request.name,
            &sealed,
            &evm,
            &bitcoin,
            &solana,
            &request.recipient_public_key,
        )?,
    };
    Ok(ReboxKeyOutput {
        name: request.name.clone(),
        mode: request.mode.clone(),
        blind_box,
    })
}

fn rebox_key_cmd(
    args: &[OsString],
    config: &CliConfig,
    input: &mut impl Read,
) -> anyhow::Result<u8> {
    if !args.is_empty() {
        bail!("rebox-key reads its JSON request from stdin and takes no options");
    }
    let unlock = read_store_unlock(config, input)?;
    let raw = read_json_input(input, "failed to read rebox-key JSON from stdin")?;
    let request: ReboxKeyRequest =
        serde_json::from_slice(raw.as_slice()).map_err(|_| anyhow!("rebox-key JSON is invalid"))?;
    validate_rebox_key_request(&request)?;
    let master = load_existing_master_from_unlock(&unlock)?;
    let output = rebox_key_with_master(master.as_bytes(), &request);
    drop(master);
    drop(unlock);
    let output = output?;
    serde_json::to_writer(io::stdout(), &output).context("failed to write rebox-key output")?;
    println!();
    Ok(0)
}

fn default_fetch_inject() -> FetchInject {
    FetchInject::Bearer
}

fn default_inject_format() -> String {
    "dotenv".to_string()
}

fn run_child_with_opened_env(
    command: &[OsString],
    opened: Vec<OpenedSecret>,
    envelope_stdin: bool,
) -> anyhow::Result<u8> {
    let mut child = spawn_child_with_opened_env(command, opened, envelope_stdin, true)?;
    let status = child.wait().context("failed to wait for child command")?;
    Ok(status_to_exit_code(status))
}

fn spawn_child_with_opened_env(
    command: &[OsString],
    mut opened: Vec<OpenedSecret>,
    envelope_stdin: bool,
    inherit_env: bool,
) -> anyhow::Result<std::process::Child> {
    let child = {
        let mut child = Command::new(&command[0]);
        child.args(&command[1..]);
        if !inherit_env {
            child.env_clear();
        }
        for secret in &opened {
            validate_env_value(secret.plaintext.as_slice())?;
            let env_value = std::str::from_utf8(secret.plaintext.as_slice())
                .context("secret value is not valid UTF-8 for env delivery")?;
            // Accepted one-shot standard-tier residual: `Command::env` copies this value into std's
            // process builder and then into the child's environment. Rust does not expose that
            // buffer for zeroizing; avault wipes its owned buffers immediately after spawn.
            child.env(&secret.name, env_value);
        }
        if envelope_stdin {
            child.stdin(Stdio::null());
        } else {
            child.stdin(Stdio::inherit());
        }
        child
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .context("failed to run child command")?
    };
    opened.zeroize();
    drop(opened);
    Ok(child)
}

#[cfg(unix)]
const AGENT_RUN_POLL_INTERVAL: Duration = Duration::from_millis(10);
#[cfg(unix)]
const AGENT_RUN_SIGINT_GRACE: Duration = Duration::from_secs(1);
#[cfg(unix)]
const AGENT_RUN_SIGTERM_GRACE: Duration = Duration::from_secs(1);

/// Wait for an isolated `avault __agent-run-helper` child process group, cancelling the entire
/// group if the caller disconnects or the agent begins shutting down.
///
/// Once cancellation starts, the group leader `child` is intentionally left unreaped until after
/// the final `SIGKILL` to `-child_pgid`. Keeping the leader unreaped locks `pgid` in the kernel
/// so the OS cannot recycle it, and guarantees every same-group descendant — even one that
/// ignores `SIGINT` or `SIGTERM` after the leader exits — receives the full escalation sequence
/// before `child.wait()` reaps the leader.
#[cfg(unix)]
fn wait_agent_child_with_cancel(
    child: &mut std::process::Child,
    cancel_requested: impl Fn() -> bool,
    sigint_grace: Duration,
    sigterm_grace: Duration,
) -> anyhow::Result<(ExitStatus, bool)> {
    loop {
        if let Some(status) = child
            .try_wait()
            .context("failed to wait for child command")?
        {
            return Ok((status, false));
        }
        if cancel_requested() {
            let pgid = child.id();
            let _ = avault_store::signal_process_group(
                pgid,
                avault_store::ProcessGroupSignal::Interrupt,
            );
            std::thread::sleep(sigint_grace);
            let _ = avault_store::signal_process_group(
                pgid,
                avault_store::ProcessGroupSignal::Terminate,
            );
            std::thread::sleep(sigterm_grace);
            let _ =
                avault_store::signal_process_group(pgid, avault_store::ProcessGroupSignal::Kill);
            let _ = child.kill();
            let status = child
                .wait()
                .context("failed to reap cancelled child command")?;
            return Ok((status, true));
        }
        std::thread::sleep(AGENT_RUN_POLL_INTERVAL);
    }
}

#[cfg(unix)]
fn run_agent_child_with_opened_env(
    command: &[OsString],
    opened: Vec<OpenedSecret>,
    envelope_stdin: bool,
    agent: &AgentShared,
    peer_stream: Option<&UnixStream>,
) -> anyhow::Result<u8> {
    if peer_stream.is_some_and(avault_store::unix_stream_peer_disconnected) {
        bail!("agent client disconnected before delivery");
    }
    let Some(_run_guard) = agent.begin_run_child() else {
        bail!("agent is shutting down");
    };
    let mut child = spawn_agent_run_helper(command, opened, envelope_stdin)?;
    let (status, _cancelled) = wait_agent_child_with_cancel(
        &mut child,
        || {
            agent.is_shutting_down()
                || peer_stream.is_some_and(avault_store::unix_stream_peer_disconnected)
        },
        AGENT_RUN_SIGINT_GRACE,
        AGENT_RUN_SIGTERM_GRACE,
    )?;
    Ok(status_to_exit_code(status))
}

#[cfg(unix)]
fn agent_run_helper_cmd(args: &[OsString], input: &mut impl Read) -> anyhow::Result<u8> {
    let mut index = 0;
    let mut stdin_null = false;
    if args.get(index).and_then(|arg| arg.to_str()) == Some("--stdin-null") {
        stdin_null = true;
        index += 1;
    }
    if args.get(index).and_then(|arg| arg.to_str()) != Some("--") {
        bail!("agent run helper requires -- before command");
    }
    let command = &args[index + 1..];
    if command.is_empty() {
        bail!("agent run helper requires a command");
    }

    let mut opened = read_agent_run_helper_frame(input)?;
    let mut child = Command::new(&command[0]);
    child.args(&command[1..]);
    child.env_clear();
    for secret in &opened {
        let env_value = std::str::from_utf8(secret.plaintext.as_slice())
            .context("secret value is not valid UTF-8 for env delivery")?;
        child.env(&secret.name, env_value);
    }
    if stdin_null {
        child.stdin(Stdio::null());
    } else {
        child.stdin(Stdio::inherit());
    }
    child.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    let err = child.exec();
    opened.zeroize();
    drop(opened);
    Err(err).context("failed to exec child command")
}

// macOS has no pipe2: another resident spawn must not slip between
// creating a helper pipe and marking both ends close-on-exec. Never
// hold this lock for the pipe exchange or the lifetime of the child.
#[cfg(unix)]
fn spawn_resident_child(command: &mut Command) -> io::Result<std::process::Child> {
    #[cfg(target_os = "macos")]
    static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[cfg(target_os = "macos")]
    let _guard = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
    command.spawn()
}

#[cfg(unix)]
fn spawn_agent_run_helper(
    command: &[OsString],
    mut opened: Vec<OpenedSecret>,
    envelope_stdin: bool,
) -> anyhow::Result<std::process::Child> {
    if !envelope_stdin {
        bail!("agent deliver run requires closed child stdin");
    }
    let exe = env::current_exe().context("failed to locate avault helper")?;
    let mut helper = Command::new(exe);
    #[cfg(not(test))]
    helper
        .arg("__agent-run-helper")
        .arg("--stdin-null")
        .arg("--")
        .args(command);
    // The unit-test executable starts libtest rather than main. Enter the
    // same run-helper command there, still sending values only over its pipe.
    #[cfg(test)]
    helper
        .args(["--exact", "source::tests::run_bridge", "--nocapture"])
        .env("TEST_RUN_COMMAND", serde_json::to_string(command)?);
    helper
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .process_group(0);
    let mut child =
        spawn_resident_child(&mut helper).context("failed to spawn agent run helper")?;
    let write_result = match child.stdin.as_mut() {
        Some(stdin) => write_agent_run_helper_frame(stdin, &opened),
        None => Err(anyhow!("failed to open agent run helper stdin")),
    };
    opened.zeroize();
    drop(opened);
    drop(child.stdin.take());
    if let Err(err) = write_result {
        let _ =
            avault_store::signal_process_group(child.id(), avault_store::ProcessGroupSignal::Kill);
        let _ = child.kill();
        let _ = child.wait();
        return Err(err).context("failed to send secrets to agent run helper");
    }
    Ok(child)
}

#[cfg(unix)]
fn write_agent_run_helper_frame(
    writer: &mut impl Write,
    opened: &[OpenedSecret],
) -> anyhow::Result<()> {
    if opened.is_empty() {
        bail!("agent run helper requires at least one secret");
    }
    let count: u32 = opened
        .len()
        .try_into()
        .context("too many secrets for agent run helper")?;
    writer
        .write_all(AGENT_RUN_HELPER_MAGIC)
        .context("failed to write agent run helper frame")?;
    writer
        .write_all(&count.to_be_bytes())
        .context("failed to write agent run helper frame")?;
    for secret in opened {
        validate_shell_name(&secret.name, "env var name")?;
        validate_env_value(secret.plaintext.as_slice())?;
        write_agent_run_helper_bytes(writer, secret.name.as_bytes())?;
        write_agent_run_helper_bytes(writer, secret.plaintext.as_slice())?;
    }
    Ok(())
}

#[cfg(unix)]
fn write_agent_run_helper_bytes(writer: &mut impl Write, bytes: &[u8]) -> anyhow::Result<()> {
    let len: u32 = bytes
        .len()
        .try_into()
        .context("agent run helper field is too large")?;
    writer
        .write_all(&len.to_be_bytes())
        .context("failed to write agent run helper frame")?;
    writer
        .write_all(bytes)
        .context("failed to write agent run helper frame")
}

#[cfg(unix)]
fn read_agent_run_helper_frame(input: &mut impl Read) -> anyhow::Result<Vec<OpenedSecret>> {
    let mut magic = vec![0u8; AGENT_RUN_HELPER_MAGIC.len()];
    input
        .read_exact(&mut magic)
        .context("failed to read agent run helper frame")?;
    if magic != AGENT_RUN_HELPER_MAGIC {
        bail!("agent run helper frame is invalid");
    }
    let count = read_agent_run_helper_u32(input)? as usize;
    if count == 0 || count > MAX_AGENT_RUN_SECRETS {
        bail!("agent run helper secret count is invalid");
    }
    let mut opened = Vec::with_capacity(count);
    for _ in 0..count {
        let name_len = read_agent_run_helper_u32(input)? as usize;
        if name_len == 0 || name_len > MAX_AGENT_RUN_ENV_NAME_BYTES {
            bail!("agent run helper env name is invalid");
        }
        let mut name = vec![0u8; name_len];
        input
            .read_exact(&mut name)
            .context("failed to read agent run helper frame")?;
        let name = String::from_utf8(name).context("agent run helper env name is invalid")?;
        validate_shell_name(&name, "env var name")?;

        let value_len = read_agent_run_helper_u32(input)? as usize;
        if value_len > MAX_STDIN_SECRET_BYTES {
            bail!("agent run helper secret value is too large");
        }
        let mut plaintext = Zeroizing::new(vec![0u8; value_len]);
        input
            .read_exact(plaintext.as_mut_slice())
            .context("failed to read agent run helper frame")?;
        validate_env_value(plaintext.as_slice())?;
        opened.push(OpenedSecret { name, plaintext });
    }
    Ok(opened)
}

#[cfg(unix)]
fn read_agent_run_helper_u32(input: &mut impl Read) -> anyhow::Result<u32> {
    let mut buf = [0u8; 4];
    input
        .read_exact(&mut buf)
        .context("failed to read agent run helper frame")?;
    Ok(u32::from_be_bytes(buf))
}

fn validate_env_value(value: &[u8]) -> anyhow::Result<()> {
    std::str::from_utf8(value).context("secret value is not valid UTF-8 for env delivery")?;
    if value.contains(&0) {
        bail!("secret value contains a NUL byte and cannot be delivered as an env var");
    }
    Ok(())
}

fn open_env_secrets(
    secrets: Vec<EnvSecretInput>,
    unlock: &StoreUnlock,
) -> anyhow::Result<Vec<OpenedEntry>> {
    let mut opened = Vec::with_capacity(secrets.len());
    let mut seen = BTreeSet::new();
    for secret in &secrets {
        secret.material.one_shot()?;
    }
    let master = load_existing_master_from_unlock(unlock)?;
    for secret in secrets {
        validate_shell_name(&secret.env, "env var name")?;
        if !seen.insert(secret.env.clone()) {
            bail!("duplicate env var name");
        }
        if secret.totp {
            validate_totp_min_ttl(secret.min_ttl_secs, None)?;
        } else if secret.min_ttl_secs.is_some() {
            bail!("min_ttl_secs is only valid when totp is true");
        }
        let plaintext = open_one_shot_secret(
            &secret.name,
            secret.material.one_shot()?,
            secret.dek_blindbox.as_ref(),
            secret.approval.as_ref(),
            unlock,
            Some(&master),
        )
        .with_context(|| format!("open failed for {}", secret.name))?;
        if secret.totp {
            let spec = parse_totp_entry(plaintext, secret.min_ttl_secs)
                .with_context(|| format!("invalid TOTP seed for {}", secret.name))?;
            opened.push(OpenedEntry::Totp {
                name: secret.env,
                spec,
                min_ttl_secs: secret.min_ttl_secs,
            });
        } else {
            opened.push(OpenedEntry::Plain(OpenedSecret {
                name: secret.env,
                plaintext,
            }));
        }
    }
    Ok(opened)
}

fn open_one_shot_secret(
    name: &str,
    envelope: &Sealed,
    dek_blindbox: Option<&BlindBox>,
    approval: Option<&serde_json::Value>,
    unlock: &StoreUnlock,
    loaded_master: Option<&MasterKey>,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    reject_one_shot_protected_fields(dek_blindbox, approval)?;
    let master;
    let master = match loaded_master {
        Some(master) => master,
        None => {
            master = load_existing_master_from_unlock(unlock)?;
            &master
        }
    };
    let opened =
        avault_core::open(master.as_bytes(), name, envelope).context("envelope open failed")?;
    Ok(opened)
}

fn reject_one_shot_protected_fields(
    dek_blindbox: Option<&BlindBox>,
    approval: Option<&serde_json::Value>,
) -> anyhow::Result<()> {
    if dek_blindbox.is_some() || approval.is_some() {
        bail!("protected DEK blind boxes require the resident agent");
    }
    Ok(())
}

impl Zeroize for OpenedSecret {
    fn zeroize(&mut self) {
        self.plaintext.zeroize();
    }
}

fn deliver_fetch_cmd(
    args: &[OsString],
    config: &CliConfig,
    input: &mut impl Read,
) -> anyhow::Result<u8> {
    if !args.is_empty() {
        bail!("deliver fetch reads its JSON request from stdin and takes no options");
    }

    let unlock = read_store_unlock(config, input)?;
    let input = read_json_input(input, "failed to read deliver fetch JSON from stdin")?;
    let fetch: FetchInput =
        serde_json::from_slice(input.as_slice()).context("deliver fetch JSON is invalid")?;
    let envelope = fetch.material.one_shot()?;
    let (_url, is_loopback) = validate_fetch_input(&fetch.request)?;

    let mut secret = open_one_shot_secret(
        &fetch.name,
        envelope,
        fetch.dek_blindbox.as_ref(),
        fetch.approval.as_ref(),
        &unlock,
        None,
    )
    .context("open failed")?;
    drop(unlock);
    let output = execute_fetch_request(fetch.request, &mut secret, is_loopback)
        .context("fetch request failed")?;
    secret.zeroize();
    drop(secret);

    let exit_code = fetch_output_exit_code(&output);
    serde_json::to_writer(io::stdout(), &output).context("failed to write fetch response JSON")?;
    println!();
    Ok(exit_code)
}

fn validate_fetch_input(request: &FetchRequest) -> anyhow::Result<(Url, bool)> {
    let url = Url::parse(&request.url).context("fetch url is invalid")?;
    let is_loopback = is_loopback_url(&url);
    validate_fetch_url(&url)?;
    validate_allowed_fetch_host(&url, &request.allowed_hosts)?;
    validate_fetch_method(&request.method)?;
    for (name, value) in &request.headers {
        validate_header(name, value)?;
    }
    match &request.inject {
        FetchInject::Bearer => reject_header_conflict(&request.headers, "Authorization")?,
        FetchInject::Header { name } => {
            validate_header_name(name)?;
            reject_header_conflict(&request.headers, name)?;
        }
        FetchInject::Query { name } => {
            validate_query_name(name)?;
            reject_query_conflict(&url, name)?;
        }
    }
    Ok((url, is_loopback))
}

fn execute_fetch_request(
    request: FetchRequest,
    secret: &mut Zeroizing<Vec<u8>>,
    is_loopback: bool,
) -> anyhow::Result<FetchOutput> {
    let mut secret_header: Option<(String, Zeroizing<String>)> = None;
    let mut target_url = Zeroizing::new(request.url.clone());
    let mut redaction_needles: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    match &request.inject {
        FetchInject::Bearer => {
            let credential =
                fetch_header_credential_bytes(secret.as_slice(), "fetch bearer credential")?;
            if !credential.is_empty() {
                redaction_needles.push(Zeroizing::new(credential.to_vec()));
            }
            let secret_text = std::str::from_utf8(credential)
                .context("fetch bearer credential is not valid UTF-8")?;
            let mut bearer =
                Zeroizing::new(String::with_capacity("Bearer ".len() + secret_text.len()));
            bearer.push_str("Bearer ");
            bearer.push_str(secret_text);
            secret_header = Some(("Authorization".to_string(), bearer));
        }
        FetchInject::Header { name } => {
            let credential =
                fetch_header_credential_bytes(secret.as_slice(), "fetch header credential")?;
            if !credential.is_empty() {
                redaction_needles.push(Zeroizing::new(credential.to_vec()));
            }
            let secret_text = std::str::from_utf8(credential)
                .context("fetch header credential is not valid UTF-8")?;
            secret_header = Some((name.clone(), Zeroizing::new(secret_text.to_string())));
        }
        FetchInject::Query { name } => {
            let secret_text = secret_utf8(secret.as_slice(), "fetch query credential")?;
            if !secret.is_empty() {
                redaction_needles.push(Zeroizing::new(secret.as_slice().to_vec()));
                let mut encoded =
                    Zeroizing::new(String::with_capacity(encoded_query_len(secret_text)));
                push_query_encoded(&mut encoded, secret_text);
                redaction_needles.push(Zeroizing::new(encoded.as_bytes().to_vec()));
            }
            target_url = build_secret_query_url(&request.url, name, secret_text)?;
        }
    }
    secret.zeroize();

    let output = perform_fetch(
        &request.method,
        &mut target_url,
        &request.headers,
        secret_header,
        request.body,
        is_loopback,
        redaction_needles.as_slice(),
    )
    .context("fetch request failed")?;
    drop(redaction_needles);
    Ok(output)
}

fn fetch_output_exit_code(output: &FetchOutput) -> u8 {
    if (200..=299).contains(&output.status) {
        0
    } else {
        1
    }
}

fn perform_fetch(
    method: &str,
    url: &mut Zeroizing<String>,
    headers: &BTreeMap<String, String>,
    mut secret_header: Option<(String, Zeroizing<String>)>,
    body: Option<String>,
    is_loopback: bool,
    redaction_needles: &[Zeroizing<Vec<u8>>],
) -> anyhow::Result<FetchOutput> {
    let method = method.to_ascii_uppercase();
    let connect_timeout = Duration::from_secs(FETCH_CONNECT_TIMEOUT_SECS);
    let total_timeout = Duration::from_secs(FETCH_TOTAL_TIMEOUT_SECS);
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout_connect(connect_timeout)
        .timeout_read(total_timeout)
        .timeout_write(total_timeout)
        .timeout(total_timeout)
        .try_proxy_from_env(!is_loopback)
        .build();
    let mut request = agent.request(&method, url.as_str());
    for (name, value) in headers {
        request = request.set(name, value);
    }
    if let Some((name, value)) = secret_header.as_mut() {
        // Accepted egress residual: ureq owns an internal header copy until the
        // request is sent. avault wipes its owned copy immediately after building it.
        request = request.set(name, value.as_str());
        value.zeroize();
    }
    // For query-param injection, the request builder owns the egress URL copy now.
    url.zeroize();

    let response = match body {
        Some(body) => request.send_string(&body),
        None => request.call(),
    };
    let response = match response {
        Ok(response) => response,
        Err(ureq::Error::Status(_, response)) => response,
        Err(ureq::Error::Transport(err)) => {
            let kind = err.kind();
            drop(err);
            return Err(anyhow!("HTTP transport failed: {kind}"));
        }
    };

    let status = response.status();
    let mut response_headers = BTreeMap::new();
    for name in response.headers_names() {
        if let Some(value) = response.header(&name) {
            let name = redact_fetch_header_text(&name, redaction_needles)?;
            let value = redact_fetch_header_text(value, redaction_needles)?;
            response_headers.insert(name, value);
        }
    }
    let body = read_capped_fetch_body(response, redaction_needles)?;
    Ok(FetchOutput {
        status,
        headers: response_headers,
        body,
    })
}

fn read_capped_fetch_body(
    response: ureq::Response,
    redaction_needles: &[Zeroizing<Vec<u8>>],
) -> anyhow::Result<String> {
    let mut reader = response
        .into_reader()
        .take((MAX_FETCH_BODY_BYTES as u64) + 1);
    let mut body = Zeroizing::new(Vec::with_capacity(MAX_FETCH_BODY_BYTES + 1));
    reader
        .read_to_end(&mut body)
        .map_err(|_| anyhow!("failed to read fetch response body"))?;
    if body.len() > MAX_FETCH_BODY_BYTES {
        bail!("fetch response body exceeds size limit");
    }
    redact_fetch_body(&mut body, redaction_needles)?;
    match String::from_utf8(std::mem::take(&mut *body)) {
        Ok(body) => Ok(body),
        Err(err) => {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            Err(anyhow!("fetch response body is not valid UTF-8"))
        }
    }
}

fn redact_fetch_body(
    body: &mut Vec<u8>,
    redaction_needles: &[Zeroizing<Vec<u8>>],
) -> anyhow::Result<()> {
    for needle in redaction_needles {
        redact_verbatim_bytes(body, needle.as_slice())?;
    }
    Ok(())
}

fn redact_verbatim_bytes(body: &mut Vec<u8>, needle: &[u8]) -> anyhow::Result<()> {
    const REDACTION: &[u8] = FETCH_REDACTION.as_bytes();
    if needle.is_empty() {
        return Ok(());
    }
    let mut index = 0;
    let mut matches = 0usize;
    while let Some(relative) = find_subslice(&body[index..], needle) {
        matches += 1;
        index += relative + needle.len();
    }
    if matches == 0 {
        return Ok(());
    }
    let output_len = redacted_body_len(body.len(), matches, needle.len(), REDACTION.len())?;
    if output_len > MAX_FETCH_BODY_BYTES {
        bail!("fetch response body exceeds size limit");
    }

    let mut index = 0;
    let mut redacted = Zeroizing::new(Vec::with_capacity(output_len));
    while let Some(relative) = find_subslice(&body[index..], needle) {
        let found = index + relative;
        redacted.extend_from_slice(&body[index..found]);
        redacted.extend_from_slice(REDACTION);
        index = found + needle.len();
    }
    redacted.extend_from_slice(&body[index..]);
    body.zeroize();
    body.clear();
    body.extend_from_slice(&redacted);
    Ok(())
}

fn redact_fetch_header_text(
    value: &str,
    redaction_needles: &[Zeroizing<Vec<u8>>],
) -> anyhow::Result<String> {
    if redaction_needles.iter().all(|needle| {
        needle.is_empty()
            || !value
                .as_bytes()
                .windows(needle.len())
                .any(|window| window == needle.as_slice())
    }) {
        return Ok(value.to_string());
    }
    let mut bytes = value.as_bytes().to_vec();
    for needle in redaction_needles {
        redact_verbatim_bytes(&mut bytes, needle.as_slice())?;
    }
    match String::from_utf8(bytes) {
        Ok(value) => Ok(value),
        Err(err) => {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            Err(anyhow!(
                "fetch response header is not valid UTF-8 after redaction"
            ))
        }
    }
}

fn redacted_body_len(
    body_len: usize,
    matches: usize,
    needle_len: usize,
    redaction_len: usize,
) -> anyhow::Result<usize> {
    if redaction_len >= needle_len {
        let growth = matches
            .checked_mul(redaction_len - needle_len)
            .context("fetch response body exceeds size limit")?;
        body_len
            .checked_add(growth)
            .context("fetch response body exceeds size limit")
    } else {
        Ok(body_len - matches * (needle_len - redaction_len))
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn deliver_inject_cmd(
    args: &[OsString],
    config: &CliConfig,
    input: &mut impl Read,
) -> anyhow::Result<u8> {
    if !args.is_empty() {
        bail!("deliver inject reads its JSON request from stdin and takes no options");
    }

    let unlock = read_store_unlock(config, input)?;
    let input = read_json_input(input, "failed to read deliver inject JSON from stdin")?;
    let inject: InjectInput =
        serde_json::from_slice(input.as_slice()).context("deliver inject JSON is invalid")?;
    if has_source_input(&inject.secrets) {
        bail!("not_to_file");
    }
    let format = validate_inject_request(&inject.secrets, &inject.format)?;

    let entries = open_named_secrets(inject.secrets, &unlock)?;
    drop(unlock);
    let mut opened = materialize_opened_entries(entries)?;
    let mut rendered = render_inject_file(&opened, &format)?;
    opened.zeroize();
    drop(opened);

    avault_store::atomic_write_secret_file(&inject.path, rendered.as_slice())
        .context("failed to write inject file")?;
    rendered.zeroize();
    println!(r#"{{"ok":true}}"#);
    Ok(0)
}

fn has_source_input(secrets: &[NamedSecretInput]) -> bool {
    secrets
        .iter()
        .any(|s| matches!(s.material, Material::Source { .. }))
}

/// Validate an inject request before opening anything and return its normalized format.
fn validate_inject_request(secrets: &[NamedSecretInput], format: &str) -> anyhow::Result<String> {
    if secrets.is_empty() {
        bail!("deliver inject requires at least one secret");
    }
    let format = format.to_ascii_lowercase();
    if format != "dotenv" && format != "json" {
        bail!("deliver inject format is not implemented in P1.1");
    }
    Ok(format)
}

fn open_named_secrets(
    secrets: Vec<NamedSecretInput>,
    unlock: &StoreUnlock,
) -> anyhow::Result<Vec<OpenedEntry>> {
    let mut opened = Vec::with_capacity(secrets.len());
    let mut seen = BTreeSet::new();
    for secret in &secrets {
        secret.material.one_shot()?;
    }
    let master = load_existing_master_from_unlock(unlock)?;
    for secret in secrets {
        let target_name = secret
            .key
            .or(secret.env)
            .unwrap_or_else(|| secret.name.clone());
        validate_shell_name(&target_name, "secret target name")?;
        if !seen.insert(target_name.clone()) {
            bail!("duplicate secret target name");
        }
        if secret.totp {
            validate_totp_min_ttl(secret.min_ttl_secs, None)?;
        } else if secret.min_ttl_secs.is_some() {
            bail!("min_ttl_secs is only valid when totp is true");
        }
        let plaintext = open_one_shot_secret(
            &secret.name,
            secret.material.one_shot()?,
            secret.dek_blindbox.as_ref(),
            secret.approval.as_ref(),
            unlock,
            Some(&master),
        )
        .with_context(|| format!("open failed for {}", secret.name))?;
        if secret.totp {
            let spec = parse_totp_entry(plaintext, secret.min_ttl_secs)
                .with_context(|| format!("invalid TOTP seed for {}", secret.name))?;
            opened.push(OpenedEntry::Totp {
                name: target_name,
                spec,
                min_ttl_secs: secret.min_ttl_secs,
            });
        } else {
            opened.push(OpenedEntry::Plain(OpenedSecret {
                name: target_name,
                plaintext,
            }));
        }
    }
    Ok(opened)
}

fn render_inject_file(
    secrets: &[OpenedSecret],
    format: &str,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    match format {
        "dotenv" => render_dotenv(secrets),
        "json" => render_json(secrets),
        _ => bail!("deliver inject format is not implemented in P1.1"),
    }
}

fn render_dotenv(secrets: &[OpenedSecret]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let capacity = secrets
        .iter()
        .map(|secret| secret.name.len() + secret.plaintext.len() + 8)
        .sum();
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    for secret in secrets {
        let value = secret_utf8(secret.plaintext.as_slice(), "dotenv value")?;
        write!(out, "{}=", secret.name).context("failed to render dotenv")?;
        write_shell_quoted(&mut out, value).context("failed to render dotenv")?;
        out.push(b'\n');
    }
    Ok(out)
}

fn render_json(secrets: &[OpenedSecret]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let capacity = 4 + secrets
        .iter()
        .map(|secret| secret.name.len() + secret.plaintext.len() + 12)
        .sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    out.extend_from_slice(b"{\n");
    for (index, secret) in secrets.iter().enumerate() {
        let value = secret_utf8(secret.plaintext.as_slice(), "json value")?;
        out.extend_from_slice(b"  ");
        serde_json::to_writer(&mut *out, &secret.name)?;
        out.extend_from_slice(b": ");
        write_json_string(&mut out, value)?;
        if index + 1 != secrets.len() {
            out.push(b',');
        }
        out.push(b'\n');
    }
    out.push(b'}');
    out.push(b'\n');
    Ok(out)
}

fn validate_shell_name(name: &str, label: &str) -> anyhow::Result<()> {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first == '_' || first.is_ascii_uppercase() || first.is_ascii_lowercase() => {
        }
        _ => bail!("invalid {label}"),
    }
    if !chars.all(|ch| {
        ch == '_' || ch.is_ascii_uppercase() || ch.is_ascii_lowercase() || ch.is_ascii_digit()
    }) {
        bail!("invalid {label}");
    }
    Ok(())
}

fn secret_utf8<'a>(bytes: &'a [u8], label: &str) -> anyhow::Result<&'a str> {
    if bytes.contains(&0) {
        bail!("{label} contains NUL byte");
    }
    std::str::from_utf8(bytes).with_context(|| format!("{label} is not valid UTF-8"))
}

fn fetch_header_credential_bytes<'a>(bytes: &'a [u8], label: &str) -> anyhow::Result<&'a [u8]> {
    let trimmed = match bytes.last() {
        Some(b'\r') | Some(b'\n') => &bytes[..bytes.len() - 1],
        _ => bytes,
    };
    if !trimmed.is_ascii() {
        bail!("{label} contains non-ASCII byte");
    }
    if trimmed.iter().any(|byte| is_http_control_byte(*byte)) {
        bail!("{label} contains invalid HTTP header byte");
    }
    Ok(trimmed)
}

fn is_http_control_byte(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7f
}

fn write_shell_quoted(out: &mut Vec<u8>, value: &str) -> anyhow::Result<()> {
    out.push(b'\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.extend_from_slice(b"'\\''");
        } else {
            write!(out, "{ch}")?;
        }
    }
    out.push(b'\'');
    Ok(())
}

fn write_json_string(out: &mut Vec<u8>, value: &str) -> anyhow::Result<()> {
    serde_json::to_writer(out, value).context("failed to render JSON string")
}

fn build_secret_query_url(url: &str, name: &str, value: &str) -> anyhow::Result<Zeroizing<String>> {
    let _ = Url::parse(url).context("fetch url is invalid")?;
    let fragment_start = url.find('#').unwrap_or(url.len());
    let (base, fragment) = url.split_at(fragment_start);
    let separator = if base.contains('?') { '&' } else { '?' };
    let mut out = Zeroizing::new(String::with_capacity(
        base.len() + 1 + encoded_query_len(name) + 1 + encoded_query_len(value) + fragment.len(),
    ));
    out.push_str(base);
    out.push(separator);
    push_query_encoded(&mut out, name);
    out.push('=');
    push_query_encoded(&mut out, value);
    out.push_str(fragment);
    Ok(out)
}

fn push_query_encoded(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char);
            }
            b' ' => out.push('+'),
            other => {
                out.push('%');
                out.push(HEX[(other >> 4) as usize] as char);
                out.push(HEX[(other & 0x0f) as usize] as char);
            }
        }
    }
}

fn encoded_query_len(value: &str) -> usize {
    value
        .as_bytes()
        .iter()
        .map(|byte| match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b' ' => 1,
            _ => 3,
        })
        .sum()
}

fn validate_fetch_method(method: &str) -> anyhow::Result<()> {
    let method = method.to_ascii_uppercase();
    if method.is_empty() || method.bytes().any(|byte| !byte.is_ascii_alphabetic()) {
        bail!("invalid fetch method");
    }
    if matches!(method.as_str(), "TRACE" | "TRACK" | "CONNECT") {
        bail!("fetch method is not allowed");
    }
    Ok(())
}

fn validate_fetch_url(url: &Url) -> anyhow::Result<()> {
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_url(url) => Ok(()),
        "http" => bail!("refusing to attach a credential over plaintext HTTP"),
        _ => bail!("fetch URL scheme must be https, or http for loopback"),
    }
}

fn validate_allowed_fetch_host(url: &Url, allowed_hosts: &[String]) -> anyhow::Result<()> {
    if allowed_hosts.is_empty() {
        bail!("fetch allowed_hosts is required");
    }
    for host in allowed_hosts {
        validate_allowed_host(host)?;
    }
    let Some(host) = fetch_url_host(url) else {
        bail!("fetch url host is required");
    };
    if !allowed_hosts
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed))
    {
        bail!("fetch host is not allowed");
    }
    Ok(())
}

fn validate_allowed_host(host: &str) -> anyhow::Result<()> {
    if host.trim().is_empty()
        || host.trim() != host
        || host.contains('/')
        || host.contains('\\')
        || host.contains('@')
        || host.contains('[')
        || host.contains(']')
        || host.contains('\r')
        || host.contains('\n')
        || host.contains('?')
        || host.contains('#')
    {
        bail!("invalid fetch allowed host");
    }
    if host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err() {
        bail!("invalid fetch allowed host");
    }
    Ok(())
}

fn fetch_url_host(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Domain(host) => Some(host.to_string()),
        Host::Ipv4(addr) => Some(addr.to_string()),
        Host::Ipv6(addr) => Some(addr.to_string()),
    }
}

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(addr)) => addr.is_loopback(),
        Some(Host::Ipv6(addr)) => addr.is_loopback(),
        None => false,
    }
}

fn validate_header(name: &str, value: &str) -> anyhow::Result<()> {
    validate_header_name(name)?;
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        bail!("invalid fetch header value");
    }
    Ok(())
}

fn reject_header_conflict(
    headers: &BTreeMap<String, String>,
    injected_name: &str,
) -> anyhow::Result<()> {
    if headers
        .keys()
        .any(|name| name.eq_ignore_ascii_case(injected_name))
    {
        bail!("fetch request already contains injected header");
    }
    Ok(())
}

fn validate_header_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty()
        || name.eq_ignore_ascii_case("host")
        || name
            .as_bytes()
            .iter()
            .any(|byte| !is_header_token_byte(*byte))
    {
        bail!("invalid fetch header name");
    }
    Ok(())
}

fn is_header_token_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

fn validate_query_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty() || name.contains('\r') || name.contains('\n') {
        bail!("invalid fetch query parameter name");
    }
    Ok(())
}

fn reject_query_conflict(url: &Url, injected_name: &str) -> anyhow::Result<()> {
    if url
        .query_pairs()
        .any(|(name, _)| name.as_ref() == injected_name)
    {
        bail!("fetch request already contains injected query parameter");
    }
    Ok(())
}

fn status_to_exit_code(status: ExitStatus) -> u8 {
    #[cfg(unix)]
    if let Some(signal) = status.signal() {
        return (128 + signal).try_into().unwrap_or(1);
    }

    status
        .code()
        .and_then(|code| code.try_into().ok())
        .unwrap_or(1)
}

fn key_cmd(args: &[OsString], config: &CliConfig, input: &mut impl Read) -> anyhow::Result<u8> {
    let Some(subcmd) = args.first().and_then(|s| s.to_str()) else {
        bail!("missing key subcommand");
    };
    match subcmd {
        "export" => key_export_cmd(config, input),
        "import" => key_import_cmd(&args[1..], config, input),
        "authorize" => key_authorize_cmd(&args[1..], config, input),
        other => bail!("unknown key subcommand: {other}"),
    }
}

fn keypair_cmd(args: &[OsString], config: &CliConfig, input: &mut impl Read) -> anyhow::Result<u8> {
    let Some(subcmd) = args.first().and_then(|s| s.to_str()) else {
        bail!("missing keypair subcommand");
    };
    match subcmd {
        "generate" => keypair_generate_cmd(&args[1..], config, input),
        "import" => keypair_import_cmd(&args[1..], config, input),
        "derive-public" => keypair_derive_public_cmd(&args[1..], config, input),
        other => bail!("unknown keypair subcommand: {other}"),
    }
}

#[derive(Debug, Clone, Copy)]
enum HdPublicProfile {
    BitcoinAddressTypesV1,
}

impl HdPublicProfile {
    fn as_str(self) -> &'static str {
        match self {
            Self::BitcoinAddressTypesV1 => "bitcoin-address-types-v1",
        }
    }
}

impl FromStr for HdPublicProfile {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "bitcoin-address-types-v1" => Ok(Self::BitcoinAddressTypesV1),
            _ => bail!("unsupported HD public profile"),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DerivePublicInput {
    name: String,
    key_envelope: Sealed,
    profile: String,
}

fn keypair_derive_public_cmd(
    args: &[OsString],
    config: &CliConfig,
    input: &mut impl Read,
) -> anyhow::Result<u8> {
    if !args.is_empty() {
        bail!("keypair derive-public reads its JSON request from stdin and takes no options");
    }
    let unlock = read_store_unlock(config, input)?;
    let bytes = read_zeroizing_to_cap(input, MAX_DERIVE_PUBLIC_REQUEST_BYTES)
        .context("failed to read derive-public JSON from stdin")?;
    let request: DerivePublicInput = serde_json::from_slice(bytes.as_slice())
        .map_err(|_| anyhow!("derive-public JSON is invalid"))?;
    let profile = HdPublicProfile::from_str(&request.profile)?;
    if avault_core::envelope_kind(&request.key_envelope)? != avault_core::EnvelopeKind::HdSeed {
        bail!("derive-public requires an HD seed envelope");
    }
    let master = load_existing_master_from_unlock(&unlock)?;
    let plaintext =
        avault_core::open_hd_seed(master.as_bytes(), &request.name, &request.key_envelope)
            .context("HD seed envelope open failed")?;
    drop(master);
    drop(unlock);
    let seed = zeroizing_vec_to_seed64(plaintext)?;
    let accounts = hd_public_accounts(&seed, Some(profile))?;
    drop(seed);
    let output = HdSeedOutput {
        key_type: "hd-seed",
        envelope: None,
        profile: Some(profile.as_str()),
        accounts,
    };
    serde_json::to_writer(io::stdout(), &output).context("failed to write public key JSON")?;
    println!();
    Ok(0)
}

fn hd_public_accounts(
    seed: &[u8; avault_core::BIP39_SEED_BYTES],
    profile: Option<HdPublicProfile>,
) -> anyhow::Result<Vec<HdAccountOutput>> {
    avault_core::derive_hd_accounts(seed)
        .context("HD seed account derivation failed")?
        .into_iter()
        .map(|account| {
            let (bitcoin_p2pkh, bitcoin_p2wpkh) = match profile {
                None => (None, None),
                Some(HdPublicProfile::BitcoinAddressTypesV1) => (
                    Some(hex::encode(avault_core::derive_hd_bitcoin_public_key(
                        seed,
                        account.account,
                        avault_core::BitcoinAddressType::P2pkh,
                    )?)),
                    Some(hex::encode(avault_core::derive_hd_bitcoin_public_key(
                        seed,
                        account.account,
                        avault_core::BitcoinAddressType::P2wpkh,
                    )?)),
                ),
            };
            Ok(HdAccountOutput {
                account: account.account,
                evm: hex::encode(account.evm),
                bitcoin: hex::encode(account.bitcoin),
                solana: hex::encode(account.solana),
                bitcoin_p2pkh,
                bitcoin_p2wpkh,
            })
        })
        .collect()
}

#[derive(Debug)]
struct KeypairOptions {
    name: String,
    curve: Option<String>,
    key_type: Option<String>,
    format: Option<String>,
    profile: Option<HdPublicProfile>,
    blind_box: bool,
}

fn parse_keypair_options(args: &[OsString]) -> anyhow::Result<KeypairOptions> {
    let mut name = None;
    let mut curve = None;
    let mut key_type = None;
    let mut format = None;
    let mut profile = None;
    let mut blind_box = false;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index]
            .to_str()
            .context("keypair options must be valid UTF-8")?;
        match flag {
            "--name" => {
                if name.is_some() {
                    bail!("--name was provided more than once");
                }
                name = Some(
                    args.get(index + 1)
                        .and_then(|value| value.to_str())
                        .context("--name requires a value")?
                        .to_string(),
                );
                index += 2;
            }
            "--curve" => {
                if curve.is_some() {
                    bail!("--curve was provided more than once");
                }
                curve = Some(
                    args.get(index + 1)
                        .and_then(|value| value.to_str())
                        .context("--curve requires a value")?
                        .to_string(),
                );
                index += 2;
            }
            "--type" => {
                if key_type.is_some() {
                    bail!("--type was provided more than once");
                }
                key_type = Some(
                    args.get(index + 1)
                        .and_then(|value| value.to_str())
                        .context("--type requires a value")?
                        .to_string(),
                );
                index += 2;
            }
            "--format" => {
                if format.is_some() {
                    bail!("--format was provided more than once");
                }
                format = Some(
                    args.get(index + 1)
                        .and_then(|value| value.to_str())
                        .context("--format requires a value")?
                        .to_string(),
                );
                index += 2;
            }
            "--profile" => {
                if profile.is_some() {
                    bail!("--profile was provided more than once");
                }
                let value = args
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .context("--profile requires a value")?;
                profile = Some(HdPublicProfile::from_str(value)?);
                index += 2;
            }
            "--blind-box" => {
                if blind_box {
                    bail!("--blind-box was provided more than once");
                }
                blind_box = true;
                index += 1;
            }
            other => bail!("unknown keypair option: {other}"),
        }
    }
    if curve.is_some() && key_type.is_some() {
        bail!("--curve and --type cannot both be provided");
    }
    Ok(KeypairOptions {
        name: name.context("--name is required")?,
        curve,
        key_type,
        format,
        profile,
        blind_box,
    })
}

#[derive(Debug, Serialize)]
struct KeypairOutput {
    envelope: Sealed,
    curve: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    chain: Option<String>,
    public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
}

#[derive(Debug, Serialize)]
struct HdSeedOutput {
    #[serde(rename = "type")]
    key_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    envelope: Option<Sealed>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'static str>,
    accounts: Vec<HdAccountOutput>,
}

#[derive(Debug, Serialize)]
struct HdAccountOutput {
    account: u32,
    evm: String,
    bitcoin: String,
    solana: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    bitcoin_p2pkh: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bitcoin_p2wpkh: Option<String>,
}

fn keypair_generate_cmd(
    args: &[OsString],
    config: &CliConfig,
    input: &mut impl Read,
) -> anyhow::Result<u8> {
    let options = parse_keypair_options(args)?;
    if options.key_type.is_some() {
        bail!("keypair generate does not accept --type");
    }
    if options.profile.is_some() {
        bail!("keypair generate does not accept --profile");
    }
    let curve = options.curve.as_deref().context("--curve is required")?;
    if !matches!(curve, "ed25519" | "secp256k1") {
        bail!("unsupported keypair curve");
    }
    if options.format.is_some() || options.blind_box {
        bail!("keypair generate does not accept --format or --blind-box");
    }
    let unlock = read_store_unlock(config, input)?;
    let master = load_or_create_master_from_unlock(&unlock)?;
    let output = match curve {
        "secp256k1" => {
            let (envelope, public_key) =
                avault_core::generate_sealed_secp256k1_keypair(master.as_bytes(), &options.name)
                    .context("keypair envelope seal failed")?;
            KeypairOutput {
                envelope,
                curve: "secp256k1".to_string(),
                chain: None,
                public_key: hex::encode(public_key),
                address: None,
            }
        }
        "ed25519" => {
            let keypair = avault_core::generate_ed25519_keypair();
            let public_key = keypair.public_key();
            let address = keypair.address();
            let seed = keypair.into_seed();
            let envelope = avault_core::seal(master.as_bytes(), &options.name, seed.as_ref())
                .context("keypair envelope seal failed")?;
            drop(seed);
            KeypairOutput {
                envelope,
                curve: "ed25519".to_string(),
                chain: Some("solana".to_string()),
                public_key: hex::encode(public_key),
                address: Some(address),
            }
        }
        _ => unreachable!("curve validated above"),
    };
    drop(master);
    drop(unlock);
    serde_json::to_writer(io::stdout(), &output).context("failed to write keypair JSON")?;
    println!();
    Ok(0)
}

fn keypair_import_cmd(
    args: &[OsString],
    config: &CliConfig,
    input: &mut impl Read,
) -> anyhow::Result<u8> {
    let options = parse_keypair_options(args)?;
    if let Some(key_type) = options.key_type.as_deref() {
        if key_type != "hd-seed" {
            bail!("unsupported keypair import type");
        }
        return keypair_import_hd_seed_cmd(options, config, input);
    }
    if options.profile.is_some() {
        bail!("--profile is only valid for HD seed import");
    }
    let curve = options.curve.as_deref().context("--curve is required")?;
    if curve != "ed25519" {
        bail!("unsupported keypair curve");
    }
    let format = options.format.context("--format is required")?;
    if !matches!(format.as_str(), "solana-cli-json" | "base58-secret") {
        bail!("unsupported Solana keypair import format");
    }
    let unlock = read_store_unlock(config, input)?;
    let mut raw_input = read_stdin_zeroizing_from(input)
        .context("failed to read Solana keypair import from stdin")?;
    let master = if options.blind_box {
        let blind_box: BlindBox = serde_json::from_slice(raw_input.as_slice())
            .map_err(|_| anyhow!("keypair blind-box JSON is invalid"))?;
        let master = load_existing_master_from_unlock(&unlock)?;
        let opened =
            open_keypair_blind_box(&master, &blind_box, &options.name, "ed25519", &format)?;
        raw_input.zeroize();
        raw_input = opened;
        master
    } else {
        load_or_create_master_from_unlock(&unlock)?
    };
    let keypair = match format.as_str() {
        "solana-cli-json" => avault_core::import_solana_cli_json(raw_input.as_slice()),
        "base58-secret" => {
            let text = std::str::from_utf8(raw_input.as_slice())
                .context("base58 Solana secret key must be UTF-8")?;
            avault_core::import_solana_base58(text)
        }
        _ => unreachable!("format validated above"),
    }
    .context("Solana keypair import failed")?;
    raw_input.zeroize();
    let public_key = keypair.public_key();
    let address = keypair.address();
    let seed = keypair.into_seed();
    let envelope = avault_core::seal(master.as_bytes(), &options.name, seed.as_ref())
        .context("keypair envelope seal failed")?;
    drop(seed);
    drop(master);
    drop(unlock);
    let output = KeypairOutput {
        envelope,
        curve: "ed25519".to_string(),
        chain: Some("solana".to_string()),
        public_key: hex::encode(public_key),
        address: Some(address),
    };
    serde_json::to_writer(io::stdout(), &output).context("failed to write keypair JSON")?;
    println!();
    Ok(0)
}

fn keypair_import_hd_seed_cmd(
    options: KeypairOptions,
    config: &CliConfig,
    input: &mut impl Read,
) -> anyhow::Result<u8> {
    let format = options.format.context("--format is required")?;
    if format != "raw-seed" {
        bail!("unsupported HD seed import format");
    }
    let unlock = read_store_unlock(config, input)?;
    let mut raw_input =
        read_stdin_zeroizing_from(input).context("failed to read HD seed import from stdin")?;
    let (master, seed) = if options.blind_box {
        let blind_box: BlindBox = serde_json::from_slice(raw_input.as_slice())
            .map_err(|_| anyhow!("keypair blind-box JSON is invalid"))?;
        let master = load_existing_master_from_unlock(&unlock)?;
        let opened =
            open_keypair_blind_box(&master, &blind_box, &options.name, "hd-seed", &format)?;
        raw_input.zeroize();
        let seed = zeroizing_vec_to_seed64(opened)?;
        (master, seed)
    } else {
        let seed = zeroizing_vec_to_seed64(raw_input)?;
        let master = load_or_create_master_from_unlock(&unlock)?;
        (master, seed)
    };
    let envelope = avault_core::seal_hd_seed(master.as_bytes(), &options.name, seed.as_ref())
        .context("HD seed envelope seal failed")?;
    drop(master);
    drop(unlock);
    let accounts = hd_public_accounts(&seed, options.profile)?;
    drop(seed);
    let output = HdSeedOutput {
        key_type: "hd-seed",
        envelope: Some(envelope),
        profile: options.profile.map(HdPublicProfile::as_str),
        accounts,
    };
    serde_json::to_writer(io::stdout(), &output).context("failed to write keypair JSON")?;
    println!();
    Ok(0)
}

fn open_keypair_blind_box(
    master: &MasterKey,
    blind_box: &BlindBox,
    name: &str,
    key_type: &str,
    format: &str,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let receiver = avault_core::derive_blind_box_keypair_from_master(master.as_bytes());
    receiver
        .open(
            blind_box,
            &BlindBoxContext::keypair_import(name, key_type, format),
        )
        .context("keypair blind-box open failed")
}

fn key_export_cmd(config: &CliConfig, input: &mut impl Read) -> anyhow::Result<u8> {
    let unlock = read_store_unlock(config, input)?;
    let mut passphrase =
        read_stdin_zeroizing_from(input).context("failed to read passphrase from stdin")?;
    trim_trailing_newlines(passphrase.as_mut());
    let master = load_existing_master_from_unlock(&unlock)?;
    let blob = avault_core::export_master_key(master.as_bytes(), passphrase.as_slice())
        .context("key export failed")?;
    drop(master);
    drop(unlock);
    passphrase.zeroize();
    serde_json::to_writer(io::stdout(), &blob).context("failed to write key export JSON")?;
    println!();
    Ok(0)
}

fn key_import_cmd(
    args: &[OsString],
    config: &CliConfig,
    input: &mut impl Read,
) -> anyhow::Result<u8> {
    let force = parse_flag(args, "--force")?;
    let unlock = read_store_unlock(config, input)?;
    let mut input =
        read_stdin_zeroizing_from(input).context("failed to read key import JSON from stdin")?;
    let mut passphrase =
        import_passphrase_from_json(input.as_slice()).context("key import JSON is invalid")?;
    let blob = import_blob_from_json(input.as_slice()).context("key import JSON is invalid")?;
    input.zeroize();

    trim_trailing_newlines(passphrase.as_mut());
    let key = avault_core::import_master_key(&blob, passphrase.as_slice())
        .context("key import failed")?;
    passphrase.zeroize();

    import_master_with_unlock(&unlock, &key, force)?;
    drop(unlock);
    drop(key);
    println!(r#"{{"ok":true}}"#);
    Ok(0)
}

fn key_authorize_cmd(
    args: &[OsString],
    config: &CliConfig,
    input: &mut impl Read,
) -> anyhow::Result<u8> {
    if !args.is_empty() {
        bail!("key authorize takes no options");
    }
    match read_store_unlock(config, input)? {
        StoreUnlock::Standard(backend) => avault_store::authorize_master_key(backend, || {
            eprintln!(
                "avault: another Keychain authorization is in progress; waiting for its outcome"
            );
        })?,
        unlock @ StoreUnlock::FilePassphrase(_) => {
            drop(load_existing_master_from_unlock(&unlock)?);
        }
    }
    println!(r#"{{"ok":true}}"#);
    Ok(0)
}

fn import_blob_from_json(input: &[u8]) -> anyhow::Result<ExportBlob> {
    let value_start = find_json_field_value(input, b"blob")?;
    let value_end = json_value_end(input, value_start)?;
    serde_json::from_slice(&input[value_start..value_end]).context("key import blob is invalid")
}

fn import_passphrase_from_json(input: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let passphrase_start = find_json_field_value(input, b"passphrase")?;
    if input.get(passphrase_start) != Some(&b'"') {
        bail!("key import passphrase must be a string");
    }
    decode_json_string_bytes(&input[passphrase_start..])
}

fn find_json_field_value(input: &[u8], field: &[u8]) -> anyhow::Result<usize> {
    let mut index = skip_json_ws(input, 0);
    if input.get(index) != Some(&b'{') {
        bail!("key import JSON must be an object");
    }
    index += 1;

    loop {
        index = skip_json_ws(input, index);
        if input.get(index) == Some(&b'}') {
            bail!("key import JSON missing required field");
        }
        if input.get(index) != Some(&b'"') {
            bail!("key import JSON object key expected");
        }

        let key_start = index;
        let key = decode_json_string_bytes(&input[key_start..])?;
        let after_key = json_string_end(&input[key_start..])? + key_start;
        index = after_key;

        let colon = skip_json_ws(input, index);
        if input.get(colon) != Some(&b':') {
            bail!("key import JSON is invalid");
        }
        let value = skip_json_ws(input, colon + 1);
        if key.as_slice() == field {
            return Ok(value);
        }

        index = skip_json_ws(input, json_value_end(input, value)?);
        match input.get(index) {
            Some(b',') => index += 1,
            Some(b'}') => bail!("key import JSON missing required field"),
            _ => bail!("key import JSON is invalid"),
        }
    }
}

fn decode_json_string_bytes(input: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    decode_json_string_bytes_to_cap(input, MAX_STDIN_SECRET_BYTES)
}

fn decode_json_string_bytes_to_cap(
    input: &[u8],
    max_len: usize,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    if input.first() != Some(&b'"') {
        bail!("JSON string expected");
    }

    let mut out = Zeroizing::new(Vec::with_capacity(
        input.len().min(max_len.saturating_add(4)),
    ));
    let mut index = 1;
    while index < input.len() {
        match input[index] {
            b'"' => return Ok(out),
            b'\\' => {
                index += 1;
                let escaped = *input.get(index).context("unterminated JSON escape")?;
                match escaped {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'u' => {
                        let (scalar, consumed) = decode_json_unicode_escape(input, index + 1)?;
                        let mut utf8 = [0u8; 4];
                        out.extend_from_slice(scalar.encode_utf8(&mut utf8).as_bytes());
                        index += consumed;
                    }
                    _ => bail!("invalid JSON escape"),
                }
            }
            byte if byte < 0x20 => bail!("invalid control byte in JSON string"),
            byte => out.push(byte),
        }
        if out.len() > max_len {
            bail!("stdin secret input exceeds the supported size limit");
        }
        index += 1;
    }
    bail!("unterminated JSON string");
}

fn decode_json_unicode_escape(input: &[u8], start: usize) -> anyhow::Result<(char, usize)> {
    let first = decode_hex_quad(input, start)?;
    if (0xD800..=0xDBFF).contains(&first) {
        if input.get(start + 4) != Some(&b'\\') || input.get(start + 5) != Some(&b'u') {
            bail!("invalid JSON surrogate pair");
        }
        let second = decode_hex_quad(input, start + 6)?;
        if !(0xDC00..=0xDFFF).contains(&second) {
            bail!("invalid JSON surrogate pair");
        }
        let codepoint = 0x10000 + (((first - 0xD800) as u32) << 10) + (second - 0xDC00) as u32;
        Ok((
            char::from_u32(codepoint).context("invalid JSON unicode escape")?,
            10,
        ))
    } else if (0xDC00..=0xDFFF).contains(&first) {
        bail!("invalid JSON surrogate pair");
    } else {
        Ok((
            char::from_u32(first as u32).context("invalid JSON unicode escape")?,
            4,
        ))
    }
}

fn decode_hex_quad(input: &[u8], start: usize) -> anyhow::Result<u16> {
    let bytes = input
        .get(start..start + 4)
        .context("short JSON unicode escape")?;
    let mut value = 0u16;
    for byte in bytes {
        value = (value << 4) | u16::from(hex_value(*byte)?);
    }
    Ok(value)
}

fn hex_value(byte: u8) -> anyhow::Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => bail!("invalid JSON unicode escape"),
    }
}

fn json_string_end(input: &[u8]) -> anyhow::Result<usize> {
    if input.first() != Some(&b'"') {
        bail!("JSON string expected");
    }
    let mut index = 1;
    while index < input.len() {
        match input[index] {
            b'"' => return Ok(index + 1),
            b'\\' => {
                index += 1;
                if input.get(index).is_none() {
                    bail!("unterminated JSON escape");
                }
            }
            byte if byte < 0x20 => bail!("invalid control byte in JSON string"),
            _ => {}
        }
        index += 1;
    }
    bail!("unterminated JSON string");
}

fn json_value_end(input: &[u8], start: usize) -> anyhow::Result<usize> {
    match input.get(start).copied().context("missing JSON value")? {
        b'"' => Ok(start + json_string_end(&input[start..])?),
        b'{' | b'[' => json_compound_end(input, start),
        b'-' | b'0'..=b'9' => Ok(json_scalar_end(input, start)),
        b't' if input.get(start..start + 4) == Some(b"true") => Ok(start + 4),
        b'f' if input.get(start..start + 5) == Some(b"false") => Ok(start + 5),
        b'n' if input.get(start..start + 4) == Some(b"null") => Ok(start + 4),
        _ => bail!("invalid JSON value"),
    }
}

fn json_compound_end(input: &[u8], start: usize) -> anyhow::Result<usize> {
    let mut stack = vec![input[start]];
    let mut index = start + 1;
    while index < input.len() {
        match input[index] {
            b'"' => index += json_string_end(&input[index..])?,
            b'{' | b'[' => {
                stack.push(input[index]);
                index += 1;
            }
            b'}' => {
                if stack.pop() != Some(b'{') {
                    bail!("invalid JSON object");
                }
                index += 1;
                if stack.is_empty() {
                    return Ok(index);
                }
            }
            b']' => {
                if stack.pop() != Some(b'[') {
                    bail!("invalid JSON array");
                }
                index += 1;
                if stack.is_empty() {
                    return Ok(index);
                }
            }
            _ => index += 1,
        }
    }
    bail!("unterminated JSON value");
}

fn json_scalar_end(input: &[u8], mut index: usize) -> usize {
    while matches!(
        input.get(index),
        Some(b'-' | b'+' | b'.' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z')
    ) {
        index += 1;
    }
    index
}

fn skip_json_ws(input: &[u8], mut index: usize) -> usize {
    while matches!(input.get(index), Some(b' ' | b'\n' | b'\r' | b'\t')) {
        index += 1;
    }
    index
}

struct DeliverRunOptions {
    name: String,
    env_name: String,
    envelope_file: Option<String>,
}

fn parse_deliver_run_options(args: &[OsString]) -> anyhow::Result<DeliverRunOptions> {
    let mut name = None;
    let mut env_name = None;
    let mut envelope_file = None;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index]
            .to_str()
            .context("deliver run options must be valid UTF-8")?;
        let target = match flag {
            "--name" => &mut name,
            "--env" => &mut env_name,
            "--envelope-file" => &mut envelope_file,
            other => bail!("unknown deliver run option: {other}"),
        };
        if target.is_some() {
            bail!("{flag} was provided more than once");
        }
        let value = args
            .get(index + 1)
            .and_then(|s| s.to_str())
            .with_context(|| format!("{flag} requires a value"))?;
        *target = Some(value.to_string());
        index += 2;
    }

    Ok(DeliverRunOptions {
        name: name.context("--name is required")?,
        env_name: env_name.context("--env is required")?,
        envelope_file,
    })
}

fn parse_flag(args: &[OsString], flag: &str) -> anyhow::Result<bool> {
    let mut seen = false;
    for arg in args {
        if arg == flag {
            seen = true;
        } else {
            bail!("unknown option for key import");
        }
    }
    Ok(seen)
}

#[derive(Debug)]
#[cfg(unix)]
struct AgentOptions {
    socket_path: PathBuf,
    idle_timeout: Duration,
    store: StoreSelection,
    unlock: bool,
}

#[cfg(unix)]
fn agent_cmd(args: &[OsString], config: &CliConfig, input: &mut impl Read) -> anyhow::Result<u8> {
    let options = parse_agent_options(args, config)?;
    run_agent(options, input)
}

#[cfg(not(unix))]
fn agent_cmd(
    _args: &[OsString],
    _config: &CliConfig,
    _input: &mut impl Read,
) -> anyhow::Result<u8> {
    bail!("avault agent is only supported on Unix platforms")
}

#[cfg(unix)]
fn parse_agent_options(args: &[OsString], config: &CliConfig) -> anyhow::Result<AgentOptions> {
    let mut socket_path = None;
    let mut idle_timeout_secs = DEFAULT_AGENT_IDLE_TIMEOUT_SECS;
    let mut store = config.store;
    let mut unlock = false;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index]
            .to_str()
            .context("agent options must be valid UTF-8")?;
        match flag {
            "--socket" => {
                if socket_path.is_some() {
                    bail!("--socket was provided more than once");
                }
                let value = args
                    .get(index + 1)
                    .and_then(|s| s.to_str())
                    .context("--socket requires a value")?;
                socket_path = Some(PathBuf::from(value));
                index += 2;
            }
            "--idle-timeout-secs" => {
                let value = args
                    .get(index + 1)
                    .and_then(|s| s.to_str())
                    .context("--idle-timeout-secs requires a value")?;
                idle_timeout_secs = value
                    .parse::<u64>()
                    .context("--idle-timeout-secs must be an integer")?;
                if idle_timeout_secs == 0 {
                    bail!("--idle-timeout-secs must be positive");
                }
                index += 2;
            }
            "--store" => {
                let value = args
                    .get(index + 1)
                    .and_then(|s| s.to_str())
                    .context("--store requires a value")?;
                store = StoreSelection::parse(value)?;
                index += 2;
            }
            "--unlock" => {
                if unlock {
                    bail!("--unlock was provided more than once");
                }
                unlock = true;
                index += 1;
            }
            other => bail!("unknown agent option: {other}"),
        }
    }
    if unlock && store != StoreSelection::FilePassphrase {
        bail!("--unlock requires --store file-passphrase");
    }

    Ok(AgentOptions {
        socket_path: socket_path.unwrap_or(default_agent_socket_path()?),
        idle_timeout: Duration::from_secs(idle_timeout_secs),
        store,
        unlock,
    })
}

#[cfg(unix)]
fn default_agent_socket_path() -> anyhow::Result<PathBuf> {
    Ok(user_home_dir()?
        .join(".avibe")
        .join("run")
        .join("avault.sock"))
}

#[cfg(unix)]
fn user_home_dir() -> anyhow::Result<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GrantKey {
    grant_id: String,
}

#[cfg(unix)]
#[derive(Clone)]
struct GrantEntry {
    expires_at: BootInstant,
    deks: HashMap<AgentDekKey, Arc<MasterKey>>,
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AgentDekKey {
    purpose: AgentDekPurpose,
    name: String,
    scheme: Option<String>,
    digest_hex: Option<String>,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum AgentDekPurpose {
    Deliver,
    Sign,
}

#[cfg(unix)]
impl AgentDekPurpose {
    fn parse(value: Option<&str>) -> anyhow::Result<Self> {
        match value.unwrap_or("deliver") {
            "deliver" => Ok(Self::Deliver),
            "sign" => Ok(Self::Sign),
            _ => bail!("unsupported grant DEK purpose"),
        }
    }
}

#[cfg(unix)]
struct AgentState {
    grants: HashMap<GrantKey, GrantEntry>,
    used_grant_nonces: HashMap<Vec<u8>, BootInstant>,
    last_activity: BootInstant,
    idle_timeout: Duration,
    shutting_down: bool,
}

#[cfg(unix)]
impl AgentState {
    fn new(idle_timeout: Duration) -> Self {
        Self {
            grants: HashMap::new(),
            used_grant_nonces: HashMap::new(),
            last_activity: BootInstant::now(),
            idle_timeout,
            shutting_down: false,
        }
    }

    fn record_activity(&mut self) {
        // Expire first so activity can never revive grants that already went idle.
        self.purge();
        self.last_activity = BootInstant::now();
    }

    fn purge(&mut self) {
        let now = BootInstant::now();
        if now.duration_since(self.last_activity) >= self.idle_timeout {
            self.grants.clear();
        }
        self.grants.retain(|_, grant| grant.expires_at > now);
        self.used_grant_nonces
            .retain(|_, expires_at| *expires_at > now);
    }

    fn get_live_grant(&self, scope: &GrantKey) -> anyhow::Result<&GrantEntry> {
        let now = BootInstant::now();
        if now.duration_since(self.last_activity) >= self.idle_timeout {
            bail!("grant is missing or expired");
        }
        let grant = self
            .grants
            .get(scope)
            .context("grant is missing or expired")?;
        if grant.expires_at <= now {
            bail!("grant is missing or expired");
        }
        Ok(grant)
    }

    /// Publish a grant atomically with consuming its approval nonces and recording activity, so
    /// maintenance can never purge a grant whose approvals were already spent. A grant that
    /// expired while its DEKs were being opened is rejected without consuming anything.
    fn publish_grant(
        &mut self,
        scope: GrantKey,
        grant: GrantEntry,
        nonces: Vec<(Vec<u8>, BootInstant)>,
    ) -> anyhow::Result<()> {
        if self.shutting_down {
            bail!("agent is shutting down");
        }
        self.purge();
        let now = BootInstant::now();
        // Opening the DEK blind boxes takes time; the TTL or approval deadline may have passed.
        if grant.expires_at <= now {
            bail!("grant expired before it was published");
        }
        if nonces
            .iter()
            .any(|(nonce, _)| self.used_grant_nonces.contains_key(nonce))
        {
            bail!("grant approval was already used");
        }
        self.used_grant_nonces.extend(nonces);
        self.last_activity = now;
        self.grants.insert(scope, grant);
        Ok(())
    }
}

/// Loads the standard master from the machine store for the resident agent.
#[cfg(unix)]
type AgentMasterLoader = Box<dyn Fn(bool) -> anyhow::Result<MasterKey> + Send + Sync>;

#[cfg(unix)]
enum AgentMasterSource {
    /// Unlocked once at startup with an operator passphrase. There is no re-unlock path, so the
    /// key is held for the agent lifetime (DESIGN §13).
    Unlocked(Arc<MasterKey>),
    /// Loaded from the machine store on first standard-tier use and dropped after idle.
    Store(AgentMasterLoader),
}

#[cfg(unix)]
struct CachedMaster {
    key: Arc<MasterKey>,
    last_used: BootInstant,
}

#[cfg(unix)]
struct CachedMasterState {
    entry: Option<CachedMaster>,
    closed: bool,
}

/// The resident agent's standard master.
///
/// Requests that need it share one cached copy; concurrent cold loads share one store access.
/// `cached` is held only for short bookkeeping and never across a load, so maintenance and
/// requests that do not need the master never wait for a slow store.
#[cfg(unix)]
struct AgentMasterCache {
    source: AgentMasterSource,
    idle_timeout: Duration,
    /// Read only inside the `cached` critical section (see `lock_cached`).
    clock: AgentClock,
    cached: Mutex<CachedMasterState>,
    loading: Mutex<()>,
}

#[cfg(unix)]
type AgentClock = Box<dyn Fn() -> BootInstant + Send + Sync>;

#[cfg(unix)]
impl AgentMasterCache {
    fn new(source: AgentMasterSource, idle_timeout: Duration) -> Self {
        Self {
            source,
            idle_timeout,
            clock: Box::new(BootInstant::now),
            cached: Mutex::new(CachedMasterState {
                entry: None,
                closed: false,
            }),
            loading: Mutex::new(()),
        }
    }

    /// Return the master for one crypto operation. Callers drop it as soon as they have opened
    /// their envelopes.
    fn get(&self) -> anyhow::Result<Arc<MasterKey>> {
        self.get_for(false)
    }

    // Only a seal may initialize an empty store. Reads must never create a replacement key.
    fn get_for(&self, create: bool) -> anyhow::Result<Arc<MasterKey>> {
        if let AgentMasterSource::Unlocked(master) = &self.source {
            let (cached, _) = self.lock_cached()?;
            if cached.closed {
                bail!("agent is shutting down");
            }
            return Ok(Arc::clone(master));
        }
        let AgentMasterSource::Store(loader) = &self.source else {
            unreachable!("handled Unlocked variant above");
        };
        if let Some(master) = self.use_cached()? {
            return Ok(master);
        }
        let _loading = self.loading.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(master) = self.use_cached()? {
            return Ok(master);
        }
        let master = Arc::new(loader(create).context("failed to load standard master key")?);
        let (mut cached, now) = self.lock_cached()?;
        if cached.closed {
            // Shutdown started while the store load was in flight; drop without caching.
            drop(cached);
            drop(master);
            bail!("agent is shutting down");
        }
        cached.entry = Some(CachedMaster {
            key: Arc::clone(&master),
            last_used: now,
        });
        Ok(master)
    }

    /// Drop a store-loaded master that has not been used for the idle timeout.
    fn purge(&self) -> anyhow::Result<()> {
        let (mut cached, now) = self.lock_cached()?;
        self.expire(&mut cached.entry, now);
        Ok(())
    }

    fn use_cached(&self) -> anyhow::Result<Option<Arc<MasterKey>>> {
        let (mut cached, now) = self.lock_cached()?;
        if cached.closed {
            bail!("agent is shutting down");
        }
        self.expire(&mut cached.entry, now);
        Ok(cached.entry.as_mut().map(|entry| {
            entry.last_used = now;
            Arc::clone(&entry.key)
        }))
    }

    fn expire(&self, cached: &mut Option<CachedMaster>, now: BootInstant) {
        if cached
            .as_ref()
            .is_some_and(|cached| now.duration_since(cached.last_used) >= self.idle_timeout)
        {
            *cached = None;
        }
    }

    /// Permanently close the cache and drop any cached master immediately on shutdown.
    fn close(&self) {
        let mut cached = self.cached.lock().unwrap_or_else(PoisonError::into_inner);
        cached.closed = true;
        cached.entry = None;
    }

    /// Lock the cache, then read the clock inside the critical section. Updates are therefore
    /// applied in time order: a stale reading can never overwrite a newer `last_used`.
    fn lock_cached(&self) -> anyhow::Result<(MutexGuard<'_, CachedMasterState>, BootInstant)> {
        let cached = self
            .cached
            .lock()
            .map_err(|_| anyhow!("agent master cache lock is poisoned"))?;
        Ok((cached, (self.clock)()))
    }
}

/// State shared by the listener and every connection worker.
#[cfg(unix)]
struct AgentShared {
    keypair: BlindBoxKeypair,
    state: Mutex<AgentState>,
    master: AgentMasterCache,
    sources: source::Cache,
    shutting_down: AtomicBool,
    critical_commits: AtomicUsize,
    active_run_children: AtomicUsize,
}

#[cfg(unix)]
struct CriticalCommitGuard<'a>(&'a AgentShared);

#[cfg(unix)]
impl Drop for CriticalCommitGuard<'_> {
    fn drop(&mut self) {
        self.0.critical_commits.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(unix)]
struct ActiveRunChildGuard<'a>(&'a AgentShared);

#[cfg(unix)]
impl Drop for ActiveRunChildGuard<'_> {
    fn drop(&mut self) {
        self.0.active_run_children.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(unix)]
impl AgentShared {
    fn new(keypair: BlindBoxKeypair, source: AgentMasterSource, idle_timeout: Duration) -> Self {
        Self {
            keypair,
            state: Mutex::new(AgentState::new(idle_timeout)),
            master: AgentMasterCache::new(source, idle_timeout),
            sources: source::Cache::default(),
            shutting_down: AtomicBool::new(false),
            critical_commits: AtomicUsize::new(0),
            active_run_children: AtomicUsize::new(0),
        }
    }

    fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    /// Enter a short filesystem commit phase (e.g. `deliver.inject` atomic write/fsync/rename)
    /// that must finish cleanly so no temporary plaintext file is left behind if shutdown starts.
    fn begin_critical_commit(&self) -> Option<CriticalCommitGuard<'_>> {
        self.critical_commits.fetch_add(1, Ordering::SeqCst);
        let guard = CriticalCommitGuard(self);
        if self.shutting_down.load(Ordering::SeqCst) {
            drop(guard);
            return None;
        }
        Some(guard)
    }

    fn critical_commit_count(&self) -> usize {
        self.critical_commits.load(Ordering::SeqCst)
    }

    /// Register an active `deliver.run` child process group so shutdown drains its cancellation
    /// sequence and reaping before the agent exits.
    fn begin_run_child(&self) -> Option<ActiveRunChildGuard<'_>> {
        self.active_run_children.fetch_add(1, Ordering::SeqCst);
        let guard = ActiveRunChildGuard(self);
        if self.shutting_down.load(Ordering::SeqCst) {
            drop(guard);
            return None;
        }
        Some(guard)
    }

    fn active_run_child_count(&self) -> usize {
        self.active_run_children.load(Ordering::SeqCst)
    }

    fn state(&self) -> anyhow::Result<MutexGuard<'_, AgentState>> {
        self.state
            .lock()
            .map_err(|_| anyhow!("agent state lock is poisoned"))
    }

    /// Periodic maintenance on the listener thread. Takes only short locks.
    fn purge(&self) -> anyhow::Result<()> {
        self.state()?.purge();
        self.sources.purge();
        self.master.purge()
    }

    /// Reject further requests and drop cached grants and store-loaded master on shutdown.
    ///
    /// Consumed approval nonces stay intact until `AgentShared` drops after all workers finish so
    /// an already-connected client can never replay a consumed approval during shutdown drain.
    fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.shutting_down = true;
        state.grants.clear();
        drop(state);
        self.sources.close();
        self.master.close();
    }
}

/// Open grant-covered material for one request.
///
/// Key handles exist only inside `open` and are dropped before this returns, so no DEK or master
/// is held while the caller runs a child, fetches, or writes a file. The grant is checked before
/// any master load, and activity is recorded only after a successful open, so invalid requests
/// neither touch the machine store nor extend the idle window.
#[cfg(unix)]
fn open_with_grant<T>(
    agent: &AgentShared,
    scope: &GrantKey,
    needs_standard_master: bool,
    open: impl FnOnce(&GrantEntry, Option<&MasterKey>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    agent.state()?.get_live_grant(scope)?;
    let master = if needs_standard_master {
        Some(agent.master.get()?)
    } else {
        None
    };
    let grant = agent.state()?.get_live_grant(scope)?.clone();
    let opened = open(&grant, master.as_deref());
    drop(grant);
    drop(master);
    let opened = opened?;
    agent.state()?.record_activity();
    Ok(opened)
}

/// Bounds concurrently served connections so a burst cannot exhaust threads or descriptors.
#[cfg(unix)]
struct AgentAdmission {
    active: AtomicUsize,
    limit: usize,
}

#[cfg(unix)]
struct AgentPermit(Arc<AgentAdmission>);

#[cfg(unix)]
impl AgentAdmission {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            active: AtomicUsize::new(0),
            limit,
        })
    }

    fn try_admit(self: &Arc<Self>) -> Option<AgentPermit> {
        let mut active = self.active.load(Ordering::Acquire);
        while active < self.limit {
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(AgentPermit(Arc::clone(self))),
                Err(current) => active = current,
            }
        }
        None
    }

    fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

#[cfg(unix)]
impl Drop for AgentPermit {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum AgentRequest {
    Pubkey,
    Grant(AgentGrantRequest),
    Release(AgentGrantScopeRequest),
    Revoke(AgentGrantScopeRequest),
    #[serde(rename = "deliver.run")]
    DeliverRun(AgentRunDeliverRequest),
    #[serde(rename = "deliver.fetch")]
    DeliverFetch(AgentFetchDeliverRequest),
    #[serde(rename = "deliver.inject")]
    DeliverInject(AgentInjectDeliverRequest),
    Sign(AgentSignRequest),
    Totp(AgentTotpRequest),
}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
struct AgentTotpRequest {
    grant_id: Option<String>,
    name: String,
    #[serde(flatten)]
    material: Material,
    #[serde(default)]
    min_ttl_secs: Option<u64>,
    #[serde(default, rename = "context")]
    _context: Option<serde_json::Value>,
}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentGrantScopeRequest {
    grant_id: String,
}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentGrantRequest {
    grant_id: String,
    #[serde(default)]
    purpose: Option<String>,
    ttl_secs: Option<u64>,
    deks: Vec<AgentDekInput>,
}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentDekInput {
    name: String,
    dek_blindbox: BlindBox,
    approval: ApprovalContextInput,
    #[serde(default)]
    scheme: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentRunDeliverRequest {
    grant_id: Option<String>,
    command: Vec<String>,
    secrets: Vec<EnvSecretInput>,
    #[serde(default, rename = "context")]
    _context: Option<serde_json::Value>,
}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentFetchDeliverRequest {
    grant_id: Option<String>,
    auth: AgentAuthSecretInput,
    request: FetchRequest,
    #[serde(default, rename = "context")]
    _context: Option<serde_json::Value>,
}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
struct AgentAuthSecretInput {
    name: String,
    #[serde(flatten)]
    material: Material,
}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentInjectDeliverRequest {
    grant_id: Option<String>,
    path: PathBuf,
    #[serde(default = "default_inject_format")]
    format: String,
    secrets: Vec<NamedSecretInput>,
    #[serde(default, rename = "context")]
    _context: Option<serde_json::Value>,
}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentSignRequest {
    grant_id: String,
    name: String,
    key_envelope: Sealed,
    digest: String,
    scheme: String,
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct AgentResponse<T: Serialize> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// The error's stable code (see [`error_code`]); absent for errors without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct AgentGrantOutput {
    granted: usize,
    ttl_secs: u64,
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct AgentReleaseOutput {
    released: bool,
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct AgentRunOutput {
    exit_code: u8,
}

#[cfg(unix)]
fn run_agent(options: AgentOptions, input: &mut impl Read) -> anyhow::Result<u8> {
    avault_store::harden_process_memory();
    let source = if options.unlock {
        let mut passphrase =
            read_passphrase_line(input).context("failed to read store passphrase from stdin")?;
        let master = avault_store::load_or_create_passphrase_master_key(passphrase.as_slice())
            .context("failed to unlock passphrase master key")?;
        passphrase.zeroize();
        AgentMasterSource::Unlocked(Arc::new(master))
    } else {
        let backend = match options.store {
            StoreSelection::Auto => Backend::Auto,
            StoreSelection::Keychain => Backend::Keychain,
            StoreSelection::Tpm => Backend::Tpm,
            StoreSelection::File => Backend::File,
            StoreSelection::FilePassphrase => {
                bail!("file-passphrase agent requires --unlock")
            }
        };
        AgentMasterSource::Store(Box::new(move |create| {
            if create {
                avault_store::load_or_create_master_key(backend)
            } else {
                avault_store::load_master_key(backend)
            }
        }))
    };
    let keypair = avault_core::generate_blind_box_keypair();
    let (listener, bound_id) = bind_agent_socket(&options.socket_path)?;
    listener
        .set_nonblocking(true)
        .context("failed to configure agent socket")?;
    let mut shared = AgentShared::new(keypair, source, options.idle_timeout);
    shared.sources.set_runtime(
        options
            .socket_path
            .parent()
            .context("missing agent runtime directory")?,
    );
    let agent = Arc::new(shared);
    let admission = AgentAdmission::new(MAX_AGENT_CONNECTIONS);

    loop {
        if agent_socket_is_superseded(&options.socket_path, bound_id) {
            // Stop accepting on the orphaned listener without touching the path
            // (which may already belong to a replacement agent), reject new
            // frames on existing connections while keeping replay nonces intact
            // until workers drain, then exit cleanly so key material drops.
            drop(listener);
            agent.begin_shutdown();
            drain_agent_workers(&admission, &agent, AGENT_DRAIN_TIMEOUT);
            return Ok(0);
        }
        agent.purge()?;
        match listener.accept() {
            Ok((stream, _)) => {
                dispatch_agent_connection(stream, &agent, &admission, spawn_agent_worker)
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(AGENT_POLL_INTERVAL);
            }
            Err(err) => {
                // Descriptor or memory exhaustion affects only the pending client; keep serving.
                eprintln!("avault agent: failed to accept connection: {err}");
                std::thread::sleep(AGENT_POLL_INTERVAL);
            }
        }
    }
}

#[cfg(unix)]
type AgentWorker = Box<dyn FnOnce() + Send + 'static>;

/// Hand one accepted connection to a worker, or refuse only that connection when the agent is
/// at capacity or cannot start a worker. Never fails the listener.
#[cfg(unix)]
fn dispatch_agent_connection(
    stream: UnixStream,
    agent: &Arc<AgentShared>,
    admission: &Arc<AgentAdmission>,
    spawn: impl FnOnce(AgentWorker) -> io::Result<()>,
) {
    let Some(permit) = admission.try_admit() else {
        reject_agent_connection(&stream, "agent is busy; retry later");
        return;
    };
    let rejection = stream.try_clone().ok();
    let agent = Arc::clone(agent);
    let worker: AgentWorker = Box::new(move || {
        let _permit = permit;
        if let Err(err) = run_agent_connection(stream, &agent) {
            eprintln!("avault agent connection: {err:#}");
        }
    });
    if let Err(err) = spawn(worker) {
        // `spawn` dropped the unstarted worker, releasing its permit and connection handle.
        eprintln!("avault agent: failed to start connection worker: {err}");
        if let Some(stream) = rejection {
            reject_agent_connection(&stream, "agent could not start a worker; retry later");
        }
    }
}

#[cfg(unix)]
fn spawn_agent_worker(worker: AgentWorker) -> io::Result<()> {
    std::thread::Builder::new()
        .name("avault-agent-client".to_string())
        .spawn(worker)
        .map(drop)
}

/// Best-effort refusal frame. One nonblocking write only: a client that does not read must never
/// stall the listener.
#[cfg(unix)]
fn reject_agent_connection(stream: &UnixStream, message: &str) {
    let Ok(body) = serde_json::to_vec(&AgentResponse::<serde_json::Value> {
        ok: false,
        result: None,
        error: Some(message.to_string()),
        code: None,
    }) else {
        return;
    };
    let Ok(len) = u32::try_from(body.len()) else {
        return;
    };
    let mut frame = len.to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    if stream.set_nonblocking(true).is_ok() {
        let _ = (&*stream).write(&frame);
    }
}

#[cfg(unix)]
fn run_agent_connection(mut stream: UnixStream, agent: &AgentShared) -> anyhow::Result<()> {
    stream
        .set_nonblocking(true)
        .context("failed to configure agent connection")?;
    authorize_peer(&stream).map_err(|err| {
        let _ = write_agent_error_frame(&mut stream, &err);
        err
    })?;
    loop {
        if agent.is_shutting_down() {
            return Ok(());
        }
        let frame = match read_agent_frame(&mut stream, &agent.shutting_down) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(()),
            Err(err) => {
                if agent.is_shutting_down() {
                    return Ok(());
                }
                let _ = write_agent_error_frame(&mut stream, &err);
                return Err(err);
            }
        };
        let response = handle_agent_frame(frame.as_slice(), agent, Some(&stream));
        drop(frame);
        if let Err(err) = write_agent_frame(&mut stream, &response) {
            if avault_store::unix_stream_peer_disconnected(&stream) {
                return Ok(());
            }
            return Err(err);
        }
        if agent.is_shutting_down() {
            return Ok(());
        }
    }
}

// Idle connections wake within AGENT_POLL_INTERVAL (200ms) once shutting_down is set;
// this upper bound lets already-admitted short commits (such as deliver.inject temp-file
// fsync/rename) finish cleanly so destructors and zeroization run deterministically.
#[cfg(unix)]
const AGENT_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(unix)]
const AGENT_DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(20);
#[cfg(unix)]
static BIND_SOCKET_COUNTER: AtomicUsize = AtomicUsize::new(0);

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BoundSocketId {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
fn agent_socket_is_superseded(path: &Path, expected: BoundSocketId) -> bool {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            !(metadata.file_type().is_socket()
                && metadata.dev() == expected.dev
                && metadata.ino() == expected.ino)
        }
        Err(err) if err.kind() == io::ErrorKind::Interrupted => false,
        Err(_) => true,
    }
}

#[cfg(unix)]
fn drain_agent_workers(admission: &AgentAdmission, agent: &AgentShared, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while admission.active_count() > 0 && Instant::now() < deadline {
        std::thread::sleep(AGENT_DRAIN_POLL_INTERVAL);
    }
    // Never exit mid-atomic-write of a secret file or mid-cancellation of an isolated deliver.run
    // child group even if the general drain deadline passed.
    while agent.critical_commit_count() > 0 || agent.active_run_child_count() > 0 {
        std::thread::sleep(AGENT_DRAIN_POLL_INTERVAL);
    }
}

// Conservative POSIX sun_path byte budgets (excluding trailing NUL): 103 on macOS/BSD (104-byte
// sun_path) and 107 on Linux (108-byte sun_path).
#[cfg(unix)]
const MAX_UNIX_SOCKET_PATH_BYTES: usize = if cfg!(target_os = "linux") { 107 } else { 103 };

#[cfg(unix)]
fn validate_unix_socket_path_len(path: &Path) -> anyhow::Result<()> {
    if path.as_os_str().as_bytes().len() > MAX_UNIX_SOCKET_PATH_BYTES {
        bail!("agent socket path exceeds maximum Unix socket address length");
    }
    Ok(())
}

#[cfg(unix)]
fn bind_agent_socket(path: &Path) -> anyhow::Result<(UnixListener, BoundSocketId)> {
    validate_unix_socket_path_len(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure_agent_socket_parent(parent)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            if UnixStream::connect(path).is_ok() {
                bail!("agent socket is already in use");
            }
            fs::remove_file(path).context("failed to remove stale agent socket")?;
        }
        Ok(_) => bail!("agent socket path already exists and is not a socket"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).context("failed to inspect agent socket path"),
    }

    // Bind a fresh, uncolliding private sibling socket without ever unlinking an unowned
    // entry, inspect its (dev, ino) before publishing, and publish atomically via hard_link.
    let mut listener = None;
    let mut tmp_path = PathBuf::new();
    for attempt in 0..64 {
        let seq = BIND_SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed);
        let short_name = if attempt < 26 {
            format!(".{}", (b'a' + attempt as u8) as char)
        } else {
            format!(".s{:x}", seq)
        };
        let candidate = parent.join(short_name);
        if candidate.as_os_str().as_bytes().len() > MAX_UNIX_SOCKET_PATH_BYTES {
            bail!("agent socket parent directory is too long to stage socket safely");
        }
        if fs::symlink_metadata(&candidate).is_ok() {
            continue;
        }
        match UnixListener::bind(&candidate) {
            Ok(bound) => {
                tmp_path = candidate;
                listener = Some(bound);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AddrInUse => continue,
            Err(err) => return Err(err).context("failed to bind agent socket"),
        }
    }
    let listener = listener.context("failed to allocate staging socket path")?;
    let publish = (|| -> anyhow::Result<BoundSocketId> {
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .context("failed to secure agent socket")?;
        let bound_meta =
            fs::symlink_metadata(&tmp_path).context("failed to inspect bound agent socket")?;
        if !bound_meta.file_type().is_socket() {
            bail!("bound agent socket path is not a socket");
        }
        let bound_id = BoundSocketId {
            dev: bound_meta.dev(),
            ino: bound_meta.ino(),
        };
        fs::hard_link(&tmp_path, path).context("failed to publish agent socket")?;
        Ok(bound_id)
    })();
    let _ = fs::remove_file(&tmp_path);
    let bound_id = publish?;
    Ok((listener, bound_id))
}

#[cfg(unix)]
fn ensure_agent_socket_parent(parent: &Path) -> anyhow::Result<()> {
    if !parent.exists() {
        let mut missing = Vec::new();
        let mut current = parent;
        while !current.exists() {
            missing.push(current.to_path_buf());
            current = match current.parent() {
                Some(next) if !next.as_os_str().is_empty() => next,
                _ => Path::new("."),
            };
        }
        for dir in missing.iter().rev() {
            match fs::create_dir(dir) {
                Ok(()) => secure_agent_runtime_directory(dir)?,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    validate_agent_runtime_directory(dir)?
                }
                Err(err) => return Err(err).context("failed to create agent runtime directory"),
            }
        }
    }
    validate_agent_runtime_directory(parent)?;
    validate_agent_home_ancestors(parent)?;
    Ok(())
}

#[cfg(unix)]
fn secure_agent_runtime_directory(path: &Path) -> anyhow::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .context("failed to secure agent runtime directory")
}

#[cfg(unix)]
fn validate_agent_runtime_directory(path: &Path) -> anyhow::Result<()> {
    let metadata = fs::metadata(path).context("failed to stat agent runtime directory")?;
    if !metadata.is_dir() {
        bail!("agent runtime path parent is not a directory");
    }
    if metadata.uid() != avault_store::effective_uid() {
        bail!("agent runtime directory is not owned by the current user");
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        bail!("agent runtime directory mode is too open");
    }
    Ok(())
}

#[cfg(unix)]
fn validate_agent_home_ancestors(parent: &Path) -> anyhow::Result<()> {
    let Ok(home) = user_home_dir() else {
        return Ok(());
    };
    let mut current = parent.parent();
    while let Some(path) = current {
        if path == home {
            break;
        }
        if !path.starts_with(&home) {
            break;
        }
        validate_agent_runtime_directory(path)?;
        current = path.parent();
    }
    Ok(())
}

#[cfg(unix)]
fn handle_agent_frame(
    frame: &[u8],
    agent: &AgentShared,
    peer_stream: Option<&UnixStream>,
) -> Zeroizing<Vec<u8>> {
    if agent.is_shutting_down() {
        return Zeroizing::new(
            serde_json::to_vec(&agent_error_response(&anyhow!("agent is shutting down")))
                .expect("agent error response serializes"),
        );
    }
    let response = system::agent::dispatch(frame, agent).and_then(|system| match system {
        Some(bytes) => Ok(bytes),
        None => {
            let mut usage = source::Usage::classify(frame, peer_stream);
            let result = if usage.source_verb {
                source::dispatch(frame, agent, &mut usage)
            } else {
                handle_agent_frame_inner(frame, agent, peer_stream, &mut usage)
            };
            usage.finish(result)
        }
    });
    response.unwrap_or_else(|err| {
        Zeroizing::new(
            serde_json::to_vec(&agent_error_response(&err))
                .expect("agent error response serializes"),
        )
    })
}

#[cfg(unix)]
fn handle_agent_frame_inner(
    frame: &[u8],
    agent: &AgentShared,
    peer_stream: Option<&UnixStream>,
    usage: &mut source::Usage,
) -> anyhow::Result<serde_json::Value> {
    let request: AgentRequest = serde_json::from_slice(frame).map_err(|_| {
        if usage.active {
            source::Code::Failed.into()
        } else {
            anyhow!("agent frame JSON is invalid")
        }
    })?;
    match request {
        AgentRequest::Pubkey => agent_ok(PubkeyOutput {
            public_key: agent.keypair.public_key_b64(),
            fingerprint: agent.keypair.fingerprint_hex(),
        }),
        AgentRequest::Grant(request) => {
            if request.deks.is_empty() {
                bail!("grant requires at least one DEK");
            }
            let key = grant_key_from_id(request.grant_id)?;
            let ttl_secs = request.ttl_secs.unwrap_or(DEFAULT_AGENT_GRANT_TTL_SECS);
            if ttl_secs == 0 {
                bail!("grant ttl_secs must be positive");
            }
            if ttl_secs > MAX_AGENT_GRANT_TTL_SECS {
                bail!("grant ttl_secs exceeds maximum");
            }
            let requested_expires_at = BootInstant::now()
                .checked_add(Duration::from_secs(ttl_secs))
                .context("grant expiration is invalid")?;
            let mut deks = HashMap::with_capacity(request.deks.len());
            let grant_id = key.grant_id.clone();
            let mut used_nonces = Vec::with_capacity(request.deks.len());
            let mut grant_expires_at = requested_expires_at;
            let purpose = AgentDekPurpose::parse(request.purpose.as_deref())?;
            for dek in request.deks {
                let approval = parse_approval_context(&dek.approval)?;
                validate_approval_not_expired(approval.expires_at_unix)?;
                let approval_expires_at = approval_expiry_instant(approval.expires_at_unix)?;
                grant_expires_at = grant_expires_at.min(approval_expires_at);
                if used_nonces
                    .iter()
                    .any(|(nonce, _): &(Vec<u8>, BootInstant)| {
                        nonce.as_slice() == approval.nonce.as_slice()
                    })
                {
                    bail!("duplicate grant approval nonce");
                }
                let (context, key) = match purpose {
                    AgentDekPurpose::Deliver => {
                        if dek.scheme.is_some() || dek.digest.is_some() {
                            bail!("deliver grant DEK must not include signing fields");
                        }
                        (
                            BlindBoxContext::agent_deliver(&grant_id, &dek.name)
                                .with_approval(&approval.nonce, approval.expires_at_unix)
                                .with_operation_hash(agent_deliver_operation_hash(
                                    &dek.name, ttl_secs,
                                )),
                            AgentDekKey {
                                purpose,
                                name: dek.name.clone(),
                                scheme: None,
                                digest_hex: None,
                            },
                        )
                    }
                    AgentDekPurpose::Sign => {
                        let scheme = dek.scheme.context("sign grant DEK requires scheme")?;
                        let parsed_scheme = SignatureScheme::from_str(&scheme)?;
                        if parsed_scheme == SignatureScheme::Ed25519 {
                            bail!(
                                "protected ed25519 signing is not supported yet; trusted Solana transaction context is required"
                            );
                        }
                        let digest_hex = dek.digest.context("sign grant DEK requires digest")?;
                        let digest = decode_hex_32(&digest_hex, "digest")?;
                        let digest_key_hex = hex::encode(digest);
                        (
                            BlindBoxContext::agent_sign(&grant_id, &dek.name, &scheme, &digest)
                                .with_approval(&approval.nonce, approval.expires_at_unix)
                                .with_operation_hash(agent_sign_operation_hash(
                                    &scheme, &digest, ttl_secs,
                                )),
                            AgentDekKey {
                                purpose,
                                name: dek.name.clone(),
                                scheme: Some(scheme),
                                digest_hex: Some(digest_key_hex),
                            },
                        )
                    }
                };
                if deks.contains_key(&key) {
                    bail!("duplicate grant DEK name");
                }
                let opened = agent
                    .keypair
                    .open(&dek.dek_blindbox, &context)
                    .context("DEK blind-box open failed")?;
                let released_dek = zeroizing_vec_to_key32(opened, "released DEK")?;
                let locked = Arc::new(
                    MasterKey::from_bytes(&released_dek).context("failed to lock released DEK")?,
                );
                drop(released_dek);
                deks.insert(key, locked);
                used_nonces.push((approval.nonce, approval_expires_at));
            }
            let granted = deks.len();
            agent.state()?.publish_grant(
                key,
                GrantEntry {
                    expires_at: grant_expires_at,
                    deks,
                },
                used_nonces,
            )?;
            agent_ok(AgentGrantOutput { granted, ttl_secs })
        }
        AgentRequest::Release(request) | AgentRequest::Revoke(request) => {
            let key = grant_key_from_scope(request)?;
            let mut state = agent.state()?;
            state.purge();
            let released = state.grants.remove(&key).is_some();
            if released {
                state.record_activity();
            }
            drop(state);
            agent_ok(AgentReleaseOutput { released })
        }
        AgentRequest::DeliverRun(request) => {
            let AgentRunDeliverRequest {
                grant_id,
                command,
                secrets,
                _context: _,
            } = request;
            if command.is_empty() {
                bail!("deliver run requires a command");
            }
            if secrets.is_empty() {
                bail!("deliver run requires at least one secret");
            }
            reject_agent_env_one_shot_fields(&secrets)?;
            if peer_stream.is_some_and(avault_store::unix_stream_peer_disconnected) {
                bail!("agent client disconnected before delivery");
            }
            let delivery =
                Delivery::prepare(agent, usage, grant_id, secrets.iter().map(|s| &s.material))?;
            let entries = delivery.open(agent, |keys| open_env_secrets_for_agent(secrets, keys))?;
            let opened = materialize_opened_entries(entries)?;
            delivery.hand_over(agent, peer_stream)?;
            let command: Vec<OsString> = command.into_iter().map(OsString::from).collect();
            let exit_code =
                run_agent_child_with_opened_env(&command, opened, true, agent, peer_stream)?;
            agent_ok(AgentRunOutput { exit_code })
        }
        AgentRequest::DeliverFetch(request) => {
            let AgentFetchDeliverRequest {
                grant_id,
                auth,
                request,
                _context: _,
            } = request;
            let (_url, is_loopback) = validate_fetch_input(&request)?;
            let delivery = Delivery::prepare(agent, usage, grant_id, [&auth.material])?;
            let mut secret = delivery.open(agent, |keys| {
                keys.value(&auth.name, &auth.material)
                    .context("open failed")
            })?;
            delivery.hand_over(agent, peer_stream)?;
            let output = execute_fetch_request(request, &mut secret, is_loopback)
                .context("fetch request failed")?;
            secret.zeroize();
            agent_ok(output)
        }
        AgentRequest::DeliverInject(request) => {
            let AgentInjectDeliverRequest {
                grant_id,
                path,
                format,
                secrets,
                _context: _,
            } = request;
            // Reject the whole plan before admission, key lookup or any provider I/O.
            if has_source_input(&secrets) {
                return Err(source::Code::NotToFile.into());
            }
            reject_agent_named_one_shot_fields(&secrets)?;
            let format = validate_inject_request(&secrets, &format)?;
            let delivery =
                Delivery::prepare(agent, usage, grant_id, secrets.iter().map(|s| &s.material))?;
            let entries =
                delivery.open(agent, |keys| open_named_secrets_for_agent(secrets, keys))?;
            let mut opened = materialize_opened_entries(entries)?;
            let mut rendered = render_inject_file(&opened, &format)?;
            opened.zeroize();
            drop(opened);
            let Some(_commit_guard) = agent.begin_critical_commit() else {
                rendered.zeroize();
                bail!("agent is shutting down");
            };
            delivery.hand_over(agent, peer_stream)?;
            avault_store::atomic_write_secret_file(&path, rendered.as_slice())
                .context("failed to write inject file")?;
            drop(_commit_guard);
            rendered.zeroize();
            agent_ok(serde_json::json!({ "ok": true }))
        }
        AgentRequest::Sign(request) => {
            let scope = grant_key_from_id(request.grant_id)?;
            let scheme = SignatureScheme::from_str(&request.scheme)?;
            if scheme == SignatureScheme::Ed25519 {
                bail!("protected ed25519 signing is not supported yet; trusted Solana transaction context is required");
            }
            let digest = decode_hex_32(&request.digest, "digest")?;
            let key_plaintext = open_with_grant(agent, &scope, false, |grant, _| {
                open_signing_key_with_grant(
                    &request.name,
                    &request.key_envelope,
                    &request.scheme,
                    &digest,
                    grant,
                )
            })?;
            agent_ok(sign_digest_with_key(scheme, &digest, key_plaintext)?)
        }
        AgentRequest::Totp(request) => {
            let AgentTotpRequest {
                grant_id,
                name,
                material,
                min_ttl_secs,
                _context: _,
            } = request;
            validate_totp_min_ttl(min_ttl_secs, None)?;
            if let Material::Source {
                source_envelope,
                vault_id,
                item_id,
                field_id,
                ..
            } = &material
            {
                usage.active = true;
                let output = source::totp(
                    agent,
                    usage,
                    source_envelope,
                    vault_id,
                    item_id,
                    field_id,
                    min_ttl_secs,
                )?;
                if let Some(id) = grant_id {
                    agent.state()?.get_live_grant(&grant_key_from_id(id)?)?;
                }
                return agent_ok(output);
            }
            let delivery = Delivery::prepare(agent, usage, grant_id, [&material])?;
            let spec = delivery.open(agent, |keys| {
                let plaintext = keys
                    .value(&name, &material)
                    .with_context(|| format!("open failed for {name}"))?;
                parse_totp_entry(plaintext, min_ttl_secs)
                    .with_context(|| format!("invalid TOTP seed for {name}"))
            })?;
            let output = compute_totp_now(spec, min_ttl_secs)?;
            agent_ok(output)
        }
    }
}

/// The full cause chain, as the one-shot CLI prints it, so actionable causes such as the
/// `avault key authorize` hint reach the caller. Errors describe what failed and never carry
/// secret or key bytes.
#[cfg(unix)]
fn agent_error_message(err: &anyhow::Error) -> String {
    format!("{err:#}")
}

#[cfg(unix)]
fn agent_error_response(err: &anyhow::Error) -> AgentResponse<serde_json::Value> {
    AgentResponse {
        ok: false,
        result: None,
        error: Some(agent_error_message(err)),
        code: error_code(err),
    }
}

#[cfg(unix)]
fn agent_ok<T: Serialize>(result: T) -> anyhow::Result<serde_json::Value> {
    serde_json::to_value(AgentResponse {
        ok: true,
        result: Some(result),
        error: None,
        code: None,
    })
    .context("failed to encode agent response")
}

#[cfg(unix)]
fn grant_key_from_scope(scope: AgentGrantScopeRequest) -> anyhow::Result<GrantKey> {
    grant_key_from_id(scope.grant_id)
}

#[cfg(unix)]
fn grant_key_from_id(grant_id: String) -> anyhow::Result<GrantKey> {
    if grant_id.is_empty() {
        bail!("grant_id is required");
    }
    Ok(GrantKey { grant_id })
}

#[cfg(unix)]
fn open_env_secrets_for_agent(
    secrets: Vec<EnvSecretInput>,
    keys: &delivery::Keys<'_>,
) -> anyhow::Result<Vec<OpenedEntry>> {
    let mut opened = Vec::with_capacity(secrets.len());
    let mut seen = BTreeSet::new();
    for secret in secrets {
        if secret.totp && matches!(secret.material, Material::Source { .. }) {
            return Err(source::Code::WrongKind.into());
        }
        reject_agent_one_shot_secret_fields(
            secret.dek_blindbox.as_ref(),
            secret.approval.as_ref(),
        )?;
        validate_shell_name(&secret.env, "env var name")?;
        if !seen.insert(secret.env.clone()) {
            bail!("duplicate env var name");
        }
        if secret.totp {
            validate_totp_min_ttl(secret.min_ttl_secs, None)?;
        } else if secret.min_ttl_secs.is_some() {
            bail!("min_ttl_secs is only valid when totp is true");
        }
        let plaintext = keys
            .value(&secret.name, &secret.material)
            .with_context(|| format!("open failed for {}", secret.name))?;
        if secret.totp {
            let spec = parse_totp_entry(plaintext, secret.min_ttl_secs)
                .with_context(|| format!("invalid TOTP seed for {}", secret.name))?;
            opened.push(OpenedEntry::Totp {
                name: secret.env,
                spec,
                min_ttl_secs: secret.min_ttl_secs,
            });
        } else {
            opened.push(OpenedEntry::Plain(OpenedSecret {
                name: secret.env,
                plaintext,
            }));
        }
    }
    Ok(opened)
}

#[cfg(unix)]
fn open_named_secrets_for_agent(
    secrets: Vec<NamedSecretInput>,
    keys: &delivery::Keys<'_>,
) -> anyhow::Result<Vec<OpenedEntry>> {
    let mut opened = Vec::with_capacity(secrets.len());
    let mut seen = BTreeSet::new();
    for secret in secrets {
        if matches!(secret.material, Material::Source { .. }) {
            return Err(source::Code::NotToFile.into());
        }
        reject_agent_one_shot_secret_fields(
            secret.dek_blindbox.as_ref(),
            secret.approval.as_ref(),
        )?;
        let target_name = secret
            .key
            .or(secret.env)
            .unwrap_or_else(|| secret.name.clone());
        validate_shell_name(&target_name, "secret target name")?;
        if !seen.insert(target_name.clone()) {
            bail!("duplicate secret target name");
        }
        if secret.totp {
            validate_totp_min_ttl(secret.min_ttl_secs, None)?;
        } else if secret.min_ttl_secs.is_some() {
            bail!("min_ttl_secs is only valid when totp is true");
        }
        let plaintext = keys
            .value(&secret.name, &secret.material)
            .with_context(|| format!("open failed for {}", secret.name))?;
        if secret.totp {
            let spec = parse_totp_entry(plaintext, secret.min_ttl_secs)
                .with_context(|| format!("invalid TOTP seed for {}", secret.name))?;
            opened.push(OpenedEntry::Totp {
                name: target_name,
                spec,
                min_ttl_secs: secret.min_ttl_secs,
            });
        } else {
            opened.push(OpenedEntry::Plain(OpenedSecret {
                name: target_name,
                plaintext,
            }));
        }
    }
    Ok(opened)
}

#[cfg(unix)]
fn reject_agent_one_shot_secret_fields(
    dek_blindbox: Option<&BlindBox>,
    approval: Option<&serde_json::Value>,
) -> anyhow::Result<()> {
    if dek_blindbox.is_some() || approval.is_some() {
        bail!("agent delivery uses cached grants and rejects one-shot DEK fields");
    }
    Ok(())
}

#[cfg(unix)]
fn reject_agent_env_one_shot_fields(secrets: &[EnvSecretInput]) -> anyhow::Result<()> {
    for secret in secrets {
        if secret.totp && matches!(secret.material, Material::Source { .. }) {
            return Err(source::Code::WrongKind.into());
        }
        reject_agent_one_shot_secret_fields(
            secret.dek_blindbox.as_ref(),
            secret.approval.as_ref(),
        )?;
    }
    Ok(())
}

#[cfg(unix)]
fn reject_agent_named_one_shot_fields(secrets: &[NamedSecretInput]) -> anyhow::Result<()> {
    for secret in secrets {
        reject_agent_one_shot_secret_fields(
            secret.dek_blindbox.as_ref(),
            secret.approval.as_ref(),
        )?;
    }
    Ok(())
}

#[cfg(unix)]
fn open_secret_with_grant(
    name: &str,
    envelope: &Sealed,
    grant: &GrantEntry,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let dek = grant
        .deks
        .get(&AgentDekKey {
            purpose: AgentDekPurpose::Deliver,
            name: name.to_string(),
            scheme: None,
            digest_hex: None,
        })
        .context("grant does not cover secret")?;
    avault_core::open_with_dek(dek.as_bytes(), name, envelope).context("envelope open failed")
}

#[cfg(unix)]
fn open_signing_key_with_grant(
    name: &str,
    envelope: &Sealed,
    scheme: &str,
    digest: &[u8; 32],
    grant: &GrantEntry,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let dek = grant
        .deks
        .get(&AgentDekKey {
            purpose: AgentDekPurpose::Sign,
            name: name.to_string(),
            scheme: Some(scheme.to_string()),
            digest_hex: Some(hex::encode(digest)),
        })
        .context("grant does not cover signing operation")?;
    avault_core::open_with_dek(dek.as_bytes(), name, envelope).context("envelope open failed")
}

#[cfg(unix)]
fn read_agent_frame(
    stream: &mut UnixStream,
    shutting_down: &AtomicBool,
) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len_buf = [0u8; 4];
    match read_exact_agent(stream, &mut len_buf, shutting_down) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err)
            if err.kind() == std::io::ErrorKind::Interrupted
                && shutting_down.load(Ordering::Acquire) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err).context("failed to read agent frame length"),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AGENT_FRAME_BYTES {
        bail!("agent frame size is invalid");
    }
    let mut frame = Zeroizing::new(vec![0u8; len]);
    read_exact_agent(stream, frame.as_mut_slice(), shutting_down)
        .context("failed to read agent frame")?;
    Ok(Some(frame))
}

#[cfg(unix)]
fn read_exact_agent(
    stream: &mut UnixStream,
    mut buf: &mut [u8],
    shutting_down: &AtomicBool,
) -> io::Result<()> {
    let read_deadline = Instant::now()
        + Duration::from_millis(
            AGENT_POLL_INTERVAL.as_millis() as u64 * u64::from(MAX_AGENT_READ_TIMEOUTS),
        );
    while !buf.is_empty() {
        if shutting_down.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "agent is shutting down",
            ));
        }
        match stream.read(buf) {
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                let tmp = buf;
                buf = &mut tmp[n..];
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                if shutting_down.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "agent is shutting down",
                    ));
                }
                if Instant::now() >= read_deadline {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(AGENT_POLL_INTERVAL);
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn write_agent_json_frame<T: Serialize>(stream: &mut UnixStream, value: &T) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(value).context("failed to encode agent frame")?;
    write_agent_frame(stream, &bytes)
}

#[cfg(unix)]
fn write_agent_error_frame(stream: &mut UnixStream, err: &anyhow::Error) -> anyhow::Result<()> {
    write_agent_json_frame(stream, &agent_error_response(err))
}

#[cfg(unix)]
fn write_agent_frame(stream: &mut UnixStream, bytes: &[u8]) -> anyhow::Result<()> {
    let len: u32 = bytes
        .len()
        .try_into()
        .context("agent frame exceeds supported size")?;
    write_all_agent(stream, &len.to_be_bytes()).context("failed to write agent frame length")?;
    write_all_agent(stream, bytes).context("failed to write agent frame")?;
    Ok(())
}

#[cfg(unix)]
fn write_all_agent(stream: &mut UnixStream, mut bytes: &[u8]) -> io::Result<()> {
    let write_deadline = Instant::now()
        + Duration::from_millis(
            AGENT_POLL_INTERVAL.as_millis() as u64 * u64::from(MAX_AGENT_READ_TIMEOUTS),
        );
    while !bytes.is_empty() {
        match stream.write(bytes) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                if Instant::now() >= write_deadline {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(AGENT_POLL_INTERVAL);
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn authorize_peer(stream: &UnixStream) -> anyhow::Result<()> {
    avault_store::authorize_same_uid_peer(stream)
}

fn read_stdin_zeroizing_from(reader: &mut impl Read) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    read_zeroizing_to_cap(reader, MAX_STDIN_SECRET_BYTES)
}

fn read_json_input(
    reader: &mut impl Read,
    context: &'static str,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    read_zeroizing_to_cap(reader, MAX_STDIN_ENVELOPE_BYTES).context(context)
}

fn read_sign_json_input(reader: &mut impl Read) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    read_zeroizing_to_cap(reader, MAX_STDIN_SIGN_REQUEST_BYTES)
        .context("failed to read sign JSON from stdin")
}

fn read_zeroizing_to_cap(
    mut reader: impl Read,
    max_len: usize,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(max_len));
    let mut scratch = Zeroizing::new([0u8; STDIN_READ_CHUNK_BYTES]);

    while out.len() < max_len {
        let remaining = max_len - out.len();
        let read_len = remaining.min(scratch.len());
        let n = reader.read(&mut scratch[..read_len])?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&scratch[..n]);
        scratch[..n].zeroize();
    }

    let mut extra = Zeroizing::new([0u8; 1]);
    match reader.read(extra.as_mut())? {
        0 => Ok(out),
        _ => bail!("stdin secret input exceeds the supported size limit"),
    }
}

fn read_passphrase_line(reader: &mut impl Read) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_STDIN_PASSPHRASE_BYTES));
    let mut scratch = Zeroizing::new([0u8; 1]);
    loop {
        if out.len() >= MAX_STDIN_PASSPHRASE_BYTES {
            bail!("store passphrase exceeds the supported size limit");
        }
        let n = reader.read(scratch.as_mut())?;
        if n == 0 {
            break;
        }
        let byte = scratch[0];
        scratch[0].zeroize();
        if byte == b'\n' {
            break;
        }
        out.push(byte);
    }
    if matches!(out.last(), Some(b'\r')) {
        out.pop();
    }
    if out.is_empty() {
        bail!("a non-empty store passphrase is required");
    }
    Ok(out)
}

fn read_envelope(path: Option<&str>, reader: &mut impl Read) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    match path {
        Some(path) => fs::read(path)
            .map(Zeroizing::new)
            .context("failed to read envelope file"),
        None => read_zeroizing_to_cap(reader, MAX_STDIN_ENVELOPE_BYTES)
            .context("failed to read envelope JSON from stdin"),
    }
}

fn trim_trailing_newlines(buf: &mut Vec<u8>) {
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdin_reader_accepts_exact_cap() {
        let input = vec![7u8; 16];
        let out = read_zeroizing_to_cap(input.as_slice(), 16).unwrap();

        assert_eq!(out.as_slice(), input.as_slice());
        assert!(out.capacity() >= 16);
    }

    #[test]
    fn stdin_reader_rejects_past_cap() {
        let input = vec![7u8; 17];

        assert!(read_zeroizing_to_cap(input.as_slice(), 16).is_err());
    }

    #[test]
    fn import_passphrase_decodes_json_escapes_without_root_value() {
        let input = br#"{"blob":{"passphrase":"not-this"},"passphrase":"line\n\uD83D\uDD11"}"#;
        let passphrase = import_passphrase_from_json(input).unwrap();

        assert_eq!(passphrase.as_slice(), "line\n🔑".as_bytes());
    }

    #[test]
    fn import_blob_ignores_nested_passphrase_fields() {
        let input = br#"{
            "passphrase":"secret",
            "blob":{
                "scheme":"machine-key-export-v1",
                "kdf":"scrypt",
                "n":32768,
                "r":8,
                "p":1,
                "salt":"c2FsdHlzYWx0eXNhbHQh",
                "nonce":"KCkqKywtLi8wMTIz",
                "ciphertext":"tPZK1A2HjfEGQHGTIaLP0fexWVdzlWPip9Ze0b909RrXyIjE/1sj0YZFTYnOxflB",
                "passphrase":"not-this"
            }
        }"#;
        let blob = import_blob_from_json(input).unwrap();

        assert_eq!(blob.scheme, "machine-key-export-v1");
    }

    #[test]
    fn redacted_fetch_body_enforces_size_cap_after_growth() {
        let mut body = vec![b'b'; MAX_FETCH_BODY_BYTES];
        body[0] = b'a';
        let needles = [Zeroizing::new(b"a".to_vec())];

        assert!(redact_fetch_body(&mut body, &needles).is_err());
    }

    #[test]
    fn keychain_authorization_required_has_its_own_exit_status() {
        let err = anyhow!("The user name or passphrase you entered is not correct.")
            .context(avault_store::KeychainAuthorizationRequired)
            .context("failed to read master key from Keychain")
            .context("failed to load standard master key");
        assert_eq!(error_code(&err), Some("keychain_authorization_required"));
        assert_eq!(error_exit_status(&err), 77);

        let err = anyhow!("macOS Keychain needs a one-time authorization for avault")
            .context("failed to load standard master key");
        assert_eq!(error_code(&err), None);
        assert_eq!(error_exit_status(&err), 70);
    }

    #[cfg(unix)]
    mod agent {
        use super::*;
        use std::net::TcpListener;
        use std::sync::atomic::AtomicUsize;
        use std::sync::mpsc;
        use std::thread;

        const WAIT: Duration = Duration::from_secs(10);

        fn test_key(byte: u8) -> MasterKey {
            MasterKey::from_bytes(&[byte; avault_store::MASTER_KEY_BYTES]).unwrap()
        }

        /// A store loader that counts calls and blocks each one until the test releases it.
        struct GatedLoader {
            loads: Arc<AtomicUsize>,
            entered: mpsc::Receiver<()>,
            release: mpsc::Sender<()>,
        }

        fn gated_loader(byte: u8) -> (AgentMasterSource, GatedLoader) {
            let loads = Arc::new(AtomicUsize::new(0));
            let (entered_tx, entered) = mpsc::channel();
            let (release, release_rx) = mpsc::channel::<()>();
            let release_rx = Mutex::new(release_rx);
            let counter = Arc::clone(&loads);
            let source = AgentMasterSource::Store(Box::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = entered_tx.send(());
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(WAIT)
                    .context("test loader was not released")?;
                Ok(test_key(byte))
            }));
            (
                source,
                GatedLoader {
                    loads,
                    entered,
                    release,
                },
            )
        }

        fn counting_loader(byte: u8) -> (AgentMasterSource, Arc<AtomicUsize>) {
            let loads = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&loads);
            let source = AgentMasterSource::Store(Box::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(test_key(byte))
            }));
            (source, loads)
        }

        /// Pretend the cached master was last used `age` ago.
        fn age_cached_master(cache: &AgentMasterCache, age: Duration) {
            cache
                .cached
                .lock()
                .unwrap()
                .entry
                .as_mut()
                .unwrap()
                .last_used = BootInstant::now() - age;
        }

        fn agent_with(source: AgentMasterSource) -> Arc<AgentShared> {
            Arc::new(AgentShared::new(
                avault_core::generate_blind_box_keypair(),
                source,
                Duration::from_secs(60),
            ))
        }

        fn deliver_key(name: &str) -> AgentDekKey {
            AgentDekKey {
                purpose: AgentDekPurpose::Deliver,
                name: name.to_string(),
                scheme: None,
                digest_hex: None,
            }
        }

        /// Install a live grant directly and return a weak handle to its DEK page.
        fn install_grant(
            agent: &AgentShared,
            grant_id: &str,
            name: &str,
            dek: &[u8; 32],
        ) -> std::sync::Weak<MasterKey> {
            let dek = Arc::new(MasterKey::from_bytes(dek).unwrap());
            let weak = Arc::downgrade(&dek);
            let mut state = agent.state().unwrap();
            state.grants.insert(
                GrantKey {
                    grant_id: grant_id.to_string(),
                },
                GrantEntry {
                    expires_at: BootInstant::now() + Duration::from_secs(60),
                    deks: HashMap::from([(deliver_key(name), dek)]),
                },
            );
            state.last_activity = BootInstant::now();
            weak
        }

        /// A protected-tier envelope as the browser seals it (legacy record AAD).
        fn protected_envelope(name: &str, dek: &[u8; 32], value: &[u8]) -> serde_json::Value {
            use aes_gcm::aead::{Aead, KeyInit, Payload};
            let nonce = [0x11u8; 12];
            let mut aad = name.as_bytes().to_vec();
            aad.extend_from_slice(b"machine-aesgcm-v1");
            aad.push(1);
            let ciphertext = aes_gcm::Aes256Gcm::new(dek.into())
                .encrypt(
                    aes_gcm::Nonce::from_slice(&nonce),
                    Payload {
                        msg: value,
                        aad: &aad,
                    },
                )
                .unwrap();
            serde_json::json!({
                "ciphertext": B64.encode(ciphertext),
                "nonce": B64.encode(nonce),
                "wrap_meta": serde_json::json!({
                    "v": 1,
                    "scheme": "machine-aesgcm-v1",
                    "wrapped_dek": "",
                    "dek_nonce": ""
                }).to_string()
            })
        }

        fn standard_envelope(master: &MasterKey, name: &str, value: &[u8]) -> serde_json::Value {
            serde_json::to_value(avault_core::seal(master.as_bytes(), name, value).unwrap())
                .unwrap()
        }

        fn frame(agent: &AgentShared, request: serde_json::Value) -> serde_json::Value {
            serde_json::from_slice(&handle_agent_frame(
                &serde_json::to_vec(&request).unwrap(),
                agent,
                None,
            ))
            .unwrap()
        }

        #[test]
        fn concurrent_cold_loads_share_one_store_access() {
            let (source, loader) = gated_loader(0x41);
            let cache = Arc::new(AgentMasterCache::new(source, Duration::from_secs(60)));
            let first = {
                let cache = Arc::clone(&cache);
                thread::spawn(move || cache.get().unwrap())
            };
            loader.entered.recv_timeout(WAIT).unwrap();
            let waiters = (0..4)
                .map(|_| {
                    let cache = Arc::clone(&cache);
                    thread::spawn(move || cache.get().unwrap())
                })
                .collect::<Vec<_>>();
            // Release more loads than one so a regression fails the count instead of hanging.
            for _ in 0..5 {
                loader.release.send(()).unwrap();
            }

            let first = first.join().unwrap();
            for waiter in waiters {
                assert!(Arc::ptr_eq(&first, &waiter.join().unwrap()));
            }
            assert_eq!(loader.loads.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn cold_master_load_never_blocks_maintenance_or_unrelated_requests() {
            let tmp = tempfile::tempdir().unwrap();
            let (source, loader) = gated_loader(0x42);
            let agent = agent_with(source);
            let dek = [0x24u8; 32];
            install_grant(&agent, "protected", "API_TOKEN", &dek);
            install_grant(&agent, "other", "OTHER", &[0x25u8; 32]);
            let loading = {
                let agent = Arc::clone(&agent);
                thread::spawn(move || agent.master.get().map(drop))
            };
            loader.entered.recv_timeout(WAIT).unwrap();

            let (done_tx, done_rx) = mpsc::channel();
            let inject_path = tmp.path().join("protected.env");
            {
                let agent = Arc::clone(&agent);
                let inject_path = inject_path.clone();
                thread::spawn(move || {
                    agent.purge().unwrap();
                    let pubkey = frame(&agent, serde_json::json!({"type": "pubkey"}));
                    let inject = frame(
                        &agent,
                        serde_json::json!({
                            "type": "deliver.inject",
                            "grant_id": "protected",
                            "path": inject_path,
                            "secrets": [{
                                "name": "API_TOKEN",
                                "tier": "protected",
                                "envelope": protected_envelope("API_TOKEN", &dek, b"value")
                            }]
                        }),
                    );
                    let revoke = frame(
                        &agent,
                        serde_json::json!({"type": "revoke", "grant_id": "other"}),
                    );
                    done_tx.send((pubkey, inject, revoke)).unwrap();
                });
            }
            let (pubkey, inject, revoke) = done_rx
                .recv_timeout(WAIT)
                .expect("unrelated work waited for the standard master load");
            assert_eq!(pubkey["ok"], true);
            assert_eq!(inject["ok"], true, "{inject}");
            assert_eq!(
                fs::read_to_string(inject_path).unwrap(),
                "API_TOKEN='value'\n"
            );
            assert_eq!(revoke["result"]["released"], true);

            loader.release.send(()).unwrap();
            loading.join().unwrap().unwrap();
            assert_eq!(loader.loads.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn idle_standard_master_is_dropped_and_never_revived() {
            let (source, loads) = counting_loader(0x43);
            let cache = AgentMasterCache::new(source, Duration::from_secs(1));
            let master = cache.get().unwrap();
            let page = Arc::downgrade(&master);
            drop(master);
            assert!(Arc::ptr_eq(&page.upgrade().unwrap(), &cache.get().unwrap()));
            assert_eq!(loads.load(Ordering::SeqCst), 1);

            // Maintenance drops a master whose last use is older than the idle timeout.
            age_cached_master(&cache, Duration::from_secs(2));
            cache.purge().unwrap();
            assert!(page.upgrade().is_none());

            // A use that finds a stale entry reloads instead of extending it.
            let reloaded = cache.get().unwrap();
            let stale_page = Arc::downgrade(&reloaded);
            drop(reloaded);
            age_cached_master(&cache, Duration::from_secs(2));
            drop(cache.get().unwrap());
            assert!(stale_page.upgrade().is_none());
            assert_eq!(loads.load(Ordering::SeqCst), 3);
        }

        #[test]
        fn unlocked_passphrase_master_survives_idle_maintenance() {
            let master = Arc::new(test_key(0x44));
            let page = Arc::downgrade(&master);
            let cache = AgentMasterCache::new(
                AgentMasterSource::Unlocked(master),
                Duration::from_millis(1),
            );
            thread::sleep(Duration::from_millis(5));
            cache.purge().unwrap();
            assert!(Arc::ptr_eq(&page.upgrade().unwrap(), &cache.get().unwrap()));
        }

        #[test]
        fn grant_publish_is_atomic_with_activity_and_rejects_replay() {
            let mut state = AgentState::new(Duration::from_secs(1));
            state.last_activity = BootInstant::now() - Duration::from_secs(5);
            let scope = GrantKey {
                grant_id: "fresh".to_string(),
            };
            let nonce = vec![7u8; 16];
            let expires = BootInstant::now() + Duration::from_secs(60);
            state
                .publish_grant(
                    scope.clone(),
                    GrantEntry {
                        expires_at: expires,
                        deks: HashMap::new(),
                    },
                    vec![(nonce.clone(), expires)],
                )
                .unwrap();
            // The stale idle clock was reset in the same critical section as the insert.
            state.purge();
            assert!(state.get_live_grant(&scope).is_ok());

            let activity = state.last_activity;
            let replay = state.publish_grant(
                GrantKey {
                    grant_id: "replay".to_string(),
                },
                GrantEntry {
                    expires_at: expires,
                    deks: HashMap::new(),
                },
                vec![(nonce, expires)],
            );
            assert!(replay.unwrap_err().to_string().contains("already used"));
            assert_eq!(state.grants.len(), 1);
            assert_eq!(state.last_activity, activity);
        }

        #[test]
        fn cache_clock_is_read_only_inside_the_cache_lock() {
            let reads = Arc::new(AtomicUsize::new(0));
            let unlocked_reads = Arc::new(AtomicUsize::new(0));
            let (source, _) = counting_loader(0x49);
            let cache = Arc::new_cyclic(|this: &std::sync::Weak<AgentMasterCache>| {
                let this = this.clone();
                let (reads, unlocked_reads) = (Arc::clone(&reads), Arc::clone(&unlocked_reads));
                let mut cache = AgentMasterCache::new(source, Duration::from_secs(60));
                cache.clock = Box::new(move || {
                    reads.fetch_add(1, Ordering::SeqCst);
                    let cache = this.upgrade().unwrap();
                    if cache.cached.try_lock().is_ok() {
                        unlocked_reads.fetch_add(1, Ordering::SeqCst);
                    }
                    BootInstant::now()
                });
                cache
            });

            // Cold load, cache hit, and maintenance, then a concurrent burst of all three.
            drop(cache.get().unwrap());
            drop(cache.get().unwrap());
            cache.purge().unwrap();
            let workers = (0..8)
                .map(|index| {
                    let cache = Arc::clone(&cache);
                    thread::spawn(move || {
                        for _ in 0..50 {
                            if index % 2 == 0 {
                                drop(cache.get().unwrap());
                            } else {
                                cache.purge().unwrap();
                            }
                        }
                    })
                })
                .collect::<Vec<_>>();
            for worker in workers {
                worker.join().unwrap();
            }

            assert!(reads.load(Ordering::SeqCst) >= 3);
            assert_eq!(unlocked_reads.load(Ordering::SeqCst), 0);
        }

        #[test]
        fn grant_that_expired_while_opening_is_not_published() {
            let mut state = AgentState::new(Duration::from_secs(60));
            let activity = BootInstant::now() - Duration::from_secs(5);
            state.last_activity = activity;
            let nonce = vec![9u8; 16];
            let err = state
                .publish_grant(
                    GrantKey {
                        grant_id: "late".to_string(),
                    },
                    GrantEntry {
                        expires_at: BootInstant::now() - Duration::from_millis(1),
                        deks: HashMap::new(),
                    },
                    vec![(nonce, BootInstant::now() + Duration::from_secs(60))],
                )
                .unwrap_err();
            assert!(err.to_string().contains("expired"));
            assert!(state.grants.is_empty());
            assert!(state.used_grant_nonces.is_empty());
            assert_eq!(state.last_activity, activity);
        }

        #[test]
        fn agent_errors_carry_the_full_cause_chain() {
            let source = AgentMasterSource::Store(Box::new(|_| {
                Err(anyhow!("User interaction is not allowed.")
                    .context(avault_store::KeychainAuthorizationRequired))
            }));
            let agent = agent_with(source);
            install_grant(&agent, "standard", "UNUSED", &[0x28u8; 32]);
            let response = frame(
                &agent,
                serde_json::json!({
                    "type": "deliver.inject",
                    "grant_id": "standard",
                    "path": "/nonexistent/never-written.env",
                    "secrets": [{
                        "name": "API_TOKEN",
                        "tier": "standard",
                        "envelope": standard_envelope(&test_key(0x28), "API_TOKEN", b"x")
                    }]
                }),
            );
            assert_eq!(response["ok"], false);
            let error = response["error"].as_str().unwrap();
            assert!(
                error.contains("failed to load standard master key"),
                "{error}"
            );
            assert!(error.contains("run `avault key authorize`"), "{error}");
            assert!(
                error.contains("User interaction is not allowed."),
                "{error}"
            );
            assert_eq!(response["code"], "keychain_authorization_required");
        }

        #[test]
        fn system_batch_uses_one_read_handle_and_keychain_errors_are_frame_level() {
            let calls = Arc::new(AtomicUsize::new(0));
            let counter = calls.clone();
            let source = AgentMasterSource::Store(Box::new(move |create| {
                assert!(!create);
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(test_key(0x12))
            }));
            // With zero cache TTL, an accidental per-item get would call the loader again.
            let agent = AgentShared::new(
                avault_core::generate_blind_box_keypair(),
                source,
                Duration::ZERO,
            );
            let key = "sys.a.b.c.d";
            let env = avault_core::system_secret::seal_system_secret(&[0x12; 32], key, b"fixture")
                .unwrap();
            let item = serde_json::json!({"key":key,"envelope":env});
            let req = serde_json::json!({"type":"system.unseal","items":[item,item]});
            let out = frame(&agent, req.clone());
            assert_eq!(out["result"]["items"][1]["ok"], true);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let denied = agent_with(AgentMasterSource::Store(Box::new(|_| {
                Err(anyhow!(avault_store::KeychainAuthorizationRequired))
            })));
            for req in [
                req,
                serde_json::json!({"type":"system.seal","key":key,"plaintext_b64":"YQ=="}),
            ] {
                let out = frame(&denied, req);
                assert_eq!(out["ok"], false);
                assert_eq!(out["code"], "keychain_authorization_required");
                assert!(out.get("result").is_none());
            }
        }

        #[test]
        fn agent_errors_without_a_code_omit_it() {
            let source =
                AgentMasterSource::Store(Box::new(|_| Err(anyhow!("master key file is missing"))));
            let agent = agent_with(source);
            install_grant(&agent, "standard", "UNUSED", &[0x28u8; 32]);
            let response = frame(
                &agent,
                serde_json::json!({
                    "type": "deliver.inject",
                    "grant_id": "standard",
                    "path": "/nonexistent/never-written.env",
                    "secrets": [{
                        "name": "API_TOKEN",
                        "tier": "standard",
                        "envelope": standard_envelope(&test_key(0x28), "API_TOKEN", b"x")
                    }]
                }),
            );
            assert_eq!(response["ok"], false);
            assert!(response.get("code").is_none(), "{response}");
        }

        #[test]
        fn agent_error_chain_does_not_echo_injected_secrets() {
            let (source, _) = counting_loader(0x4a);
            let agent = agent_with(source);
            let dek = [0x29u8; 32];
            install_grant(&agent, "fetch", "API_TOKEN", &dek);
            let port = {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                listener.local_addr().unwrap().port()
            };
            let response = frame(
                &agent,
                serde_json::json!({
                    "type": "deliver.fetch",
                    "grant_id": "fetch",
                    "auth": {
                        "name": "API_TOKEN",
                        "tier": "protected",
                        "envelope": protected_envelope("API_TOKEN", &dek, b"token-123")
                    },
                    "request": {
                        "method": "GET",
                        "url": format!("http://127.0.0.1:{port}/resource"),
                        "allowed_hosts": ["127.0.0.1"],
                        "inject": {"type": "query", "name": "api_key"}
                    }
                }),
            );
            assert_eq!(response["ok"], false);
            let error = response["error"].as_str().unwrap();
            assert!(error.contains("HTTP transport failed"), "{error}");
            for leaked in ["token-123", "api_key", "/resource", &port.to_string()] {
                assert!(!error.contains(leaked), "{error}");
            }
        }

        #[test]
        fn activity_does_not_revive_idle_grants() {
            let mut state = AgentState::new(Duration::from_secs(1));
            state.grants.insert(
                GrantKey {
                    grant_id: "idle".to_string(),
                },
                GrantEntry {
                    expires_at: BootInstant::now() + Duration::from_secs(60),
                    deks: HashMap::new(),
                },
            );
            state.last_activity = BootInstant::now() - Duration::from_secs(2);
            state.record_activity();
            assert!(state.grants.is_empty());
        }

        #[test]
        fn invalid_requests_do_not_extend_idle() {
            let (source, loads) = counting_loader(0x45);
            let agent = agent_with(source);
            install_grant(&agent, "grant", "API_TOKEN", &[0x26u8; 32]);
            let activity = BootInstant::now() - Duration::from_secs(30);
            agent.state().unwrap().last_activity = activity;

            let pubkey = frame(&agent, serde_json::json!({"type": "pubkey"}));
            let missing = frame(
                &agent,
                serde_json::json!({
                    "type": "deliver.inject",
                    "grant_id": "missing",
                    "path": "/nonexistent/never-written.env",
                    "secrets": [{
                        "name": "API_TOKEN",
                        "tier": "standard",
                        "envelope": protected_envelope("API_TOKEN", &[0u8; 32], b"x")
                    }]
                }),
            );
            let wrong_envelope = frame(
                &agent,
                serde_json::json!({
                    "type": "deliver.inject",
                    "grant_id": "grant",
                    "path": "/nonexistent/never-written.env",
                    "secrets": [{
                        "name": "API_TOKEN",
                        "tier": "protected",
                        "envelope": protected_envelope("API_TOKEN", &[0u8; 32], b"x")
                    }]
                }),
            );
            assert_eq!(pubkey["ok"], true);
            assert_eq!(missing["ok"], false);
            assert_eq!(wrong_envelope["ok"], false);
            assert_eq!(agent.state().unwrap().last_activity, activity);
            // A request for a missing grant never reaches the machine store.
            assert_eq!(loads.load(Ordering::SeqCst), 0);
        }

        /// Accepts `expected` HTTP requests, reports when all have arrived, and answers only
        /// after the test releases them.
        fn held_http_server(
            expected: usize,
        ) -> (
            u16,
            mpsc::Receiver<()>,
            mpsc::Sender<()>,
            thread::JoinHandle<()>,
        ) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let (arrived_tx, arrived) = mpsc::channel();
            let (release, release_rx) = mpsc::channel::<()>();
            let server = thread::spawn(move || {
                let deadline = Instant::now() + WAIT;
                let mut clients = Vec::new();
                while clients.len() < expected {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            stream.set_nonblocking(false).unwrap();
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).unwrap();
                            clients.push(stream);
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "requests were serialized");
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(err) => panic!("accept failed: {err}"),
                    }
                }
                arrived_tx.send(()).unwrap();
                release_rx.recv_timeout(WAIT).unwrap();
                for mut stream in clients {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .unwrap();
                }
            });
            (port, arrived, release, server)
        }

        fn fetch_request(
            grant_id: &str,
            port: u16,
            name: &str,
            tier: &str,
            envelope: serde_json::Value,
        ) -> serde_json::Value {
            serde_json::json!({
                "type": "deliver.fetch",
                "grant_id": grant_id,
                "auth": {"name": name, "tier": tier, "envelope": envelope},
                "request": {
                    "method": "GET",
                    "url": format!("http://127.0.0.1:{port}/resource"),
                    "allowed_hosts": ["127.0.0.1"],
                    "inject": {"type": "bearer"}
                }
            })
        }

        #[test]
        fn fetches_overlap_and_hold_no_keys_during_network_io() {
            let (source, loads) = counting_loader(0x46);
            let agent = agent_with(source);
            let dek = [0x27u8; 32];
            let dek_page = install_grant(&agent, "fetch", "API_TOKEN", &dek);
            let standard = standard_envelope(&test_key(0x46), "STANDARD_TOKEN", b"standard-token");
            let (port, arrived, release, server) = held_http_server(2);

            let requests = [
                fetch_request(
                    "fetch",
                    port,
                    "API_TOKEN",
                    "protected",
                    protected_envelope("API_TOKEN", &dek, b"protected-token"),
                ),
                fetch_request("fetch", port, "STANDARD_TOKEN", "standard", standard),
            ];
            let workers = requests
                .into_iter()
                .map(|request| {
                    let agent = Arc::clone(&agent);
                    thread::spawn(move || frame(&agent, request))
                })
                .collect::<Vec<_>>();
            arrived.recv_timeout(WAIT).expect("fetches did not overlap");

            // Both requests are inside network I/O. Neither holds a DEK or master handle, so
            // revocation and idle expiry zeroize those pages now, not after the fetch returns.
            let master_page = Arc::downgrade(
                &agent
                    .master
                    .cached
                    .lock()
                    .unwrap()
                    .entry
                    .as_ref()
                    .unwrap()
                    .key,
            );
            assert_eq!(master_page.strong_count(), 1);
            let revoked = frame(
                &agent,
                serde_json::json!({"type": "revoke", "grant_id": "fetch"}),
            );
            assert_eq!(revoked["result"]["released"], true);
            assert!(dek_page.upgrade().is_none());
            age_cached_master(&agent.master, Duration::from_secs(120));
            agent.purge().unwrap();
            assert!(master_page.upgrade().is_none());

            release.send(()).unwrap();
            server.join().unwrap();
            for worker in workers {
                let response = worker.join().unwrap();
                assert_eq!(response["ok"], true, "{response}");
                assert_eq!(response["result"]["body"], "ok");
            }
            assert_eq!(loads.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn admission_is_bounded_and_permits_release() {
            let admission = AgentAdmission::new(1);
            let permit = admission.try_admit().unwrap();
            assert!(admission.try_admit().is_none());
            drop(permit);
            assert!(admission.try_admit().is_some());
        }

        #[test]
        fn admission_never_exceeds_its_limit_under_contention() {
            let admission = AgentAdmission::new(5);
            let barrier = Arc::new(std::sync::Barrier::new(16));
            let workers = (0..16)
                .map(|_| {
                    let admission = Arc::clone(&admission);
                    let barrier = Arc::clone(&barrier);
                    thread::spawn(move || {
                        barrier.wait();
                        (0..100)
                            .filter_map(|_| admission.try_admit())
                            .collect::<Vec<_>>()
                    })
                })
                .collect::<Vec<_>>();
            let permits = workers
                .into_iter()
                .flat_map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(permits.len(), 5);
            assert_eq!(admission.active.load(Ordering::SeqCst), 5);
            drop(permits);
            assert_eq!(admission.active.load(Ordering::SeqCst), 0);
        }

        /// A connected pair whose client side cannot block the test forever.
        fn connection_pair() -> (UnixStream, UnixStream) {
            let (server, client) = UnixStream::pair().unwrap();
            client.set_read_timeout(Some(WAIT)).unwrap();
            (server, client)
        }

        fn read_refusal(client: &mut UnixStream) -> String {
            let mut len = [0u8; 4];
            client.read_exact(&mut len).unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            client.read_exact(&mut body).unwrap();
            let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(response["ok"], false);
            response["error"].as_str().unwrap().to_string()
        }

        #[test]
        fn saturated_or_failed_dispatch_refuses_only_that_connection() {
            let (source, _) = counting_loader(0x47);
            let agent = agent_with(source);

            let admission = AgentAdmission::new(1);
            let held = admission.try_admit().unwrap();
            let (server, mut client) = connection_pair();
            dispatch_agent_connection(server, &agent, &admission, |_| {
                panic!("a saturated agent must not start a worker")
            });
            assert!(read_refusal(&mut client).contains("busy"));
            drop(held);

            let (server, mut client) = connection_pair();
            dispatch_agent_connection(server, &agent, &admission, |worker| {
                drop(worker);
                Err(io::Error::new(io::ErrorKind::OutOfMemory, "no threads"))
            });
            assert!(read_refusal(&mut client).contains("retry"));
            assert_eq!(admission.active.load(Ordering::SeqCst), 0);
        }

        #[test]
        fn dispatched_worker_serves_the_connection_and_releases_its_permit() {
            let (source, _) = counting_loader(0x48);
            let agent = agent_with(source);
            let admission = AgentAdmission::new(1);
            let (server, mut client) = connection_pair();
            let (worker_tx, worker_rx) = mpsc::channel();
            dispatch_agent_connection(server, &agent, &admission, |worker| {
                worker_tx.send(thread::spawn(worker)).unwrap();
                Ok(())
            });
            assert_eq!(admission.active.load(Ordering::SeqCst), 1);
            let request = serde_json::to_vec(&serde_json::json!({"type": "pubkey"})).unwrap();
            client
                .write_all(&(request.len() as u32).to_be_bytes())
                .unwrap();
            client.write_all(&request).unwrap();
            let mut len = [0u8; 4];
            client.read_exact(&mut len).unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            client.read_exact(&mut body).unwrap();
            let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(response["ok"], true);
            drop(client);
            worker_rx.recv().unwrap().join().unwrap();
            assert_eq!(admission.active.load(Ordering::SeqCst), 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn live_grant_rejects_expired_entry_without_purge() {
        let mut state = AgentState::new(Duration::from_secs(60));
        let scope = GrantKey {
            grant_id: "expired-grant".to_string(),
        };
        state.grants.insert(
            scope.clone(),
            GrantEntry {
                expires_at: BootInstant::now() - Duration::from_millis(1),
                deks: HashMap::new(),
            },
        );

        let err = match state.get_live_grant(&scope) {
            Ok(_) => panic!("expired grant should be rejected"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("grant is missing or expired"));
    }

    #[cfg(unix)]
    #[test]
    fn live_grant_rejects_idle_expired_entry_without_purge() {
        let mut state = AgentState::new(Duration::from_secs(1));
        let scope = GrantKey {
            grant_id: "idle-grant".to_string(),
        };
        state.last_activity = BootInstant::now() - Duration::from_secs(2);
        state.grants.insert(
            scope.clone(),
            GrantEntry {
                expires_at: BootInstant::now() + Duration::from_secs(60),
                deks: HashMap::new(),
            },
        );

        let err = match state.get_live_grant(&scope) {
            Ok(_) => panic!("idle-expired grant should be rejected"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("grant is missing or expired"));
    }

    #[cfg(unix)]
    #[test]
    fn bind_agent_socket_preserves_existing_sibling_and_enforces_address_length() {
        let dir = tempfile::tempdir().unwrap();
        let sock_dir = dir.path().join("run");
        fs::create_dir_all(&sock_dir).unwrap();
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // Pre-existing `.a` sibling must never be deleted when staging a socket bind.
        let unowned_sibling = sock_dir.join(".a");
        fs::write(&unowned_sibling, b"keep-me").unwrap();
        let sock_path = sock_dir.join("avault.sock");
        let (listener, _bound) = bind_agent_socket(&sock_path).unwrap();
        assert_eq!(fs::read(&unowned_sibling).unwrap(), b"keep-me");
        drop(listener);

        // Requested socket paths exceeding sun_path limit must fail before publication.
        let overlong = sock_dir.join("x".repeat(MAX_UNIX_SOCKET_PATH_BYTES + 10));
        let err = match bind_agent_socket(&overlong) {
            Ok(_) => panic!("overlong Unix socket path must be rejected"),
            Err(err) => err,
        };
        assert!(err
            .to_string()
            .contains("maximum Unix socket address length"));
    }

    #[cfg(unix)]
    #[test]
    fn drain_agent_workers_waits_for_critical_commit_past_deadline() {
        use std::sync::mpsc;

        let keypair = avault_core::generate_blind_box_keypair();
        let source = AgentMasterSource::Store(Box::new(|_| bail!("unused")));
        let agent = Arc::new(AgentShared::new(keypair, source, Duration::from_secs(60)));
        let admission = AgentAdmission::new(4);

        let guard = agent
            .begin_critical_commit()
            .expect("active agent accepts commit");
        agent.begin_shutdown();
        // New critical commits after begin_shutdown() must be rejected.
        assert!(agent.begin_critical_commit().is_none());

        let (done_tx, done_rx) = mpsc::channel();
        let agent_drain = Arc::clone(&agent);
        let admission_drain = Arc::clone(&admission);
        let drainer = std::thread::spawn(move || {
            drain_agent_workers(&admission_drain, &agent_drain, Duration::from_millis(10));
            done_tx.send(()).unwrap();
        });

        // Drain must still wait past the 10ms general timeout while the critical commit is held.
        assert!(done_rx.recv_timeout(Duration::from_millis(80)).is_err());
        drop(guard);
        done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        drainer.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn master_cache_close_rejects_inflight_loader_result() {
        use std::sync::mpsc;

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let cache = Arc::new(AgentMasterCache::new(
            AgentMasterSource::Store(Box::new(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.lock().unwrap().recv().unwrap();
                MasterKey::from_bytes(&[7u8; 32])
            })),
            Duration::from_secs(60),
        ));

        let cache_for_loader = Arc::clone(&cache);
        let loader_thread = std::thread::spawn(move || cache_for_loader.get());
        entered_rx.recv().unwrap();

        // Close the cache while the loader is mid-flight.
        cache.close();
        release_tx.send(()).unwrap();

        let err = match loader_thread.join().unwrap() {
            Ok(_) => panic!("closed master cache must reject in-flight loader"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("agent is shutting down"));
        let state = cache.cached.lock().unwrap();
        assert!(state.closed);
        assert!(state.entry.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn begin_shutdown_preserves_replay_protection_and_rejects_new_grants() {
        let keypair = avault_core::generate_blind_box_keypair();
        let source = AgentMasterSource::Store(Box::new(|_| bail!("unused")));
        let agent = AgentShared::new(keypair, source, Duration::from_secs(60));
        let nonce = b"consumed-nonce-16".to_vec();
        let future = BootInstant::now() + Duration::from_secs(60);
        let scope = GrantKey {
            grant_id: "g-1".to_string(),
        };
        agent
            .state()
            .unwrap()
            .publish_grant(
                scope.clone(),
                GrantEntry {
                    expires_at: future,
                    deks: HashMap::new(),
                },
                vec![(nonce.clone(), future)],
            )
            .unwrap();

        agent.begin_shutdown();

        assert!(agent.is_shutting_down());
        {
            let state = agent.state().unwrap();
            assert!(state.grants.is_empty());
            assert!(
                state.used_grant_nonces.contains_key(&nonce),
                "consumed approval nonces must remain intact during shutdown drain"
            );
        }

        // Publishing any grant (including a replay of the consumed nonce) must fail.
        let err = agent
            .state()
            .unwrap()
            .publish_grant(
                scope,
                GrantEntry {
                    expires_at: future,
                    deks: HashMap::new(),
                },
                vec![(nonce, future)],
            )
            .unwrap_err();
        assert!(err.to_string().contains("agent is shutting down"));

        // Any new frame dispatched on an existing connection must also be rejected.
        let raw_resp = handle_agent_frame(br#"{"type":"pubkey"}"#, &agent, None);
        let parsed: serde_json::Value = serde_json::from_slice(raw_resp.as_slice()).unwrap();
        assert_eq!(parsed["ok"], false);
        assert!(parsed["error"]
            .as_str()
            .unwrap()
            .contains("agent is shutting down"));
    }

    #[cfg(unix)]
    #[test]
    fn run_agent_child_skips_spawn_when_peer_already_disconnected() {
        let tmp = tempfile::tempdir().unwrap();
        let marker = tmp.path().join("must-not-run");
        let agent = AgentShared::new(
            avault_core::generate_blind_box_keypair(),
            AgentMasterSource::Store(Box::new(|_| bail!("unused"))),
            Duration::from_secs(60),
        );
        let (server, client) = UnixStream::pair().unwrap();
        drop(client);

        let command = vec![
            OsString::from("/bin/sh"),
            OsString::from("-c"),
            OsString::from(format!("touch \"{}\"", marker.display())),
        ];
        let opened = vec![OpenedSecret {
            name: "SECRET".to_string(),
            plaintext: Zeroizing::new(b"value".to_vec()),
        }];
        let err = run_agent_child_with_opened_env(&command, opened, true, &agent, Some(&server))
            .unwrap_err();
        assert!(err.to_string().contains("disconnected before delivery"));
        assert!(!marker.exists());
        assert_eq!(agent.active_run_child_count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn begin_shutdown_rejects_new_run_children_and_drain_waits_for_active_guard() {
        let agent = Arc::new(AgentShared::new(
            avault_core::generate_blind_box_keypair(),
            AgentMasterSource::Store(Box::new(|_| bail!("unused"))),
            Duration::from_secs(60),
        ));
        let admission = AgentAdmission::new(4);
        let guard = agent.begin_run_child().expect("guard before shutdown");
        assert_eq!(agent.active_run_child_count(), 1);

        agent.begin_shutdown();
        assert!(agent.begin_run_child().is_none());

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let agent_for_drain = Arc::clone(&agent);
        let admission_for_drain = Arc::clone(&admission);
        let drain_thread = std::thread::spawn(move || {
            drain_agent_workers(
                &admission_for_drain,
                &agent_for_drain,
                Duration::from_millis(10),
            );
            let _ = done_tx.send(());
        });
        // Even past the 10ms general drain timeout, drain must remain blocked while `guard` lives.
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            done_rx.try_recv().is_err(),
            "drain_agent_workers returned before active_run_children reached zero"
        );
        drop(guard);
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("drain_agent_workers should finish promptly after active_run_children drops");
        drain_thread.join().unwrap();
        assert_eq!(agent.active_run_child_count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn agent_socket_is_superseded_tracks_bound_inode_and_type() {
        let dir = tempfile::tempdir().unwrap();
        let sock_dir = dir.path().join("run");
        fs::create_dir_all(&sock_dir).unwrap();
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("avault.sock");

        let (listener1, bound1) = bind_agent_socket(&sock_path).unwrap();
        assert!(!agent_socket_is_superseded(&sock_path, bound1));

        // Unlinking marks the bound listener superseded.
        fs::remove_file(&sock_path).unwrap();
        assert!(agent_socket_is_superseded(&sock_path, bound1));

        // Replacing with a regular file also marks it superseded.
        fs::write(&sock_path, b"not-a-socket").unwrap();
        assert!(agent_socket_is_superseded(&sock_path, bound1));
        fs::remove_file(&sock_path).unwrap();

        // Binding a fresh replacement socket gives a new inode: old is superseded, new is not.
        let (listener2, bound2) = bind_agent_socket(&sock_path).unwrap();
        assert!(agent_socket_is_superseded(&sock_path, bound1));
        assert!(!agent_socket_is_superseded(&sock_path, bound2));

        drop(listener2);
        drop(listener1);
    }

    #[test]
    fn plan_totp_target_unix_coordinates_batch_waits() {
        // At t=29 (1s left in a 30s window), entry 1 has min_ttl=0 and entry 2 has min_ttl=5:
        // both advance to t=30 so entry 1 is computed for the same post-wait window as entry 2.
        assert_eq!(plan_totp_target_unix(29, &[(30, 0), (30, 5)]).unwrap(), 30);
        // Already satisfies all constraints: no wait.
        assert_eq!(plan_totp_target_unix(10, &[(30, 5), (30, 10)]).unwrap(), 10);
        // Mixed periods: period=30 (1s left, min_ttl=5) pushes to t=30, where period=20 has 10s left (satisfies min_ttl=5).
        assert_eq!(plan_totp_target_unix(29, &[(30, 5), (20, 5)]).unwrap(), 30);
    }

    fn rebox_sealed(sealed: &avault_core::Sealed) -> ReboxSealedInput {
        ReboxSealedInput {
            ciphertext: sealed.ciphertext.clone(),
            nonce: sealed.nonce.clone(),
            wrap_meta: sealed.wrap_meta.clone(),
        }
    }

    #[test]
    fn rebox_round_trip_single_and_multi_field_never_emits_plaintext() {
        let master = [0x42u8; avault_core::KEY_BYTES];
        let env_user = rebox_sealed(
            &avault_core::seal(&master, "PROXY_LOGIN.username", b"proxy-user-01").unwrap(),
        );
        let env_pass = rebox_sealed(
            &avault_core::seal(&master, "PROXY_LOGIN.password", b"s3cr3t-proxy-pass!").unwrap(),
        );
        let viewer = avault_core::generate_blind_box_keypair();
        let viewer_pk: [u8; avault_core::KEY_BYTES] = viewer.public_key_bytes().try_into().unwrap();

        let req = ReboxRequest {
            request_id: "vop_test_rebox_1".to_string(),
            recipient_public_key: viewer.public_key_b64(),
            items: vec![
                ReboxItemRequest {
                    name: "PROXY_LOGIN.username".to_string(),
                    envelope: env_user,
                },
                ReboxItemRequest {
                    name: "PROXY_LOGIN.password".to_string(),
                    envelope: env_pass,
                },
            ],
        };
        let out = rebox_items_with_master(&master, &req).unwrap();
        let serialized = serde_json::to_string(&out).unwrap();
        assert!(!serialized.contains("proxy-user-01"));
        assert!(!serialized.contains("s3cr3t-proxy-pass!"));
        assert_eq!(out.items.len(), 2);

        let ctx_user = BlindBoxContext::standard_reveal(
            "vop_test_rebox_1",
            "PROXY_LOGIN.username",
            &viewer_pk,
        );
        let ctx_pass = BlindBoxContext::standard_reveal(
            "vop_test_rebox_1",
            "PROXY_LOGIN.password",
            &viewer_pk,
        );
        assert_eq!(
            viewer
                .open(&out.items[0].blind_box, &ctx_user)
                .unwrap()
                .as_slice(),
            b"proxy-user-01"
        );
        assert_eq!(
            viewer
                .open(&out.items[1].blind_box, &ctx_pass)
                .unwrap()
                .as_slice(),
            b"s3cr3t-proxy-pass!"
        );
    }

    #[test]
    fn rebox_rejects_system_secret_hd_seed_duplicates_low_order_and_bad_inputs() {
        use base64::Engine as _;

        let master = [0x43u8; avault_core::KEY_BYTES];
        let viewer = avault_core::generate_blind_box_keypair();
        let valid_env = rebox_sealed(&avault_core::seal(&master, "PROXY_PASS", b"val").unwrap());

        // System-secret envelope (JSON with domain:"system") rejected at deserialization.
        let sys_env = avault_core::system_secret::seal_system_secret(
            &master,
            "sys.im.slack.default.token",
            b"tok",
        )
        .unwrap();
        let sys_json = serde_json::json!({
            "request_id": "vop_1",
            "recipient_public_key": viewer.public_key_b64(),
            "items": [{
                "name": "sys.im.slack.default.token",
                "envelope": sys_env,
            }]
        });
        assert!(serde_json::from_value::<ReboxRequest>(sys_json).is_err());

        // Conflicting domain field on a genuine Standard envelope rejected at deserialization.
        let mut conflicting_env =
            serde_json::to_value(avault_core::seal(&master, "PROXY_PASS", b"val").unwrap())
                .unwrap();
        conflicting_env["domain"] = serde_json::json!("system");
        let conflicting_json = serde_json::json!({
            "request_id": "vop_1",
            "recipient_public_key": viewer.public_key_b64(),
            "items": [{
                "name": "PROXY_PASS",
                "envelope": conflicting_env,
            }]
        });
        assert!(serde_json::from_value::<ReboxRequest>(conflicting_json).is_err());

        // Conflicting wrap_meta (Protected record_meta or unknown key) rejected before opening.
        let mut protected_meta_env = valid_env.clone();
        let mut meta_val: serde_json::Value =
            serde_json::from_str(&protected_meta_env.wrap_meta).unwrap();
        meta_val["record_meta"] = serde_json::json!({"kind": "keypair"});
        protected_meta_env.wrap_meta = serde_json::to_string(&meta_val).unwrap();
        assert!(rebox_items_with_master(
            &master,
            &ReboxRequest {
                request_id: "vop_1".to_string(),
                recipient_public_key: viewer.public_key_b64(),
                items: vec![ReboxItemRequest {
                    name: "PROXY_PASS".to_string(),
                    envelope: protected_meta_env,
                }],
            },
        )
        .is_err());

        // Even with domain stripped, sys.* name is rejected before opening.
        let sys_val = serde_json::to_value(&sys_env).unwrap();
        let stripped_sys_env = ReboxSealedInput {
            ciphertext: sys_val["ciphertext"].as_str().unwrap().to_string(),
            nonce: sys_val["nonce"].as_str().unwrap().to_string(),
            wrap_meta: sys_val["wrap_meta"].as_str().unwrap().to_string(),
        };
        assert!(rebox_items_with_master(
            &master,
            &ReboxRequest {
                request_id: "vop_1".to_string(),
                recipient_public_key: viewer.public_key_b64(),
                items: vec![ReboxItemRequest {
                    name: "sys.im.slack.default.token".to_string(),
                    envelope: stripped_sys_env.clone(),
                }],
            },
        )
        .is_err());
        // Even renamed to a valid user secret name, AAD domain mismatch rejects the system envelope.
        assert!(rebox_items_with_master(
            &master,
            &ReboxRequest {
                request_id: "vop_1".to_string(),
                recipient_public_key: viewer.public_key_b64(),
                items: vec![ReboxItemRequest {
                    name: "NORMAL_SECRET".to_string(),
                    envelope: stripped_sys_env,
                }],
            },
        )
        .is_err());

        // HD seed envelope rejected before opening.
        let hd_env =
            rebox_sealed(&avault_core::seal_hd_seed(&master, "WALLET_SEED", &[9u8; 64]).unwrap());
        assert!(rebox_items_with_master(
            &master,
            &ReboxRequest {
                request_id: "vop_1".to_string(),
                recipient_public_key: viewer.public_key_b64(),
                items: vec![ReboxItemRequest {
                    name: "WALLET_SEED".to_string(),
                    envelope: hd_env,
                }],
            },
        )
        .is_err());

        // Duplicate record name rejected.
        assert!(rebox_items_with_master(
            &master,
            &ReboxRequest {
                request_id: "vop_1".to_string(),
                recipient_public_key: viewer.public_key_b64(),
                items: vec![
                    ReboxItemRequest {
                        name: "PROXY_PASS".to_string(),
                        envelope: valid_env.clone(),
                    },
                    ReboxItemRequest {
                        name: "PROXY_PASS".to_string(),
                        envelope: valid_env.clone(),
                    },
                ],
            },
        )
        .is_err());

        // Empty items and >128 items rejected.
        assert!(rebox_items_with_master(
            &master,
            &ReboxRequest {
                request_id: "vop_1".to_string(),
                recipient_public_key: viewer.public_key_b64(),
                items: vec![],
            },
        )
        .is_err());
        let too_many: Vec<ReboxItemRequest> = (0..129)
            .map(|i| ReboxItemRequest {
                name: format!("S_{i}"),
                envelope: valid_env.clone(),
            })
            .collect();
        assert!(rebox_items_with_master(
            &master,
            &ReboxRequest {
                request_id: "vop_1".to_string(),
                recipient_public_key: viewer.public_key_b64(),
                items: too_many,
            },
        )
        .is_err());

        // Low-order X25519 recipient public key rejected.
        assert!(rebox_items_with_master(
            &master,
            &ReboxRequest {
                request_id: "vop_1".to_string(),
                recipient_public_key: base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
                items: vec![ReboxItemRequest {
                    name: "PROXY_PASS".to_string(),
                    envelope: valid_env.clone(),
                }],
            },
        )
        .is_err());

        // Invalid request_id and mismatched record name rejected.
        assert!(rebox_items_with_master(
            &master,
            &ReboxRequest {
                request_id: "bad id with spaces".to_string(),
                recipient_public_key: viewer.public_key_b64(),
                items: vec![ReboxItemRequest {
                    name: "PROXY_PASS".to_string(),
                    envelope: valid_env.clone(),
                }],
            },
        )
        .is_err());
        assert!(rebox_items_with_master(
            &master,
            &ReboxRequest {
                request_id: "vop_1".to_string(),
                recipient_public_key: viewer.public_key_b64(),
                items: vec![ReboxItemRequest {
                    name: "WRONG_NAME".to_string(),
                    envelope: valid_env,
                }],
            },
        )
        .is_err());
    }
}
