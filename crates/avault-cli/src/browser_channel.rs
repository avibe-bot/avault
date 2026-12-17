//! One-shot browser key custody. No resident socket or User Vault request accepts these verbs.

use super::{
    load_existing_master_from_unlock, load_or_create_master_from_unlock, read_store_unlock,
    read_zeroizing_to_cap, unbuffered, CliConfig, StoreSelection,
};
use anyhow::{anyhow, bail, ensure, Context};
use avault_core::browser_channel::{self, FLIGHT_BYTES, SEALED_KEY_BYTES};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use std::{ffi::OsString, io};
use zeroize::Zeroizing;

const MAX_REQUEST_BYTES: usize = 512;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisionRequest {
    pairing_epoch: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RespondRequest {
    pairing_epoch: String,
    public_key: String,
    sealed_key: String,
    flight1: String,
}

#[derive(Serialize)]
struct ProvisionReply {
    public_key: String,
    sealed_key: String,
}

#[derive(Serialize)]
struct RespondReply<'a> {
    flight2: String,
    receive_key: &'a str,
    send_key: &'a str,
}

fn decode_epoch(value: &str) -> anyhow::Result<[u8; 32]> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
        "invalid pairing epoch"
    );
    let mut epoch = [0; 32];
    hex::decode_to_slice(value, &mut epoch).map_err(|_| anyhow!("invalid pairing epoch"))?;
    Ok(epoch)
}

fn decode<const N: usize>(value: &str) -> anyhow::Result<[u8; N]> {
    URL_SAFE_NO_PAD
        .decode(value)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| anyhow!("invalid browser channel request"))
}

pub(super) fn command(args: &[OsString], config: &CliConfig) -> anyhow::Result<u8> {
    let [op] = args else {
        bail!("expected browser-channel provision or respond")
    };
    ensure!(
        !matches!(config.store, StoreSelection::FilePassphrase),
        "browser channel requires a headless machine store"
    );
    let request = read_zeroizing_to_cap(unbuffered(io::stdin())?, MAX_REQUEST_BYTES)
        .context("failed to read browser channel request")?;
    let invalid_request = |_| anyhow!("invalid browser channel request");
    let unlock = read_store_unlock(config, &mut io::empty())?;
    match op.to_str() {
        Some("provision") => {
            let request: ProvisionRequest =
                serde_json::from_slice(&request).map_err(invalid_request)?;
            let epoch = decode_epoch(&request.pairing_epoch)?;
            let master = load_or_create_master_from_unlock(&unlock)?;
            let key = browser_channel::provision(master.as_bytes(), &epoch)?;
            drop(master);
            let reply = ProvisionReply {
                public_key: URL_SAFE_NO_PAD.encode(key.public_key),
                sealed_key: URL_SAFE_NO_PAD.encode(key.sealed_key),
            };
            serde_json::to_writer(unbuffered(io::stdout())?, &reply)?;
        }
        Some("respond") => {
            let request: RespondRequest =
                serde_json::from_slice(&request).map_err(invalid_request)?;
            let epoch = decode_epoch(&request.pairing_epoch)?;
            let public_key = decode::<32>(&request.public_key)?;
            let sealed_key = decode::<SEALED_KEY_BYTES>(&request.sealed_key)?;
            let flight1 = decode::<FLIGHT_BYTES>(&request.flight1)?;
            let master = load_existing_master_from_unlock(&unlock)?;
            let response = browser_channel::respond(
                master.as_bytes(),
                &epoch,
                &public_key,
                &sealed_key,
                &flight1,
            )?;
            drop(master);
            let mut receive = Zeroizing::new([0; 44]);
            let mut send = Zeroizing::new([0; 44]);
            let receive_len =
                URL_SAFE_NO_PAD.encode_slice(response.receive_key.as_slice(), &mut receive[..])?;
            let send_len =
                URL_SAFE_NO_PAD.encode_slice(response.send_key.as_slice(), &mut send[..])?;
            let reply = RespondReply {
                flight2: URL_SAFE_NO_PAD.encode(response.flight2),
                receive_key: std::str::from_utf8(&receive[..receive_len])?,
                send_key: std::str::from_utf8(&send[..send_len])?,
            };
            serde_json::to_writer(unbuffered(io::stdout())?, &reply)?;
        }
        _ => bail!("expected browser-channel provision or respond"),
    }
    Ok(0)
}
