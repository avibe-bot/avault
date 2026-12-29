//! One-shot mail custody (DESIGN §10.3). No agent RPC. Only the nested letter
//! or piece can produce a rejection, and only after local custody succeeds.

mod piece;

use super::{
    decode_json_string_bytes_to_cap, load_existing_master_from_unlock,
    load_or_create_master_from_unlock, read_store_unlock, read_zeroizing_to_cap, unbuffered,
    CliConfig, StoreSelection,
};
use anyhow::{anyhow, ensure, Context, Result};
use avault_core::mail::{self, encode, Letter, MailOpenOutcome, Recipient, Slot};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::{
    ffi::OsString,
    io::{self, Write},
};
use zeroize::Zeroizing;

const SLOT_CAP: usize = 4_096;
const SEAL_CAP: usize = 98_304;
const OPEN_CAP: usize = 1_572_864;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provision {
    backend_origin: String,
    instance_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attest<'a> {
    #[serde(borrow)]
    slot: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Seal<'a> {
    #[serde(borrow)]
    slot: &'a RawValue,
    #[serde(borrow)]
    recipient: &'a RawValue,
    letter_id: String,
    // Keep even escaped content out of serde's non-wiping string buffers.
    #[serde(borrow)]
    content: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open<'a> {
    #[serde(borrow)]
    slot: &'a RawValue,
    #[serde(borrow)]
    letter: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireLetter<'a> {
    letter_id: String,
    #[serde(borrow)]
    sealed: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRecipient<'a> {
    instance_id: String,
    #[serde(borrow)]
    seal_key: &'a RawValue,
    #[serde(borrow)]
    sign_key: &'a RawValue,
    #[serde(borrow)]
    key_id: &'a RawValue,
}

// Explicit fields rather than flatten: every level has a closed schema.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSlot<'a> {
    backend_origin: String,
    instance_id: String,
    #[serde(borrow)]
    seal_key: &'a RawValue,
    #[serde(borrow)]
    sign_key: &'a RawValue,
    #[serde(borrow)]
    key_id: &'a RawValue,
    #[serde(borrow)]
    sealed_slot: &'a RawValue,
}

#[derive(Serialize)]
struct Provisioned<'a> {
    backend_origin: &'a str,
    instance_id: &'a str,
    seal_key: &'a str,
    sign_key: &'a str,
    key_id: &'a str,
    sealed_slot: &'a str,
}

#[derive(Serialize)]
struct Attested<'a> {
    proof: &'a str,
}

#[derive(Serialize)]
struct Sealed<'a> {
    sealed: &'a str,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
enum OpenReply<'a> {
    Rejected,
    Opened {
        kind: u8,
        sender_id: &'a str,
        sender_seal_key: Option<&'a str>,
        sender_sign_key: &'a str,
        sender_key_id: &'a str,
        content: &'a str,
    },
}

// Serde struct derives also accept positional arrays. Require an actual map
// for every object, including the ones borrowed from the root as RawValue.
fn object<'a, T: Deserialize<'a>>(input: &'a [u8]) -> Result<T> {
    ensure!(
        input.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{'),
        "expected object"
    );
    let mut de = serde_json::Deserializer::from_slice(input);
    let value = T::deserialize(&mut de)?;
    de.end()?;
    Ok(value)
}

// All binary fields, including escaped JSON strings, stay in the borrowed
// input or wiping buffers. Unpadded base64url takes ceil(4*n/3) characters.
fn binary(raw: &RawValue, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let encoded = decode_json_string_bytes_to_cap(raw.get().as_bytes(), (4 * max).div_ceil(3))?;
    mail::decode(std::str::from_utf8(&encoded)?, max).context("invalid encoding")
}

fn key(raw: &RawValue) -> Result<[u8; 32]> {
    binary(raw, 32)?
        .as_slice()
        .try_into()
        .context("invalid key")
}

impl WireRecipient<'_> {
    fn decode(self) -> Result<Recipient> {
        ensure!(
            mail::valid_instance_id(&self.instance_id),
            "invalid instance"
        );
        Ok(Recipient {
            instance_id: self.instance_id,
            seal_key: key(self.seal_key)?,
            sign_key: key(self.sign_key)?,
            key_id: key(self.key_id)?,
        })
    }
}

fn decode_slot(raw: &RawValue) -> Result<Slot> {
    let s: WireSlot = object(raw.get().as_bytes())?;
    ensure!(
        mail::valid_backend_origin(&s.backend_origin),
        "invalid origin"
    );
    let identity = WireRecipient {
        instance_id: s.instance_id,
        seal_key: s.seal_key,
        sign_key: s.sign_key,
        key_id: s.key_id,
    }
    .decode()?;
    let mut sealed = binary(s.sealed_slot, mail::SLOT_BYTES)?;
    ensure!(sealed.len() == mail::SLOT_BYTES, "invalid slot");
    Ok(Slot {
        backend_origin: s.backend_origin,
        identity,
        sealed_slot: std::mem::take(&mut *sealed),
    })
}

fn decode_content(raw: &RawValue) -> Result<Zeroizing<Vec<u8>>> {
    let content = binary(raw, mail::INSTANCE_MAX)?;
    ensure!(!content.is_empty(), "empty content");
    Ok(content)
}

fn parse_letter_raw(raw: &RawValue) -> Option<Letter> {
    let req: WireLetter = object(raw.get().as_bytes()).ok()?;
    mail::letter_id_bytes(&req.letter_id)?;
    let mut sealed = binary(req.sealed, mail::SEALED_MAX).ok()?;
    Some(Letter {
        letter_id: req.letter_id,
        sealed: std::mem::take(&mut *sealed),
    })
}

// Serialize into a fixed-size, wiping slice. No partial JSON can reach the
// pipe on encoding/size failure, and no growth can leave a previous copy.
fn reply(value: impl Serialize, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut buffer = Zeroizing::new(vec![0; cap]);
    let mut remaining = buffer.as_mut_slice();
    serde_json::to_writer(&mut remaining, &value)?;
    let len = cap - remaining.len();
    buffer.truncate(len);
    Ok(buffer)
}

fn execute(args: &[OsString], config: &CliConfig) -> Result<()> {
    let [verb] = args else {
        anyhow::bail!("expected one mail verb")
    };
    let verb = verb.to_str().context("invalid mail verb")?;
    ensure!(
        config.store != StoreSelection::FilePassphrase,
        "headless store required"
    );
    if matches!(verb, "seal-piece" | "open-piece") {
        let unlock = read_store_unlock(config, &mut io::empty())?;
        return piece::execute(
            verb,
            unbuffered(io::stdin())?,
            unbuffered(io::stdout())?,
            || load_existing_master_from_unlock(&unlock),
        );
    }
    let cap = match verb {
        "provision" | "attest" => SLOT_CAP,
        "seal" => SEAL_CAP,
        "open" => OPEN_CAP,
        _ => anyhow::bail!("unknown mail verb"),
    };
    let unlock = read_store_unlock(config, &mut io::empty())?;
    let input = read_zeroizing_to_cap(unbuffered(io::stdin())?, cap)?;
    std::str::from_utf8(&input)?;
    let output = match verb {
        "provision" => {
            let req: Provision = object(&input)?;
            // Never create a machine root on a malformed provision request.
            ensure!(
                mail::valid_backend_origin(&req.backend_origin)
                    && mail::valid_instance_id(&req.instance_id),
                "invalid binding"
            );
            let master = load_or_create_master_from_unlock(&unlock)?;
            let slot = mail::provision(master.as_bytes(), &req.backend_origin, &req.instance_id)?;
            drop(master);
            reply(
                Provisioned {
                    backend_origin: &slot.backend_origin,
                    instance_id: &slot.identity.instance_id,
                    seal_key: &encode(&slot.identity.seal_key),
                    sign_key: &encode(&slot.identity.sign_key),
                    key_id: &encode(&slot.identity.key_id),
                    sealed_slot: &encode(&slot.sealed_slot),
                },
                cap,
            )?
        }
        "attest" => {
            let req: Attest = object(&input)?;
            let slot = decode_slot(req.slot)?;
            let master = load_existing_master_from_unlock(&unlock)?;
            let proof = mail::attest(master.as_bytes(), &slot)?;
            drop(master);
            reply(
                Attested {
                    proof: &encode(&proof),
                },
                cap,
            )?
        }
        "seal" => {
            let req: Seal = object(&input)?;
            let slot = decode_slot(req.slot)?;
            let recipient: WireRecipient = object(req.recipient.get().as_bytes())?;
            let recipient = recipient.decode()?;
            let content = decode_content(req.content)?;
            let master = load_existing_master_from_unlock(&unlock)?;
            let sealed = mail::seal(
                master.as_bytes(),
                &slot,
                &recipient,
                &req.letter_id,
                &content,
            )?;
            drop(master);
            drop(content);
            reply(
                Sealed {
                    sealed: &encode(&sealed),
                },
                cap,
            )?
        }
        "open" => {
            let req: Open = object(&input)?;
            let slot = decode_slot(req.slot)?;
            let master = load_existing_master_from_unlock(&unlock)?;
            let outcome = mail::open(master.as_bytes(), &slot, || parse_letter_raw(req.letter))?;
            drop(master);
            match outcome {
                MailOpenOutcome::Rejected => reply(OpenReply::Rejected, cap)?,
                MailOpenOutcome::Opened(letter) => {
                    let x = letter.sender_seal_key.as_ref().map(|x| encode(x));
                    reply(
                        OpenReply::Opened {
                            kind: letter.kind,
                            sender_id: &letter.sender_id,
                            sender_seal_key: x.as_ref().map(|key| key.as_str()),
                            sender_sign_key: &encode(&letter.sender_sign_key),
                            sender_key_id: &encode(&letter.sender_key_id),
                            content: &encode(&letter.content),
                        },
                        cap,
                    )?
                }
            }
        }
        _ => unreachable!(),
    };
    drop(input);
    unbuffered(io::stdout())?.write_all(&output)?;
    Ok(())
}

// main prints the complete error chain. Only the typed Keychain denial
// may escape; never forward serde, store path, I/O or input diagnostics.
fn public_error(err: anyhow::Error) -> anyhow::Error {
    if avault_store::is_keychain_authorization_required(&err) {
        err
    } else {
        anyhow!("mail operation failed")
    }
}

pub(super) fn command(args: &[OsString], config: &CliConfig) -> Result<u8> {
    execute(args, config).map_err(public_error)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_typed_keychain_denial_retains_its_cause_chain() {
        let denial = anyhow!("store denied access")
            .context(avault_store::KeychainAuthorizationRequired)
            .context("failed to read master key from Keychain");
        let err = public_error(denial);
        assert_eq!(crate::error_exit_status(&err), 77);
        assert!(format!("{err:#}").contains("run `avault key authorize`"));
        let untyped = public_error(anyhow!("keychain_authorization_required").context("canary"));
        assert_eq!(crate::error_exit_status(&untyped), 70);
        assert_eq!(format!("{untyped:#}"), "mail operation failed");
    }

    #[test]
    fn keychain_denial_precedes_piece_rejection() {
        let v: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../tests/vectors/mail_v1.json")).unwrap();
        let header = serde_json::json!({"slot":v["recipient"]["slot"], "piece":null}).to_string();
        let mut input = (header.len() as u32).to_be_bytes().to_vec();
        input.extend_from_slice(header.as_bytes());
        let mut out = Vec::new();
        let error = piece::execute("open-piece", input.as_slice(), &mut out, || {
            Err(anyhow!(avault_store::KeychainAuthorizationRequired))
        })
        .unwrap_err();
        assert_eq!(crate::error_exit_status(&public_error(error)), 77);
        assert!(out.is_empty());
        let master = mail::decode(v["recipient"]["master"].as_str().unwrap(), 32).unwrap();
        piece::execute("open-piece", input.as_slice(), &mut out, || {
            avault_store::MasterKey::from_bytes(master.as_slice().try_into().unwrap())
        })
        .unwrap();
        assert_eq!(out, b"\x00\x00\x00\x15{\"status\":\"rejected\"}");
    }

    #[test]
    fn reply_cap_includes_all_framing() {
        for cap in [SLOT_CAP, SEAL_CAP, OPEN_CAP] {
            for len in [cap - 1, cap, cap + 1] {
                let value = "x".repeat(len - 2);
                let encoded = reply(&value, cap);
                if len <= cap {
                    assert_eq!(encoded.unwrap().len(), len);
                } else {
                    assert!(encoded.is_err());
                }
            }
        }
    }
}
