//! Private binary pipes: a length-prefixed, closed JSON header and one raw body.
use super::*;
use avault_store::MasterKey;
use mail::{MailError, Piece, PieceRecipient, PIECE_GATEWAY, PIECE_PEER, PIECE_SEALED_MAX};
use std::io::Read;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealPiece<'a> {
    #[serde(borrow)]
    slot: &'a RawValue,
    kind: u8,
    #[serde(borrow, default, deserialize_with = "present")]
    recipient: Option<&'a RawValue>,
    #[serde(borrow, default, deserialize_with = "present")]
    gateway: Option<&'a RawValue>,
    letter_id: String,
    #[serde(borrow)]
    file_sha256: &'a RawValue,
    piece_index: u32,
    piece_count: u32,
    file_len: u64,
}

// A forbidden field must be absent, not even null.
fn present<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<&'de RawValue>, D::Error> {
    <&RawValue>::deserialize(de).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Gateway<'a> {
    #[serde(borrow)]
    seal_key: &'a RawValue,
    #[serde(borrow)]
    key_id: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenPiece<'a> {
    #[serde(borrow)]
    slot: &'a RawValue,
    #[serde(borrow)]
    piece: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePiece<'a> {
    letter_id: String,
    #[serde(borrow)]
    file_sha256: &'a RawValue,
    piece_index: u32,
    piece_count: u32,
    file_len: u64,
}

impl WirePiece<'_> {
    fn decode(self) -> Result<Piece> {
        Ok(Piece {
            letter_id: self.letter_id,
            file_sha256: key(self.file_sha256)?,
            piece_index: self.piece_index,
            piece_count: self.piece_count,
            file_len: self.file_len,
        })
    }
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
enum Status<'a> {
    Sealed,
    Rejected,
    Opened {
        kind: u8,
        sender_id: &'a str,
        sender_seal_key: &'a str,
        sender_sign_key: &'a str,
        sender_key_id: &'a str,
    },
}

fn send(mut out: impl Write, status: Status<'_>, body: &[u8]) -> Result<()> {
    let header = reply(status, SLOT_CAP)?;
    out.write_all(&(header.len() as u32).to_be_bytes())?;
    out.write_all(&header)?;
    out.write_all(body)?;
    Ok(())
}

pub(super) fn execute(
    verb: &str,
    mut input: impl Read,
    out: impl Write,
    load: impl FnOnce() -> Result<MasterKey>,
) -> Result<()> {
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let len = u32::from_be_bytes(length) as usize;
    ensure!((2..=SLOT_CAP).contains(&len), "invalid header size");
    let mut header = Zeroizing::new(vec![0; len]);
    input.read_exact(&mut header)?;
    std::str::from_utf8(&header)?;
    match verb {
        "seal-piece" => {
            let req: SealPiece = object(&header)?;
            let slot = decode_slot(req.slot)?;
            let dest = match (req.kind, req.recipient, req.gateway) {
                (PIECE_PEER, Some(raw), None) => {
                    let r: WireRecipient = object(raw.get().as_bytes())?;
                    PieceRecipient::Peer(r.decode()?)
                }
                (PIECE_GATEWAY, None, Some(raw)) => {
                    let g: Gateway = object(raw.get().as_bytes())?;
                    PieceRecipient::Gateway {
                        seal_key: key(g.seal_key)?,
                        key_id: key(g.key_id)?,
                    }
                }
                _ => anyhow::bail!("invalid destination"),
            };
            let piece = WirePiece {
                letter_id: req.letter_id,
                file_sha256: req.file_sha256,
                piece_index: req.piece_index,
                piece_count: req.piece_count,
                file_len: req.file_len,
            }
            .decode()?;
            let master = load()?;
            let wire = mail::seal_piece(master.as_bytes(), &slot, &dest, &piece, |body| {
                input.read_exact(body).map_err(|_| MailError)?;
                let mut extra = Zeroizing::new([0; 1]);
                if input.read(extra.as_mut()).map_err(|_| MailError)? != 0 {
                    return Err(MailError);
                }
                Ok(body.len())
            })?;
            drop(master);
            send(out, Status::Sealed, &wire)
        }
        "open-piece" => {
            let req: OpenPiece = object(&header)?;
            let slot = decode_slot(req.slot)?;
            // Buffer opaque bytes only. Keep one overflow byte so oversize is a
            // piece refusal (after slot authentication), not a local I/O error.
            let cap = PIECE_SEALED_MAX + 1;
            let wire = read_zeroizing_to_cap(input.take(cap as u64), cap)?;
            let master = load()?;
            let opened = mail::open_piece(master.as_bytes(), &slot, || {
                let piece: WirePiece = object(req.piece.get().as_bytes()).ok()?;
                Some((piece.decode().ok()?, wire))
            })?;
            drop(master);
            let Some(opened) = opened else {
                return send(out, Status::Rejected, &[]);
            };
            let sender = &opened.sender;
            send(
                out,
                Status::Opened {
                    kind: PIECE_PEER,
                    sender_id: &sender.instance_id,
                    sender_seal_key: &encode(&sender.seal_key),
                    sender_sign_key: &encode(&sender.sign_key),
                    sender_key_id: &encode(&sender.key_id),
                },
                opened.content(),
            )
        }
        _ => unreachable!(),
    }
}
