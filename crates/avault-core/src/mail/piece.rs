//! One independently sealed file piece (DESIGN §10.3). File assembly, comparison
//! with the letter signer, and verification of the assembled digest are upstream.
use super::*;
use std::ops::Range;

/// Instance to instance. The only kind accepted by open_piece.
pub const PIECE_PEER: u8 = 3;
/// Instance to the pinned SMTP gateway. Seal only.
pub const PIECE_GATEWAY: u8 = 4;
/// All but the final piece have this length.
pub const PIECE_CHUNK_SIZE: usize = 16_777_216;
/// Inclusive file size limit in bytes.
pub const PIECE_FILE_MAX: u64 = 2_000_000_000;
/// Frame overhead with a 128-byte sender ID, including the signature.
pub const PIECE_MAX_OVERHEAD: usize = 314;
/// Padding granularity, independent of the sender ID.
pub const PIECE_BUCKET: usize = 65_536;
/// Inclusive wire limit including encapsulation and tag.
pub const PIECE_SEALED_MAX: usize = 32 + padded(PIECE_CHUNK_SIZE) + 16;
const PIECE_INFO: &[u8] = b"avibe-mail:piece-seal:v1";

const fn padded(n: usize) -> usize {
    (PIECE_MAX_OVERHEAD + n).div_ceil(PIECE_BUCKET) * PIECE_BUCKET
}

/// A checked directory pair or the application's pinned gateway seal key and ID.
pub enum PieceRecipient {
    Peer(Recipient),
    Gateway { seal_key: Key, key_id: Key },
}

/// Expected coordinates from the signed letter and local piece schedule.
#[derive(Clone)]
pub struct Piece {
    pub letter_id: String,
    pub file_sha256: Key,
    pub piece_index: u32,
    pub piece_count: u32,
    pub file_len: u64,
}

impl Piece {
    // Check before multiplication, narrowing, or any size-dependent allocation.
    pub(super) fn expected_len(&self) -> Option<usize> {
        let chunk = PIECE_CHUNK_SIZE as u64;
        if self.file_len > PIECE_FILE_MAX
            || u64::from(self.piece_count) != self.file_len.div_ceil(chunk).max(1)
            || self.piece_index >= self.piece_count
        {
            return None;
        }
        let remaining = self.file_len - u64::from(self.piece_index) * chunk;
        Some(remaining.min(chunk) as usize)
    }

    fn metadata(&self) -> [u8; 48] {
        let mut m = [0; 48];
        m[..32].copy_from_slice(&self.file_sha256);
        m[32..36].copy_from_slice(&self.piece_index.to_be_bytes());
        m[36..40].copy_from_slice(&self.piece_count.to_be_bytes());
        m[40..].copy_from_slice(&self.file_len.to_be_bytes());
        m
    }

    fn signed(
        &self,
        kind: u8,
        sender: &Recipient,
        t: &[u8],
        data: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        let digest = hash(&[data]);
        if self.piece_count == 1 && !bool::from(digest.ct_eq(&self.file_sha256)) {
            return None;
        }
        let mut msg = Zeroizing::new(Vec::with_capacity(512));
        msg.extend_from_slice(b"avibe-mail:piece:v1\0");
        msg.push(kind);
        push_lp(&mut msg, sender.instance_id.as_bytes());
        msg.extend_from_slice(&sender.key_id);
        msg.extend_from_slice(t);
        msg.extend_from_slice(&self.metadata());
        msg.extend_from_slice(&digest);
        Some(msg)
    }

    fn aad(&self, kind: u8, t: &[u8]) -> Vec<u8> {
        let mut out = b"avibe-mail:piece-aad:v1\0".to_vec();
        out.push(kind);
        out.extend_from_slice(t);
        out.extend_from_slice(&self.metadata());
        out
    }
}

fn gateway_seal_key_id(x: &Key) -> Key {
    hash(&[b"avibe-mail:gateway-seal-key:v1\0", x])
}

/// Authenticate the slot, then fill the exact piece slice in the final allocation.
/// Return the number of bytes supplied, or an error for trailing input.
pub fn seal_piece(
    master: &Key,
    slot: &Slot,
    dest: &PieceRecipient,
    piece: &Piece,
    fill: impl FnOnce(&mut [u8]) -> Result<usize, MailError>,
) -> Result<Zeroizing<Vec<u8>>, MailError> {
    seal_with_entropy(master, slot, dest, piece, fill, Entropy::fresh()?)
}

pub(super) fn seal_with_entropy(
    master: &Key,
    slot: &Slot,
    dest: &PieceRecipient,
    piece: &Piece,
    fill: impl FnOnce(&mut [u8]) -> Result<usize, MailError>,
    mut entropy: Entropy,
) -> Result<Zeroizing<Vec<u8>>, MailError> {
    let keys = open_slot(master, slot)?;
    let s = &slot.identity;
    let (kind, x, t) = match dest {
        PieceRecipient::Peer(r) if r.instance_id != s.instance_id && r.valid() => {
            (PIECE_PEER, &r.seal_key, r.transcript(&piece.letter_id))
        }
        PieceRecipient::Gateway { seal_key, key_id }
            if valid_x(seal_key) && bool::from(gateway_seal_key_id(seal_key).ct_eq(key_id)) =>
        {
            (
                PIECE_GATEWAY,
                seal_key,
                transcript(SMTP, key_id, &piece.letter_id),
            )
        }
        _ => return Err(MailError),
    };
    let t = t.ok_or(MailError)?;
    let pk = HpkePublic::from_bytes(x).map_err(|_| MailError)?;
    let n = piece.expected_len().ok_or(MailError)?;
    let end = 32 + padded(n);
    let mut buf = Zeroizing::new(Vec::with_capacity(end + 16));
    buf.resize(32, 0);
    buf.extend_from_slice(&[VERSION, kind]);
    push_lp(&mut buf, s.instance_id.as_bytes());
    buf.extend_from_slice(&s.seal_key);
    buf.extend_from_slice(&s.sign_key);
    buf.extend_from_slice(&piece.metadata());
    buf.extend_from_slice(&(n as u32).to_be_bytes());
    let start = buf.len();
    buf.resize(start + n, 0);
    if fill(&mut buf[start..])? != n {
        return Err(MailError);
    }
    let msg = piece.signed(kind, s, &t, &buf[start..]).ok_or(MailError)?;
    let sig = keys.sign.sign(&msg).to_bytes();
    if !verify(&s.sign_key, &msg, &sig) {
        return Err(MailError);
    }
    buf.extend_from_slice(&sig);
    debug_assert!(buf.len() <= end);
    buf.resize(end, 0);
    let (enc, tag) = hpke::single_shot_seal_in_place_detached::<AesGcm256, HkdfSha256, Kem, _>(
        &OpModeS::Base,
        &pk,
        PIECE_INFO,
        &mut buf[32..end],
        &piece.aad(kind, &t),
        &mut entropy,
    )
    .map_err(|_| MailError)?;
    buf[..32].copy_from_slice(&enc.to_bytes());
    buf.extend_from_slice(&tag.to_bytes());
    Ok(buf)
}

/// A verified peer piece. The sender still has to match the letter's signer.
pub struct OpenedPiece {
    pub sender: Recipient,
    buf: Zeroizing<Vec<u8>>,
    data: Range<usize>,
}

impl OpenedPiece {
    /// Borrow the verified bytes directly from the wiping frame allocation.
    pub fn content(&self) -> &[u8] {
        &self.buf[self.data.clone()]
    }
}

/// Authenticate before interpreting untrusted metadata. Ok(None) is a completed
/// refusal; Err means no decision was possible. Only peer pieces can open here.
pub fn open_piece(
    master: &Key,
    slot: &Slot,
    input: impl FnOnce() -> Option<(Piece, Zeroizing<Vec<u8>>)>,
) -> Result<Option<OpenedPiece>, MailError> {
    let keys = open_slot(master, slot)?;
    Ok(input().and_then(|(piece, buf)| open_peer(&slot.identity, &keys.receive, &piece, buf)))
}

fn open_peer(
    r: &Recipient,
    key: &HpkePrivate,
    piece: &Piece,
    mut buf: Zeroizing<Vec<u8>>,
) -> Option<OpenedPiece> {
    let n = piece.expected_len()?;
    let end = 32 + padded(n);
    if buf.len() != end + 16 || !valid_x(buf[..32].try_into().ok()?) {
        return None;
    }
    let t = r.transcript(&piece.letter_id)?;
    let enc = Enc::from_bytes(&buf[..32]).ok()?;
    let tag = AeadTag::<AesGcm256>::from_bytes(&buf[end..]).ok()?;
    hpke::single_shot_open_in_place_detached::<AesGcm256, HkdfSha256, Kem>(
        &OpModeR::Base,
        key,
        &enc,
        PIECE_INFO,
        &mut buf[32..end],
        &piece.aad(PIECE_PEER, &t),
        &tag,
    )
    .ok()?;

    let mut rest = &buf[32..end];
    if take(&mut rest, 2)? != [VERSION, PIECE_PEER] {
        return None;
    }
    let id = std::str::from_utf8(lp(&mut rest, 128)?).ok()?;
    if !valid_instance_id(id) || id == r.instance_id {
        return None;
    }
    let x = take(&mut rest, 32)?.try_into().ok()?;
    let a = take(&mut rest, 32)?.try_into().ok()?;
    if !valid_x(&x)
        || take(&mut rest, 48)? != piece.metadata()
        || take(&mut rest, 4)? != (n as u32).to_be_bytes()
    {
        return None;
    }
    let sender = Recipient {
        instance_id: id.into(),
        seal_key: x,
        sign_key: a,
        key_id: key_id(&x, &a),
    };
    let start = end - rest.len();
    let content = take(&mut rest, n)?;
    let sig = take(&mut rest, 64)?;
    if rest.iter().any(|b| *b != 0)
        || !verify(&a, &piece.signed(PIECE_PEER, &sender, &t, content)?, sig)
    {
        return None;
    }
    Some(OpenedPiece {
        sender,
        buf,
        data: start..start + n,
    })
}
