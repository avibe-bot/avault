//! Keep secret-bearing socket data out of `serde_json::Value` (owned, unwiped strings).
use super::*;
use crate::{AgentResponse, AgentShared, B64, MAX_AGENT_FRAME_BYTES, MAX_STDIN_SECRET_BYTES};
use base64::Engine;
use serde::{de::SeqAccess, Deserialize, Serialize};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

const MAX_ITEMS: usize = 128;

#[derive(Deserialize)]
struct Header {
    #[serde(rename = "type")]
    kind: Kind,
}
#[derive(Deserialize)]
enum Kind {
    #[serde(rename = "system.seal")]
    Seal,
    #[serde(rename = "system.unseal")]
    Unseal,
    #[serde(other)]
    Other,
}

// Inspect the tag without buffering other fields. In particular serde's internally tagged
// enum would first materialize the whole batch (or an owned plaintext_b64) as Content.
fn route(frame: &[u8]) -> anyhow::Result<Header> {
    serde_json::from_slice(frame).map_err(|_| anyhow!("agent frame JSON is invalid"))
}

pub(crate) fn dispatch(
    frame: &[u8],
    agent: &AgentShared,
) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    match route(frame)?.kind {
        Kind::Other => Ok(None),
        Kind::Seal => seal(frame, agent).map(Some),
        Kind::Unseal => unseal(frame, agent).map(Some),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealRequest<'a> {
    #[serde(rename = "type")]
    _kind: Kind,
    key: String,
    #[serde(borrow)]
    plaintext_b64: &'a RawValue,
}
fn seal(frame: &[u8], agent: &AgentShared) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let req: SealRequest =
        serde_json::from_slice(frame).map_err(|_| anyhow!("invalid system seal request"))?;
    validate_system_key(&req.key)?;
    // Decode JSON escapes into a wiped buffer, then decode base64 directly into wiped memory
    // (including partial output on malformed base64). No serde String holds the credential.
    let encoded = crate::decode_json_string_bytes_to_cap(
        req.plaintext_b64.get().as_bytes(),
        MAX_STDIN_SECRET_BYTES.div_ceil(3) * 4,
    )?;
    let mut value = Zeroizing::new(vec![0; base64::decoded_len_estimate(encoded.len())]);
    let len = B64
        .decode_slice(&encoded, &mut value)
        .map_err(|_| anyhow!("invalid system credential base64"))?;
    if !(1..=MAX_STDIN_SECRET_BYTES).contains(&len) {
        bail!("invalid system credential length");
    }
    let envelope = seal_system_secret(
        agent.master.get_for(true)?.as_bytes(),
        &req.key,
        &value[..len],
    )?;
    #[derive(Serialize)]
    struct SealedResult {
        key: String,
        envelope: SystemSecretEnvelope,
    }
    drop(encoded);
    drop(value);
    encode(SealedResult {
        key: req.key,
        envelope,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsealRequest<'a> {
    #[serde(rename = "type")]
    _kind: Kind,
    #[serde(borrow, deserialize_with = "read_items")]
    items: Vec<&'a RawValue>,
}
// Stop at the limit during deserialization, not after allocating one entry per JSON value.
fn read_items<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<&'de RawValue>, D::Error> {
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Vec<&'de RawValue>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a bounded system credential batch")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element()? {
                if items.len() == MAX_ITEMS {
                    return Err(serde::de::Error::custom(
                        "system credential batch is too large",
                    ));
                }
                items.push(item);
            }
            Ok(items)
        }
    }
    d.deserialize_seq(Visitor)
}

#[derive(Deserialize)]
struct Item<'a> {
    key: String,
    #[serde(borrow)]
    envelope: Option<&'a RawValue>,
}
#[derive(Serialize)]
#[serde(untagged)]
enum ItemResult {
    Ok {
        key: String,
        ok: bool,
        #[serde(serialize_with = "serialize_secret")]
        plaintext_b64: Zeroizing<String>,
    },
    Err {
        key: String,
        ok: bool,
        code: &'static str,
        error: String,
    },
}
fn serialize_secret<S: serde::Serializer>(
    value: &Zeroizing<String>,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(value.as_str())
}

fn open_item(raw: &RawValue, master: &crate::MasterKey) -> ItemResult {
    let item = serde_json::from_str::<Item>(raw.get()).ok();
    let (mut key, envelope) = item.map(|i| (i.key, i.envelope)).unwrap_or_default();
    let result = validate_system_key(&key).and_then(|()| {
        let env = envelope.ok_or(SystemSecretError::CorruptEnvelope)?;
        open_system_secret(
            master.as_bytes(),
            &key,
            &parse_envelope(env.get().as_bytes())?,
        )
    });
    match result {
        Ok(value) => ItemResult::Ok {
            key,
            ok: true,
            plaintext_b64: Zeroizing::new(B64.encode(&value)),
        },
        Err(e) => {
            if e == SystemSecretError::InvalidKey {
                key.clear();
            } // Never reflect unvalidated input.
            ItemResult::Err {
                key,
                ok: false,
                code: e.code(),
                error: e.to_string(),
            }
        }
    }
}
fn unseal(frame: &[u8], agent: &AgentShared) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let req: UnsealRequest = serde_json::from_slice(frame)
        .map_err(|_| anyhow!("invalid or oversized system unseal batch"))?;
    #[derive(Serialize)]
    struct Batch {
        items: Vec<ItemResult>,
    }
    let items = if req.items.is_empty() {
        Vec::new()
    } else {
        let master = agent.master.get()?;
        req.items
            .into_iter()
            .map(|item| open_item(item, &master))
            .collect()
    };
    encode(Batch { items })
}

// A fixed-capacity writer cannot leave stale plaintext in a reallocated buffer. Never
// start a socket write until the complete response fits in one permitted frame.
fn encode<T: Serialize>(result: T) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let response = AgentResponse {
        ok: true,
        result: Some(result),
        error: None,
        code: None,
    };
    // Size the wire representation itself, not an estimate based on request bytes: a bad
    // item can have an error longer than its input while a valid one loses envelope metadata.
    #[derive(Default)]
    struct Size(usize);
    impl Write for Size {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut size = Size::default();
    serde_json::to_writer(&mut size, &response)?;
    if size.0 > MAX_AGENT_FRAME_BYTES {
        bail!("system credential response exceeds frame limit");
    }
    let mut bytes = Zeroizing::new(vec![0; size.0]);
    serde_json::to_writer(bytes.as_mut_slice(), &response)
        .context("failed to encode system credential response")?;
    Ok(bytes)
}
