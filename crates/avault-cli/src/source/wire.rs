//! The only projection of helper replies. No generic JSON object, helper
//! diagnostic, or SDK string can become a delivery error or a metadata field.
#[cfg(unix)]
use super::process::{Frame, Process, MAX_REQUEST};
use super::{Code, Result, Usage};
#[cfg(windows)]
pub(super) type Frame = Zeroizing<Vec<u8>>;
use avault_core::external_source::valid_provider_id;
#[cfg(unix)]
use avault_store::BootInstant;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum Request<'a> {
    #[cfg(unix)]
    Open {
        token: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        vaults: Option<&'a [String]>,
    },
    Version,
    List {
        vault: &'a str,
    },
    Item {
        vault: &'a str,
        item: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        proven: Option<u64>,
    },
    Read {
        vault: &'a str,
        item: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        proven: Option<u64>,
        fields: &'a [&'a str],
    },
}

#[cfg(unix)]
impl<'a> Request<'a> {
    pub fn vault(&self) -> Option<&'a str> {
        match self {
            Self::List { vault } | Self::Item { vault, .. } | Self::Read { vault, .. } => {
                Some(vault)
            }
            _ => None,
        }
    }
}
#[derive(Deserialize)]
pub(super) struct Opened {
    pub proof: bool,
    pub protocol: u64,
    pub vaults: Vec<VaultInfo>,
    pub may_write: Option<bool>,
}
#[derive(Deserialize, Serialize)]
pub(super) struct VaultInfo {
    pub id: String,
    pub title: String,
    pub content_version: u64,
    pub active_items: u64,
}
pub(super) fn validate_vaults(vaults: &[VaultInfo], bound: Option<&[String]>) -> Result<()> {
    if bound.is_none() && vaults.len() > 64 {
        return Err(Code::TooManyVaults);
    }
    if vaults.windows(2).any(|p| p[0].id >= p[1].id)
        || vaults
            .iter()
            .any(|v| !valid_provider_id(&v.id) || bound.is_some_and(|ids| !ids.contains(&v.id)))
    {
        return Err(Code::InvalidVaultSet);
    }
    if vaults.is_empty() {
        return Err(Code::VaultGone);
    }
    Ok(())
}
#[derive(Deserialize)]
pub(super) struct Version {
    pub proof: bool,
    pub vaults: Vec<VaultInfo>,
}
#[derive(Deserialize)]
pub(super) struct List {
    pub proof: bool,
    pub content_version: u64,
    pub title: String,
    pub entries: Vec<Entry>,
}
#[derive(Deserialize, Serialize)]
pub(super) struct Entry {
    id: String,
    title: String,
    category: String,
    #[serde(default)]
    hosts: Vec<String>,
    updated: String,
}
#[derive(Deserialize)]
pub(super) struct ItemReply {
    pub item: Item,
}
#[derive(Deserialize)]
pub(super) struct Item {
    pub id: String,
    pub fields: Vec<Field>,
}
#[derive(Deserialize, Serialize)]
pub(super) struct Field {
    pub id: String,
    title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    section: Option<String>,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    empty: bool,
}
#[derive(Deserialize)]
pub(super) struct Evidence {
    pub content_version: u64,
    pub proof: bool,
}
#[derive(Deserialize)]
pub(super) struct Read<'a> {
    pub content_version: u64,
    #[serde(borrow)]
    pub values: Vec<Value<'a>>,
}
// Borrow the base64 / code directly in the zeroizing frame. In particular a
// late parse error must not strand an owned, non-wiping String of value bytes.
#[derive(Deserialize)]
pub(super) struct Value<'a> {
    pub field: String,
    #[serde(rename = "type")]
    pub kind: Option<&'a str>,
    pub value: Option<&'a str>,
    pub code: Option<&'a str>,
    pub period: Option<u64>,
    #[serde(default)]
    pub missing: bool,
    #[serde(default)]
    pub empty: bool,
    #[serde(default)]
    pub too_large: bool,
    #[serde(default)]
    pub failed: bool,
}
impl Value<'_> {
    pub fn check(&self, field: &str, totp: bool) -> Result<()> {
        if self.field != field || self.failed {
            return Err(Code::Failed);
        }
        if self.missing {
            return Err(Code::NotFound);
        }
        if (self.kind.ok_or(Code::Failed)? == "Totp") != totp {
            return Err(Code::WrongKind);
        }
        if self.too_large {
            return Err(Code::TooLarge);
        }
        if self.empty {
            return Err(Code::NotFound);
        }
        Ok(())
    }
}

impl List {
    pub fn validate(&mut self) -> Result<()> {
        if self.entries.len() > 5000 {
            return Err(Code::TooLarge);
        }
        for entry in &mut self.entries {
            if !valid_provider_id(&entry.id) {
                return Err(Code::Failed);
            }
            entry
                .hosts
                .retain(|host| crate::validate_allowed_host(host).is_ok());
            entry.hosts.truncate(16);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Header<'a> {
    id: u64,
    ok: bool,
    requests: u32,
    code: Option<&'a str>,
    retry_after_secs: Option<u64>,
    #[serde(default)]
    statuses: Vec<u16>,
}
#[derive(Serialize)]
pub(super) struct Message<'a> {
    pub id: u64,
    #[serde(flatten)]
    pub request: Request<'a>,
}

pub(super) fn parse<'a, T: Deserialize<'a>>(frame: &'a Frame) -> Result<T> {
    serde_json::from_slice(frame).map_err(|_| Code::Failed)
}

#[cfg(unix)]
pub(super) struct Client {
    pub process: Process,
    source: String,
    started: BootInstant,
    pub used: BootInstant,
    id: u64,
}
#[cfg(unix)]
impl Client {
    pub fn new(process: Process, source: &str, started: BootInstant) -> Self {
        Self {
            process,
            source: source.to_owned(),
            started,
            used: started,
            id: 0,
        }
    }
    pub fn expired(&self, now: BootInstant) -> bool {
        now.duration_since(self.started).as_secs() >= 12 * 3600
            || now.duration_since(self.used).as_secs() >= 3600
    }
    pub fn send(&mut self, usage: &mut Usage, request: Request<'_>) -> Result<Frame> {
        let open = matches!(request, Request::Open { .. });
        self.id += 1;
        // Preallocate the maximum so a token is never copied by Vec growth.
        let mut frame = Zeroizing::new(Vec::with_capacity(MAX_REQUEST));
        serde_json::to_writer(
            &mut *frame,
            &Message {
                id: self.id,
                request,
            },
        )
        .map_err(|_| Code::Failed)?;
        if frame.len() > MAX_REQUEST {
            return Err(Code::TooLarge);
        }
        usage.retry_after_secs = None;
        usage.statuses.clear();
        // Charge one unknown request if no usable count comes back (including timeout).
        let count = usage
            .requests_by_source
            .entry(self.source.clone())
            .or_default();
        *count += 1;
        let reply = match self.process.call(frame, open) {
            Err(Code::PipeEnded) => {
                // The helper declines an expired session without an answer.
                // Charge the replacement open and its requests, not a refusal.
                *count -= 1;
                return Err(Code::PipeEnded);
            }
            result => result?,
        };
        checked(usage, &self.source, self.id, reply)
    }
}

// The caller has already charged one unknown attempt. Replace it only after validating the header.
pub(super) fn checked(usage: &mut Usage, source: &str, id: u64, reply: Frame) -> Result<Frame> {
    let h: Header = parse(&reply)?;
    if h.id != id {
        return Err(Code::Failed);
    }
    let count = usage
        .requests_by_source
        .get_mut(source)
        .ok_or(Code::Failed)?;
    *count = *count - 1 + u64::from(h.requests);
    if h.ok && h.code.is_none() {
        return Ok(reply);
    }
    // The only diagnostic allowed through is a bounded list of HTTP
    // statuses from the failed exchange, never SDK or provider text.
    usage.statuses = h
        .statuses
        .into_iter()
        .filter(|s| (100..=599).contains(s) && !(200..300).contains(s))
        .take(8)
        .collect();
    Err(match h.code {
        Some("unreachable") => Code::Unreachable,
        Some("token_refused") => Code::TokenRefused,
        Some("revoked") => Code::Revoked,
        Some("vault_gone") => Code::VaultGone,
        Some("limit") => {
            usage.retry_after_secs = h.retry_after_secs;
            Code::Limit
        }
        Some("not_found") => Code::NotFound,
        Some("too_large") => Code::TooLarge,
        Some("too_many_vaults") => Code::TooManyVaults,
        _ => Code::Failed,
    })
}

#[cfg(unix)]
impl Client {
    pub fn open(
        &mut self,
        usage: &mut Usage,
        token: &[u8],
        vaults: Option<&[String]>,
    ) -> Result<Opened> {
        let token = std::str::from_utf8(token).map_err(|_| Code::TokenRefused)?;
        if !token.starts_with("ops_")
            || token.len() > 16384
            || !token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Code::TokenRefused);
        }
        let reply = self.send(usage, Request::Open { token, vaults })?;
        let opened: Opened = parse(&reply)?;
        if opened.protocol != 1 || !opened.proof {
            return Err(Code::Failed);
        }
        validate_vaults(&opened.vaults, vaults)?;
        Ok(opened)
    }
}
