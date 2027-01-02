//! The only projection of helper replies. No generic JSON object, helper
//! diagnostic, or SDK string can become a delivery error or a metadata field.
use super::{
    process::{Frame, Process, MAX_REQUEST},
    Code, Result, Usage,
};
use avault_core::external_source::valid_provider_id;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum Request<'a> {
    Open {
        token: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        vault: Option<&'a str>,
    },
    Version,
    List,
    Item {
        item: &'a str,
    },
    Read {
        item: &'a str,
        fields: &'a [&'a str],
    },
}

#[derive(Deserialize, Serialize)]
pub(super) struct Vault {
    pub id: String,
    pub title: String,
}
#[derive(Deserialize)]
pub(super) struct Opened {
    pub protocol: u64,
    pub vault: VaultInfo,
    pub may_write: Option<bool>,
}
#[derive(Deserialize)]
pub(super) struct VaultInfo {
    pub id: String,
    pub title: String,
    pub content_version: u64,
}
#[derive(Deserialize)]
pub(super) struct Version {
    pub content_version: u64,
}
#[derive(Deserialize)]
pub(super) struct List {
    pub content_version: u64,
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
    vaults: Option<Vec<Vault>>,
}
#[derive(Serialize)]
struct Message<'a> {
    id: u64,
    #[serde(flatten)]
    request: Request<'a>,
}

pub(super) fn parse<'a, T: Deserialize<'a>>(frame: &'a Frame) -> Result<T> {
    serde_json::from_slice(frame).map_err(|_| Code::Failed)
}

pub(super) struct Client {
    pub process: Process,
    id: u64,
}
impl Client {
    pub fn new(process: Process) -> Self {
        Self { process, id: 0 }
    }
    pub fn send(&mut self, usage: &mut Usage, request: Request<'_>) -> Result<Frame> {
        let open = matches!(request, Request::Open { .. });
        let choosing = matches!(request, Request::Open { vault: None, .. });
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
        // Charge one unknown request if no usable count comes back (including timeout).
        usage.requests += 1;
        let reply = self.process.call(frame, open)?;
        let h: Header = parse(&reply)?;
        if h.id != self.id {
            return Err(Code::Failed);
        }
        usage.requests = usage.requests - 1 + u64::from(h.requests);
        if h.ok && h.code.is_none() {
            return Ok(reply);
        }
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
            Some("choose_vault") if choosing => {
                let vaults = h.vaults.ok_or(Code::Failed)?;
                if vaults.len() < 2 || vaults.iter().any(|v| !valid_provider_id(&v.id)) {
                    return Err(Code::Failed);
                }
                usage.vaults = Some(vaults);
                Code::ChooseVault
            }
            _ => Code::Failed,
        })
    }

    pub fn open(&mut self, usage: &mut Usage, token: &[u8], vault: Option<&str>) -> Result<Opened> {
        let token = std::str::from_utf8(token).map_err(|_| Code::TokenRefused)?;
        if !token.starts_with("ops_")
            || token.len() > 16384
            || !token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Code::TokenRefused);
        }
        let reply = self.send(usage, Request::Open { token, vault })?;
        let opened: Opened = parse(&reply)?;
        if opened.protocol != 1
            || !valid_provider_id(&opened.vault.id)
            || vault.is_some_and(|id| id != opened.vault.id)
        {
            return Err(Code::Failed);
        }
        Ok(opened)
    }
}
