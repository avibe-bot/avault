//! Agent-only external source custody. Metadata is projected from typed
//! replies; only the four delivery operations can consume field material.
#[cfg(unix)]
mod cache;
#[cfg(unix)]
mod process;
#[cfg(all(unix, test))]
mod tests;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::Usage;
#[cfg(windows)]
pub(crate) use windows::{exchange, Keys};
mod wire;
#[cfg(unix)]
use crate::{AgentShared, ApprovalContextInput, BlindBox, BlindBoxContext, TotpOutput};
use avault_core::external_source::{valid_provider_id, valid_source, SourceEnvelope};
#[cfg(unix)]
pub(crate) use cache::{Batch, Cache};
#[cfg(unix)]
use cache::{Flight, Slot};
#[cfg(unix)]
use serde::Deserialize;
use serde::Serialize;
#[cfg(unix)]
use serde_json::{json, Value};
#[cfg(unix)]
use std::{collections::BTreeMap, sync::Arc, time::Duration};
#[cfg(unix)]
use wire::{Client, Request};
#[cfg(unix)]
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Code>;
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Code {
    Unreachable,
    #[cfg(unix)]
    #[serde(rename = "unreachable")]
    Deadline,
    Busy,
    #[cfg(unix)]
    MemoryLimit,
    TokenRefused,
    Revoked,
    Limit,
    NotFound,
    VaultGone,
    TooLarge,
    TooManyVaults,
    // Protocol violation, not a retryable provider failure. Expose no detail.
    #[serde(rename = "failed")]
    InvalidVaultSet,
    #[cfg(unix)]
    #[serde(rename = "failed")]
    PipeEnded,
    #[cfg(unix)]
    #[serde(rename = "failed")]
    Truncated,
    #[cfg(windows)]
    PipeUntrusted,
    #[cfg(windows)]
    SessionUnavailable,
    Failed,
    HelperUnavailable,
    CannotOpen,
    WrongKind,
    #[cfg(unix)]
    KeychainAuthorizationRequired,
}
#[cfg(unix)]
impl Code {
    fn fatal(self) -> bool {
        matches!(
            self,
            Self::TokenRefused | Self::Revoked | Self::InvalidVaultSet | Self::TooManyVaults
        )
    }
    fn store(err: anyhow::Error) -> Self {
        if avault_store::is_keychain_authorization_required(&err) {
            Self::KeychainAuthorizationRequired
        } else {
            Self::CannotOpen
        }
    }
}
impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}
impl std::error::Error for Code {}

#[cfg(unix)]
#[derive(Default)]
pub(crate) struct Usage<'a> {
    peer: Option<&'a std::os::unix::net::UnixStream>,
    requests_by_source: BTreeMap<String, u64>,
    restarted: bool,
    retry_after_secs: Option<u64>,
    statuses: Vec<u16>,
    pub active: bool,
    pub source_verb: bool,
}
#[cfg(unix)]
impl<'a> Usage<'a> {
    fn check_peer(&self) -> Result<()> {
        if self
            .peer
            .is_some_and(avault_store::unix_stream_peer_disconnected)
        {
            return Err(Code::Failed);
        }
        Ok(())
    }

    // One budget across the entire use, including nested proof lookups,
    // account groups and any retry for a TOTP window crossing.
    fn with_restart<T>(&mut self, mut op: impl FnMut(&mut Self) -> Result<T>) -> Result<T> {
        match op(self) {
            Err(Code::PipeEnded) if !self.restarted => {
                self.restarted = true;
                self.check_peer()?;
                op(self)
            }
            result => result,
        }
    }
    pub fn include(&mut self, source: &str) {
        self.active = true;
        if valid_source(source) {
            self.requests_by_source
                .entry(source.to_owned())
                .or_default();
        }
    }
    fn requests(&self) -> u64 {
        self.requests_by_source.values().sum()
    }

    // Recognize source frames even on validation failure. The system credential
    // path has already been routed separately. Never copy secret-bearing fields.
    pub fn classify(frame: &[u8], peer: Option<&'a std::os::unix::net::UnixStream>) -> Self {
        #[derive(Deserialize, Default)]
        struct Tag {
            tier: Option<String>,
        }
        #[derive(Deserialize)]
        struct Kind {
            r#type: String,
            tier: Option<String>,
            auth: Option<Tag>,
            #[serde(default)]
            secrets: Vec<Tag>,
        }
        let Ok(k) = serde_json::from_slice::<Kind>(frame) else {
            return Self {
                peer,
                ..Self::default()
            };
        };
        let source_verb = k.r#type.starts_with("source.");
        let active = source_verb
            || match k.r#type.as_str() {
                "totp" => k.tier.as_deref() == Some("source"),
                "deliver.fetch" => k.auth.unwrap_or_default().tier.as_deref() == Some("source"),
                "deliver.run" | "deliver.inject" => k
                    .secrets
                    .iter()
                    .any(|s| s.tier.as_deref() == Some("source")),
                _ => false,
            };
        Self {
            peer,
            active,
            source_verb,
            ..Self::default()
        }
    }
    pub fn finish(self, result: anyhow::Result<Value>) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        if !self.active {
            return Ok(Zeroizing::new(serde_json::to_vec(&result?)?));
        }
        let requests = self.requests();
        let mut response = match result {
            Ok(v) => v,
            // Source boundaries return only Code, including through anyhow
            // context. Preserve ordinary delivery errors (notably expired
            // grants) without attaching any provider diagnostics to them.
            Err(e) if !self.source_verb && !e.is::<Code>() => {
                let mut local = crate::agent_error_response(&e);
                local.code.get_or_insert("delivery_failed");
                serde_json::to_value(local)?
            }
            Err(e) => {
                let code = e.downcast_ref::<Code>().copied().unwrap_or(Code::Failed);
                let mut v = json!({"ok":false,"error":code,"code":code});
                if !self.statuses.is_empty() {
                    v["statuses"] = json!(self.statuses);
                }
                if code == Code::Limit {
                    if let Some(secs) = self.retry_after_secs {
                        v["retry_after_secs"] = json!(secs);
                    }
                }
                v
            }
        };
        response["requests"] = json!(requests);
        response["requests_by_source"] = json!(self.requests_by_source);
        let mut out = Zeroizing::new(serde_json::to_vec(&response)?);
        if out.len() > 1 << 20 {
            out = Zeroizing::new(serde_json::to_vec(
                &json!({"ok":false,"error":"too_large","code":"too_large","requests":requests,"requests_by_source":self.requests_by_source}),
            )?);
        }
        Ok(out)
    }
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum Verb {
    #[serde(rename = "source.connect")]
    Connect {
        source_id: String,
        blind_box: BlindBox,
        approval: ApprovalContextInput,
    },
    #[serde(rename = "source.list")]
    List {
        envelope: SourceEnvelope,
        vault_id: String,
    },
    #[serde(rename = "source.item")]
    Item {
        vault_id: String,
        envelope: SourceEnvelope,
        item_id: String,
    },
    #[serde(rename = "source.status")]
    Status {
        envelope: SourceEnvelope,
        probe: bool,
    },
    #[serde(rename = "source.forget")]
    Forget { source_id: String },
}

#[cfg(unix)]
pub(crate) fn dispatch(
    frame: &[u8],
    agent: &AgentShared,
    usage: &mut Usage,
) -> anyhow::Result<Value> {
    usage.active = true;
    let cache = &agent.sources;
    cache.launcher.check()?;
    let verb: Verb = serde_json::from_slice(frame).map_err(|_| Code::Failed)?;
    usage.include(match &verb {
        Verb::Connect { source_id, .. } | Verb::Forget { source_id } => source_id,
        Verb::List { envelope, .. }
        | Verb::Item { envelope, .. }
        | Verb::Status { envelope, .. } => envelope.source(),
    });
    let _permit = match &verb {
        Verb::Forget { .. } | Verb::Status { probe: false, .. } => None,
        _ => Some(cache.admit(usage)?),
    };
    let result = match verb {
        Verb::Connect {
            source_id,
            blind_box,
            approval,
        } => connect(agent, usage, source_id, blind_box, approval)?,
        Verb::Forget { source_id } => {
            if !valid_source(&source_id) {
                return Err(Code::Failed.into());
            }
            cache.registry()?.forget(&source_id);
            json!({"forgotten":true})
        }
        Verb::Status { envelope, probe } => {
            let slot = cache.slot(&agent.master, &envelope)?;
            if probe {
                // Even when no vault remains the caller needs a row for each
                // bound id. Other failures cannot establish who is missing.
                match Flight::begin(cache, &agent.master, &slot, usage)
                    .and_then(|mut flight| flight.version(usage))
                {
                    Ok(()) | Err(Code::VaultGone) => {}
                    Err(err) => return Err(err.into()),
                }
            }
            slot.status(cache)?
        }
        Verb::Item {
            envelope,
            vault_id,
            item_id,
        } => {
            require_bound(&envelope, &vault_id)?;
            if !valid_provider_id(&item_id) {
                return Err(Code::Failed.into());
            }
            let slot = cache.slot(&agent.master, &envelope)?;
            let mut flight = Flight::begin(cache, &agent.master, &slot, usage)?;
            let (frame, _) = flight.with_proof(usage, &vault_id, |proven| Request::Item {
                vault: &vault_id,
                item: &item_id,
                proven,
            })?;
            let reply: wire::ItemReply = wire::parse(&frame)?;
            if reply.item.id != item_id || reply.item.fields.iter().any(|f| !valid_field(&f.id)) {
                return Err(Code::Failed.into());
            }
            if reply.item.fields.len() > 256 {
                return Err(Code::TooLarge.into());
            }
            json!({"fields":reply.item.fields})
        }
        Verb::List { envelope, vault_id } => {
            require_bound(&envelope, &vault_id)?;
            let slot = cache.slot(&agent.master, &envelope)?;
            let mut flight = Flight::begin(cache, &agent.master, &slot, usage)?;
            let (frame, asked) = flight.list(usage, &vault_id)?;
            let mut list: wire::List = wire::parse(&frame)?;
            if !list.proof {
                return Err(Code::Failed.into());
            }
            slot.observe(&vault_id, list.content_version, asked)?;
            list.validate()?;
            json!({"title":list.title,"content_version":list.content_version,"entries":list.entries})
        }
    };
    crate::agent_ok(result)
}

#[cfg(unix)]
fn connect(
    agent: &AgentShared,
    usage: &mut Usage,
    id: String,
    blind_box: BlindBox,
    approval: ApprovalContextInput,
) -> Result<Value> {
    let cache = &agent.sources;
    if !valid_source(&id) {
        return Err(Code::Failed);
    }
    let approval = crate::parse_approval_context(&approval).map_err(|_| Code::Failed)?;
    let now = crate::current_unix_secs().map_err(|_| Code::Failed)?;
    let end = approval.expires_at_unix;
    if end <= now || end - now > 300 {
        return Err(Code::Failed);
    }
    let expires = crate::approval_expiry_instant(end).map_err(|_| Code::Failed)?;
    let ctx = BlindBoxContext::external_source_connect(&id, &approval.nonce, end)
        .map_err(|_| Code::Failed)?;
    let token = agent
        .keypair
        .open(&blind_box, &ctx)
        .map_err(|_| Code::Failed)?;
    let epoch = {
        let r = cache.registry()?;
        if r.spent.contains_key(&approval.nonce)
            || r.connecting.contains_key(&id)
            || r.slots.contains_key(&id)
        {
            return Err(Code::Failed);
        }
        r.epoch
    };
    let started = (cache.clock)();
    let mut client = Client::new(cache.launcher.launch()?, &id, started);
    {
        let mut r = cache.registry()?;
        if r.epoch != epoch || r.connecting.contains_key(&id) || r.slots.contains_key(&id) {
            return Err(Code::Failed);
        }
        r.connecting.insert(id.clone(), client.process.stop.clone());
    }
    let result: Result<_> = (|| {
        let mut replace = false;
        let (opened, asked) = usage.with_restart(|usage| {
            if replace {
                let started = (cache.clock)();
                let next = Client::new(cache.launcher.launch()?, &id, started);
                let mut r = cache.registry()?;
                let stop = r.connecting.get_mut(&id).ok_or(Code::Failed)?;
                if !stop.same_child(&client.process.stop) {
                    return Err(Code::Failed);
                }
                *stop = next.process.stop.clone();
                client = next;
            }
            replace = true;
            usage.check_peer()?;
            let asked = (cache.clock)();
            Ok((client.open(usage, &token, None)?, asked))
        })?;
        let ids: Vec<_> = opened.vaults.iter().map(|v| v.id.clone()).collect();
        let envelope = SourceEnvelope::seal(
            agent.master.get_for(true).map_err(Code::store)?.as_bytes(),
            &id,
            &ids,
            &token,
        )
        .map_err(|_| Code::Failed)?;
        drop(token);
        let result = json!({"source_id":id,"envelope":envelope,"may_write":opened.may_write,"vaults":opened.vaults});
        let slot = Arc::new(Slot::new(envelope));
        slot.observe_all(&opened.vaults, asked)?;
        Ok((slot, result))
    })();
    let mut r = cache.registry()?;
    // Once registered, the pending child itself identifies this attempt.
    // Forget of a different id cannot strand it; forget of this id may
    // already have allowed a replacement which this worker must not remove.
    if !r
        .connecting
        .get(&id)
        .is_some_and(|stop| stop.same_child(&client.process.stop))
    {
        return Err(Code::Failed);
    }
    r.connecting.remove(&id);
    let (slot, result) = result?;
    if (cache.clock)() >= expires
        || crate::validate_approval_not_expired(end).is_err()
        || r.spent.contains_key(&approval.nonce)
    {
        return Err(Code::Failed);
    }
    slot.attach(client)?;
    r.spent.insert(approval.nonce, expires);
    r.slots.insert(id, slot);
    Ok(result)
}

pub(crate) fn require_bound(env: &SourceEnvelope, vault: &str) -> Result<()> {
    if !valid_provider_id(vault) || !env.vaults().iter().any(|v| v == vault) {
        return Err(Code::WrongKind);
    }
    Ok(())
}

pub(crate) fn valid_field(field: &str) -> bool {
    (1..=128).contains(&field.len()) && !field.chars().any(char::is_control)
}

#[cfg(unix)]
pub(crate) fn totp(
    agent: &AgentShared,
    usage: &mut Usage,
    env: &SourceEnvelope,
    vault: &str,
    item: &str,
    field: &str,
    min: Option<u64>,
) -> Result<TotpOutput> {
    usage.include(env.source());
    require_bound(env, vault)?;
    if !valid_provider_id(item) || !valid_field(field) {
        return Err(Code::Failed);
    }
    let cache = &agent.sources;
    let _permit = cache.admit(usage)?;
    let slot = cache.slot(&agent.master, env)?;
    for attempt in 0..2 {
        let mut flight = Flight::begin(cache, &agent.master, &slot, usage)?;
        let fields = [field];
        let (frame, before) = flight.with_proof(usage, vault, |proven| Request::Read {
            vault,
            item,
            fields: &fields,
            proven,
        })?;
        let reply: wire::Read = wire::parse(&frame)?;
        let [value] = reply.values.as_slice() else {
            return Err(Code::Failed);
        };
        value.check(field, true)?;
        let code = value.code.ok_or(Code::Failed)?;
        if value.value.is_some()
            || !matches!(code.len(), 6 | 8)
            || !code.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Code::Failed);
        }
        let period = value
            .period
            .filter(|p| (1..=300).contains(p))
            .ok_or(Code::Failed)?;
        let min = crate::validate_totp_min_ttl(min, Some(period)).map_err(|_| Code::Failed)?;
        let end = before + period - before % period;
        let now = crate::current_unix_duration().map_err(|_| Code::Failed)?;
        if now.as_secs() < before {
            return Err(Code::Failed);
        }
        if now.as_secs() < end && end - now.as_secs() >= min {
            slot.check_fresh(cache, vault, reply.content_version)?;
            return Ok(TotpOutput {
                code: code.into(),
                period,
                remaining_seconds: end - now.as_secs(),
                expires_at_unix: end,
            });
        }
        if attempt != 0 {
            return Err(Code::Failed);
        }
        drop(frame);
        drop(flight);
        if now.as_secs() < end {
            std::thread::sleep(
                Duration::from_secs(end).saturating_sub(now) + Duration::from_millis(25),
            );
        }
    }
    Err(Code::Failed)
}
