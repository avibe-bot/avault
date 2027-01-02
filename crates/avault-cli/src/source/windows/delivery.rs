//! No resident grant, value cache or raw read verb. A batch lives for one hand-off only.
use super::{
    client::Client,
    custody, require_bound, valid_field, valid_provider_id,
    wire::{self, Request},
    Code, Result, Usage,
};
use crate::{
    AgentFetchDeliverRequest, AgentRunDeliverRequest, AgentTotpRequest, Material, SecretTier,
    StoreUnlock, B64,
};
use avault_store::MasterKey;
use base64::Engine;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
};
use zeroize::Zeroizing;

type Field = (String, String, String, String);
type Bytes = Zeroizing<Vec<u8>>;
pub(crate) struct Keys {
    local: Option<MasterKey>,
    values: BTreeMap<Field, Bytes>,
}
impl Keys {
    fn prepare<'a>(
        usage: &mut Usage,
        unlock: &StoreUnlock,
        inputs: impl IntoIterator<Item = &'a Material>,
    ) -> Result<Self> {
        let mut local = false;
        let mut groups = BTreeMap::new();
        for material in inputs {
            match material {
                Material::Local {
                    tier: SecretTier::Standard,
                    ..
                } => local = true,
                Material::Local { .. } => return Err(Code::WrongKind),
                Material::Source {
                    source_envelope,
                    vault_id,
                    item_id,
                    field_id,
                    ..
                } => {
                    require_bound(source_envelope, vault_id)?;
                    if !valid_provider_id(item_id) || !valid_field(field_id) {
                        return Err(Code::Failed);
                    }
                    let id = source_envelope.source();
                    usage.include(id)?;
                    let (env, items) = groups
                        .entry(id)
                        .or_insert_with(|| (source_envelope.as_ref(), BTreeMap::new()));
                    if *env != source_envelope.as_ref() {
                        return Err(Code::Failed);
                    }
                    let fields = items
                        .entry((vault_id.as_str(), item_id.as_str()))
                        .or_insert_with(BTreeSet::new);
                    fields.insert(field_id.as_str());
                    if fields.len() > 128 {
                        return Err(Code::TooLarge);
                    }
                }
            }
        }
        if groups.is_empty() {
            return Err(Code::WrongKind);
        }
        let master =
            crate::load_existing_master_from_unlock(unlock).map_err(|_| Code::CannotOpen)?;
        // Authenticate every account before touching even a warm helper. Process in stable
        // order; each item is read only once, regardless of the number of target aliases.
        let mut accounts = Vec::new();
        for (id, (env, items)) in groups {
            accounts.push((id, env, items, custody::token(&master, env)?));
        }
        let mut values = BTreeMap::new();
        for (id, env, items, token) in accounts {
            let mut client = Client::connect(usage, env, &token)?;
            drop(token);
            let mut versions = BTreeMap::new();
            for ((vault, item), fields) in items {
                let fields: Vec<_> = fields.into_iter().collect();
                let frame = client.send(
                    usage,
                    Request::Read {
                        vault,
                        item,
                        fields: &fields,
                        proven: None,
                    },
                )?;
                let reply = read(&frame)?;
                if reply.values.len() != fields.len() {
                    return Err(Code::Failed);
                }
                if versions
                    .insert(vault, reply.content_version)
                    .is_some_and(|prior| prior != reply.content_version)
                {
                    return Err(Code::Unreachable);
                }
                for (value, field) in reply.values.iter().zip(fields) {
                    value.check(field, false)?;
                    if value.code.is_some() || value.period.is_some() {
                        return Err(Code::Failed);
                    }
                    let encoded = value.value.ok_or(Code::Failed)?;
                    let mut bytes = Zeroizing::new(Vec::with_capacity(encoded.len()));
                    B64.decode_vec(encoded, &mut bytes)
                        .map_err(|_| Code::Failed)?;
                    if bytes.len() > 262144 {
                        return Err(Code::TooLarge);
                    }
                    if bytes.is_empty() {
                        return Err(Code::NotFound);
                    }
                    values.insert((id.into(), vault.into(), item.into(), field.into()), bytes);
                }
            }
        }
        Ok(Self {
            local: local.then_some(master),
            values,
        })
    }
    pub(crate) fn value(&self, name: &str, material: &Material) -> Result<Bytes> {
        match material {
            Material::Local {
                tier: SecretTier::Standard,
                envelope,
            } => avault_core::open(
                self.local.as_ref().ok_or(Code::Failed)?.as_bytes(),
                name,
                envelope,
            )
            .map_err(|_| Code::CannotOpen),
            Material::Local { .. } => Err(Code::WrongKind),
            Material::Source {
                source_envelope,
                vault_id,
                item_id,
                field_id,
                ..
            } => {
                let key = (
                    source_envelope.source().into(),
                    vault_id.clone(),
                    item_id.clone(),
                    field_id.clone(),
                );
                self.values.get(&key).cloned().ok_or(Code::Failed)
            }
        }
    }
}

fn read(frame: &wire::Frame) -> Result<wire::Read<'_>> {
    let evidence: wire::Evidence = wire::parse(frame)?;
    let reply: wire::Read = wire::parse(frame)?;
    if !evidence.proof || evidence.content_version != reply.content_version {
        return Err(Code::Failed);
    }
    Ok(reply)
}

pub(super) fn run(
    usage: &mut Usage,
    unlock: &StoreUnlock,
    request: AgentRunDeliverRequest,
) -> Result<Value> {
    if request.grant_id.is_some() || request.command.first().map_or(true, String::is_empty) {
        return Err(Code::WrongKind);
    }
    crate::reject_agent_env_one_shot_fields(&request.secrets).map_err(|_| Code::WrongKind)?;
    let mut names = BTreeSet::new();
    for s in &request.secrets {
        if crate::validate_shell_name(&s.env, "env").is_err()
            || !names.insert(s.env.to_ascii_uppercase())
        {
            return Err(Code::Failed);
        }
    }
    let keys = Keys::prepare(usage, unlock, request.secrets.iter().map(|s| &s.material))?;
    let entries =
        crate::open_env_secrets_for_agent(request.secrets, &keys).map_err(|_| Code::Failed)?;
    drop(keys);
    let opened = crate::materialize_opened_entries(entries).map_err(|_| Code::Failed)?;
    let args: Vec<OsString> = request.command.into_iter().map(Into::into).collect();
    let exit_code =
        crate::run_child_with_opened_env(&args, opened, true).map_err(|_| Code::Failed)?;
    Ok(json!({"exit_code":exit_code}))
}

pub(super) fn fetch(
    usage: &mut Usage,
    unlock: &StoreUnlock,
    request: AgentFetchDeliverRequest,
) -> Result<Value> {
    if request.grant_id.is_some() {
        return Err(Code::WrongKind);
    }
    let (_, loopback) = crate::validate_fetch_input(&request.request).map_err(|_| Code::Failed)?;
    let keys = Keys::prepare(usage, unlock, [&request.auth.material])?;
    let mut bytes = keys.value(&request.auth.name, &request.auth.material)?;
    drop(keys);
    let output = crate::execute_fetch_request(request.request, &mut bytes, loopback)
        .map_err(|_| Code::Failed)?;
    serde_json::to_value(output).map_err(|_| Code::Failed)
}

pub(super) fn totp(
    usage: &mut Usage,
    unlock: &StoreUnlock,
    req: AgentTotpRequest,
) -> Result<Value> {
    let Material::Source {
        source_envelope: env,
        vault_id,
        item_id,
        field_id,
        ..
    } = req.material
    else {
        return Err(Code::WrongKind);
    };
    if req.grant_id.is_some()
        || req.name.is_empty()
        || !valid_provider_id(&item_id)
        || !valid_field(&field_id)
    {
        return Err(Code::WrongKind);
    }
    usage.include(env.source())?;
    require_bound(&env, &vault_id)?;
    crate::validate_totp_min_ttl(req.min_ttl_secs, None).map_err(|_| Code::Failed)?;
    let token = super::open(unlock, &env)?;
    let mut client = Client::connect(usage, &env, &token)?;
    drop(token);
    let before = crate::current_unix_seconds().map_err(|_| Code::Failed)?;
    let frame = client.send(
        usage,
        Request::Read {
            vault: &vault_id,
            item: &item_id,
            fields: &[&field_id],
            proven: None,
        },
    )?;
    drop(client);
    let reply = read(&frame)?;
    let [value] = reply.values.as_slice() else {
        return Err(Code::Failed);
    };
    value.check(&field_id, true)?;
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
    let now = crate::current_unix_seconds().map_err(|_| Code::Failed)?;
    totp_result(code, period, req.min_ttl_secs, before, now, req.after_wait)
}

// Never hold the only connection while waiting, nor let a command launch the next
// private helper. Only a successful, too-short first read can request a fresh use.
fn totp_result(
    code: &str,
    period: u64,
    min: Option<u64>,
    before: u64,
    now: u64,
    after_wait: bool,
) -> Result<Value> {
    let min = crate::validate_totp_min_ttl(min, Some(period)).map_err(|_| Code::Failed)?;
    if now < before {
        return Err(Code::Failed);
    }
    let end = before + period - before % period;
    if now < end && end - now >= min {
        return Ok(
            json!({"code":code,"period":period,"remaining_seconds":end-now,"expires_at_unix":end}),
        );
    }
    if after_wait {
        return Err(Code::Failed);
    }
    Ok(json!({"next_period":end}))
}

#[cfg(test)]
#[test]
fn totp_wait_exposes_only_the_boundary_once() {
    assert_eq!(
        totp_result("111111", 60, Some(40), 25, 25, false),
        Ok(json!({"next_period":60}))
    );
    assert_eq!(
        totp_result("111111", 60, Some(40), 25, 25, true),
        Err(Code::Failed)
    );
    assert_eq!(
        totp_result("222222", 60, Some(40), 60, 61, true),
        Ok(json!({"code":"222222","period":60,"remaining_seconds":59,"expires_at_unix":120}))
    );
    assert_eq!(
        totp_result("111111", 60, None, 59, 60, false),
        Ok(json!({"next_period":60}))
    );
}
