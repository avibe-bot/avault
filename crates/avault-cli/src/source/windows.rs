//! Windows one-shot source exchange. Only connect and ensure can launch a helper.
mod client;
mod custody;
mod delivery;
mod records;
use super::{
    require_bound, valid_field, valid_provider_id, valid_source,
    wire::{self, Request},
    Code, Result, SourceEnvelope,
};
use crate::{
    AgentFetchDeliverRequest, AgentRunDeliverRequest, AgentTotpRequest, ApprovalContextInput,
    BlindBox, CliConfig, StoreUnlock,
};
use avault_store::windows_source as os;
pub(crate) use delivery::Keys;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    io::{self, Write},
    time::Instant,
};
use zeroize::Zeroizing;

const LIMIT: usize = 1 << 20;

#[derive(Default)]
pub(super) struct Usage {
    pub(super) requests_by_source: BTreeMap<String, u64>,
    pub(super) statuses: Vec<u16>,
    pub(super) retry_after_secs: Option<u64>,
    once: BTreeMap<String, String>,
    private: BTreeSet<String>,
    admitted: bool,
}
impl Usage {
    fn include(&mut self, id: &str) -> Result<()> {
        if !valid_source(id) {
            return Err(Code::Failed);
        }
        self.requests_by_source.entry(id.to_owned()).or_default();
        Ok(())
    }
    fn charge(&mut self, id: &str) {
        self.admitted = true;
        self.statuses.clear();
        self.retry_after_secs = None;
        *self.requests_by_source.entry(id.into()).or_default() += 1;
    }
    fn finish(self, result: Result<Value>) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        let mut frame = match result {
            Ok(v) => json!({"ok":true,"result":v}),
            Err(code) => {
                let mut v = json!({"ok":false,"code":code,"error":code});
                if !self.statuses.is_empty() {
                    v["statuses"] = json!(self.statuses);
                }
                if code == Code::Limit {
                    if let Some(n) = self.retry_after_secs {
                        v["retry_after_secs"] = json!(n);
                    }
                }
                v
            }
        };
        let counts = |v: &mut Value| {
            v["requests"] = json!(self.requests_by_source.values().sum::<u64>());
            v["requests_by_source"] = json!(self.requests_by_source);
            v["one_shot_sources"] = json!(self.private);
        };
        counts(&mut frame);
        let mut bytes = Zeroizing::new(serde_json::to_vec(&frame)?);
        if bytes.len() > LIMIT {
            let mut failed = json!({"ok":false,"code":"too_large","error":"too_large"});
            counts(&mut failed);
            bytes = Zeroizing::new(serde_json::to_vec(&failed)?);
        }
        Ok(bytes)
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum Verb {
    #[serde(rename = "source.challenge")]
    Challenge {
        source_id: String,
        approval: ApprovalContextInput,
    },
    #[serde(rename = "source.connect")]
    Connect {
        source_id: String,
        approval: ApprovalContextInput,
        protected_receiver: String,
        blind_box: BlindBox,
    },
    #[serde(rename = "source.ensure")]
    Ensure { envelope: SourceEnvelope },
    #[serde(rename = "source.forget")]
    Forget {
        source_id: String,
        once: Option<String>,
    },
    #[serde(rename = "source.list")]
    List {
        envelope: SourceEnvelope,
        vault_id: String,
    },
    #[serde(rename = "source.item")]
    Item {
        envelope: SourceEnvelope,
        vault_id: String,
        item_id: String,
    },
    #[serde(rename = "source.status")]
    Status {
        envelope: SourceEnvelope,
        probe: bool,
    },
    #[serde(rename = "deliver.run")]
    Run(AgentRunDeliverRequest),
    #[serde(rename = "deliver.fetch")]
    Fetch(Box<AgentFetchDeliverRequest>),
    #[serde(rename = "totp")]
    Totp(AgentTotpRequest),
}

// A private use can span accounts. Never accept a path or a complete pipe name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Private<'a> {
    once: BTreeMap<String, String>,
    #[serde(borrow)]
    request: &'a serde_json::value::RawValue,
}

fn open(unlock: &StoreUnlock, env: &SourceEnvelope) -> Result<Zeroizing<Vec<u8>>> {
    let master = crate::load_existing_master_from_unlock(unlock).map_err(|_| Code::CannotOpen)?;
    custody::token(&master, env)
}
fn client(usage: &mut Usage, unlock: &StoreUnlock, env: &SourceEnvelope) -> Result<client::Client> {
    usage.include(env.source())?;
    client::Client::connect(usage, env, &open(unlock, env)?)
}

fn status(
    usage: &mut Usage,
    unlock: &StoreUnlock,
    env: &SourceEnvelope,
    probe: bool,
) -> Result<Value> {
    usage.include(env.source())?;
    let token = open(unlock, env)?;
    let mut versions = BTreeMap::new();
    let start = Instant::now();
    if probe {
        let mut client = client::Client::connect(usage, env, &token)?;
        match client.send(usage, Request::Version) {
            Ok(frame) => {
                let v: wire::Version = wire::parse(&frame)?;
                if !v.proof {
                    return Err(Code::Failed);
                }
                wire::validate_vaults(&v.vaults, Some(env.vaults()))?;
                versions.extend(v.vaults.into_iter().map(|v| (v.id, v.content_version)));
            }
            Err(Code::VaultGone) => (),
            Err(code) => return Err(code),
        }
    }
    let vaults: Vec<_> = env.vaults().iter().map(|id| {
        let version = versions.get(id);
        json!({"id":id,"content_version":version,"proof_age_secs":version.map(|_|start.elapsed().as_secs()),"held_values":0,"gone":probe && version.is_none()})
    }).collect();
    Ok(json!({"vaults":vaults,"last_code":null}))
}

fn dispatch(raw: &[u8], usage: &mut Usage, unlock: &StoreUnlock, separate: bool) -> Result<Value> {
    let private = serde_json::from_slice::<Private>(raw).ok();
    let raw = if let Some(p) = private {
        if p.once.is_empty()
            || p.once
                .iter()
                .any(|(k, v)| !valid_source(k) || !valid_source(v))
        {
            return Err(Code::Failed);
        }
        usage.once = p.once;
        p.request.get().as_bytes()
    } else {
        raw
    };
    #[derive(Deserialize)]
    struct Operation<'a> {
        r#type: &'a str,
    }
    let op: Operation = serde_json::from_slice(raw).map_err(|_| Code::Failed)?;
    if op.r#type == "deliver.inject" {
        return Err(Code::NotToFile);
    }
    if crate::op_helper_pin().is_none() {
        return Err(Code::HelperUnavailable);
    }
    let verb: Verb = serde_json::from_slice(raw).map_err(|_| Code::Failed)?;
    // A command gets normal stdout/stderr and a separate control writer; a launcher
    // never runs a command. No fallback to mixing those streams on stdout.
    if separate != matches!(verb, Verb::Run(_)) {
        return Err(Code::Failed);
    }
    if matches!(verb, Verb::Run(_)) && env::var_os("AVAULT_OP_LIFETIME").is_some() {
        return Err(Code::Failed);
    }
    if !usage.once.is_empty()
        && matches!(
            verb,
            Verb::Challenge { .. }
                | Verb::Connect { .. }
                | Verb::Ensure { .. }
                | Verb::Forget { .. }
        )
    {
        return Err(Code::Failed);
    }
    match verb {
        Verb::Challenge {
            source_id,
            approval,
        } => {
            usage.include(&source_id)?;
            custody::challenge(&source_id, &approval)
        }
        Verb::Connect {
            source_id,
            approval,
            protected_receiver,
            blind_box,
        } => {
            usage.include(&source_id)?;
            custody::connect(
                unlock,
                usage,
                &source_id,
                &approval,
                &protected_receiver,
                &blind_box,
            )
        }
        Verb::Ensure { envelope } => {
            usage.include(envelope.source())?;
            client::ensure(usage, &envelope, &open(unlock, &envelope)?)
        }
        Verb::Forget { source_id, once } => {
            usage.include(&source_id)?;
            client::end(&source_id, once.as_deref())
        }
        Verb::Status { envelope, probe } => status(usage, unlock, &envelope, probe),
        Verb::List { envelope, vault_id } => {
            require_bound(&envelope, &vault_id)?;
            let mut helper = client(usage, unlock, &envelope)?;
            let frame = helper.send(usage, Request::List { vault: &vault_id })?;
            let mut list: wire::List = wire::parse(&frame)?;
            if !list.proof {
                return Err(Code::Failed);
            }
            list.validate()?;
            Ok(
                json!({"entries":list.entries,"title":list.title,"content_version":list.content_version}),
            )
        }
        Verb::Item {
            envelope,
            vault_id,
            item_id,
        } => {
            require_bound(&envelope, &vault_id)?;
            if !valid_provider_id(&item_id) {
                return Err(Code::Failed);
            }
            let mut helper = client(usage, unlock, &envelope)?;
            let frame = helper.send(
                usage,
                Request::Item {
                    vault: &vault_id,
                    item: &item_id,
                    proven: None,
                },
            )?;
            let proof: wire::Evidence = wire::parse(&frame)?;
            let reply: wire::ItemReply = wire::parse(&frame)?;
            if !proof.proof
                || reply.item.id != item_id
                || reply.item.fields.iter().any(|f| !valid_field(&f.id))
            {
                return Err(Code::Failed);
            }
            if reply.item.fields.len() > 256 {
                return Err(Code::TooLarge);
            }
            Ok(json!({"fields":reply.item.fields}))
        }
        Verb::Run(req) => delivery::run(usage, unlock, req),
        Verb::Fetch(req) => delivery::fetch(usage, unlock, *req),
        Verb::Totp(req) => delivery::totp(usage, unlock, req),
    }
}

pub(crate) fn exchange(config: &CliConfig) -> anyhow::Result<u8> {
    os::terminate_on_fault();
    let separate = env::var_os("AVAULT_SOURCE_RESULT").is_some();
    let mut output = if separate {
        os::run_result().map_err(|_| anyhow::anyhow!("failed"))?
    } else {
        crate::unbuffered(io::stdout())?
    };
    let mut usage = Usage::default();
    let result = (|| {
        let mut input = crate::unbuffered(io::stdin()).map_err(|_| Code::Failed)?;
        let unlock = crate::read_store_unlock(config, &mut input).map_err(|_| Code::CannotOpen)?;
        let raw = crate::read_zeroizing_to_cap(input, LIMIT).map_err(|_| Code::TooLarge)?;
        dispatch(&raw, &mut usage, &unlock, separate)
    })();
    output.write_all(&usage.finish(result)?)?;
    Ok(0)
}
