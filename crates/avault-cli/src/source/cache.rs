//! A slot belongs to an exact authenticated capability, not a source id. No
//! grant or store lock participates in the per-slot single flight.
use super::{
    process::{Frame, Launcher, Stop},
    wire::{self, Client, Request},
    Code, Result, Usage,
};
use crate::{AgentClock, AgentMasterCache, Engine, B64};
use avault_core::{external_source::SourceEnvelope, Sealed};
use avault_store::{BootInstant, CacheKey, CacheKeyPool};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock},
    time::Duration,
};
use zeroize::Zeroizing;

const PROOF: Duration = Duration::from_secs(300);
const IDLE: Duration = Duration::from_secs(900);
pub(super) type Key = (String, String, String);
pub(super) type Bytes = Zeroizing<Vec<u8>>;

struct Held {
    key: CacheKey,
    sealed: Sealed,
    used: BootInstant,
}
impl Held {
    fn new(encoded: &str, now: BootInstant, slot: &Slot) -> Result<Self> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(encoded.len()));
        B64.decode_vec(encoded, &mut bytes)
            .map_err(|_| Code::Failed)?;
        if bytes.len() > 262144 {
            return Err(Code::TooLarge);
        }
        if bytes.is_empty() {
            return Err(Code::NotFound);
        }
        let key = slot
            .lock()?
            .keys
            .generate()
            .map_err(|_| Code::MemoryLimit)?;
        // A unique, never-persisted key per value. No user-provided AAD or fallback.
        let sealed = key
            .with_bytes(|k| avault_core::seal(k, "avault:source-cache:v1", &bytes))
            .map_err(|_| Code::Failed)?;
        Ok(Self {
            key,
            sealed,
            used: now,
        })
    }
    fn open(&self) -> Result<Bytes> {
        self.key
            .with_bytes(|k| {
                avault_core::open_strict_name(k, "avault:source-cache:v1", &self.sealed)
            })
            .map_err(|_| Code::Failed)
    }
}

// Only the waiters attached to this particular flight see its final
// account-wide failure. No negative cache and no duplicated HTTP charges.
struct Failure {
    code: Code,
    statuses: Vec<u16>,
    retry_after_secs: Option<u64>,
}

#[derive(Default)]
struct State {
    closed: bool,
    flight: Option<Arc<OnceLock<Option<Failure>>>>,
    client: Option<Client>,
    stop: Option<Stop>,
    proofs: HashMap<String, (Option<u64>, BootInstant)>,
    last: Option<Code>,
    keys: CacheKeyPool,
    held: HashMap<Key, Held>,
}
impl State {
    fn expire(&mut self, now: BootInstant) {
        self.held.retain(|_, v| now.duration_since(v.used) < IDLE);
        if self
            .client
            .as_ref()
            .is_some_and(|client| client.expired(now))
        {
            self.client = None;
        }
    }
    fn fresh(&self, vault: &str, now: BootInstant) -> Option<Option<u64>> {
        self.proofs
            .get(vault)
            .filter(|(_, at)| now.duration_since(*at) < PROOF)
            .map(|p| p.0)
    }
    fn observe(&mut self, vault: &str, version: Option<u64>, asked: BootInstant) {
        if self.proofs.get(vault).and_then(|p| p.0) != version || version.is_none() {
            self.held.retain(|k, _| k.0 != vault);
        }
        self.proofs.insert(vault.to_owned(), (version, asked));
    }
    fn status(&self, ids: &[String], now: BootInstant) -> Value {
        let vaults: Vec<_> = ids.iter().map(|id| {
            let proof = self.proofs.get(id);
            let version = proof.and_then(|p| p.0);
            let age = proof.filter(|p| p.0.is_some()).map(|p| now.duration_since(p.1).as_secs());
            let held = self.held.keys().filter(|k| &k.0 == id).count();
            let gone = proof.is_some() && version.is_none();
            json!({"id": id, "gone": gone, "content_version": version, "proof_age_secs": age, "held_values": held})
        }).collect();
        json!({"vaults":vaults,"last_code":self.last})
    }
}

pub(super) struct Slot {
    pub envelope: SourceEnvelope,
    state: Mutex<State>,
    ready: Condvar,
}
impl Slot {
    pub fn new(envelope: SourceEnvelope) -> Self {
        Self {
            envelope,
            state: Mutex::default(),
            ready: Condvar::new(),
        }
    }
    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        let state = self.state.lock().map_err(|_| Code::Failed)?;
        if state.closed {
            return Err(Code::Failed);
        }
        Ok(state)
    }
    #[cfg(test)]
    pub fn waiters(&self) -> usize {
        self.lock()
            .unwrap()
            .flight
            .as_ref()
            .map_or(0, |f| Arc::strong_count(f) - 1)
    }
    pub fn close(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        state.client = None;
        state.held.clear();
        if let Some(stop) = state.stop.take() {
            stop.close();
        }
        self.ready.notify_all();
    }
    pub fn attach(&self, client: Client) -> Result<()> {
        self.lock()?.client = Some(client);
        Ok(())
    }
    pub fn observe(&self, vault: &str, version: u64, asked: BootInstant) -> Result<()> {
        self.lock()?.observe(vault, Some(version), asked);
        Ok(())
    }
    pub fn observe_all(&self, vaults: &[wire::VaultInfo], asked: BootInstant) -> Result<()> {
        let mut s = self.lock()?;
        for id in self.envelope.vaults() {
            let version = vaults
                .iter()
                .find(|v| &v.id == id)
                .map(|v| v.content_version);
            s.observe(id, version, asked);
        }
        Ok(())
    }
    pub fn check_fresh(&self, cache: &Cache, vault: &str, version: u64) -> Result<()> {
        let s = self.lock()?;
        if s.fresh(vault, (cache.clock)()) != Some(Some(version)) {
            return Err(Code::Unreachable);
        }
        Ok(())
    }
    pub fn status(&self, cache: &Cache) -> Result<Value> {
        let mut state = self.lock()?;
        let now = (cache.clock)();
        state.expire(now);
        Ok(state.status(self.envelope.vaults(), now))
    }
}

#[derive(Default)]
pub(super) struct Registry {
    pub closed: bool,
    pub epoch: u64,
    pub slots: HashMap<String, Arc<Slot>>,
    pub connecting: HashMap<String, Stop>,
    pub spent: HashMap<Vec<u8>, BootInstant>,
}
impl Registry {
    pub fn forget(&mut self, id: &str) {
        self.epoch += 1;
        if let Some(slot) = self.slots.remove(id) {
            slot.close();
        }
        if let Some(stop) = self.connecting.remove(id) {
            stop.close();
        }
    }
}

pub(crate) struct Cache {
    pub(super) launcher: Launcher,
    pub(super) clock: AgentClock,
    registry: Mutex<Registry>,
    places: Arc<crate::AgentAdmission>,
}
impl Default for Cache {
    fn default() -> Self {
        Self {
            launcher: Launcher::default(),
            clock: Box::new(BootInstant::now),
            registry: Mutex::default(),
            places: crate::AgentAdmission::new(16),
        }
    }
}
impl Cache {
    pub(super) fn admit(&self, usage: &Usage) -> Result<crate::AgentPermit> {
        usage.check_peer()?;
        self.places.try_admit().ok_or(Code::Busy)
    }
    pub fn set_runtime(&mut self, dir: &std::path::Path) {
        self.launcher.runtime = dir.to_path_buf();
    }
    pub fn purge(&self) {
        let Ok(mut r) = self.registry.try_lock() else {
            return;
        };
        r.spent.retain(|_, expiry| *expiry > (self.clock)());
        for slot in r.slots.values() {
            if let Ok(mut s) = slot.state.try_lock() {
                s.expire((self.clock)());
            }
        }
    }
    pub fn close(&self) {
        let mut r = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        r.closed = true;
        for (_, slot) in r.slots.drain() {
            slot.close();
        }
        for (_, stop) in r.connecting.drain() {
            stop.close();
        }
    }
    pub(super) fn registry(&self) -> Result<MutexGuard<'_, Registry>> {
        let r = self.registry.lock().map_err(|_| Code::Failed)?;
        if r.closed {
            return Err(Code::Failed);
        }
        Ok(r)
    }
    pub(super) fn slot(
        &self,
        master: &AgentMasterCache,
        env: &SourceEnvelope,
    ) -> Result<Arc<Slot>> {
        self.launcher.check()?;
        let epoch = {
            let r = self.registry()?;
            if let Some(slot) = r.slots.get(env.source()) {
                if slot.envelope != *env {
                    return Err(Code::CannotOpen);
                }
                return Ok(slot.clone());
            }
            r.epoch
        };
        // Authenticate before publishing even a metadata-only slot. Never hold
        // this lock over a store load, or resurrect a slot across forget.
        drop(token(master, env)?);
        let mut r = self.registry()?;
        if r.epoch != epoch || r.connecting.contains_key(env.source()) {
            return Err(Code::Failed);
        }
        let slot = r
            .slots
            .entry(env.source().into())
            .or_insert_with(|| Arc::new(Slot::new(env.clone())));
        if slot.envelope != *env {
            return Err(Code::CannotOpen);
        }
        Ok(slot.clone())
    }
}
fn token(master: &AgentMasterCache, env: &SourceEnvelope) -> Result<Bytes> {
    env.open(master.get().map_err(Code::store)?.as_bytes())
        .map_err(|_| Code::CannotOpen)
}

// Exactly one worker owns the pipe, never the cache mutex, during network
// operations. Warm hits and status(false) do not queue behind a blocked read.
pub(super) struct Flight<'a> {
    cache: &'a Cache,
    master: &'a AgentMasterCache,
    slot: &'a Slot,
    client: Option<Client>,
    failure: Option<Failure>,
}
impl Drop for Flight<'_> {
    fn drop(&mut self) {
        let mut s = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(done) = s.flight.take() {
            let _ = done.set(self.failure.take());
        }
        s.stop = None;
        if !s.closed {
            s.client = self.client.take();
        }
        s.expire((self.cache.clock)());
        self.slot.ready.notify_all();
    }
}
impl<'a> Flight<'a> {
    pub fn begin(
        cache: &'a Cache,
        master: &'a AgentMasterCache,
        slot: &'a Slot,
        usage: &mut Usage,
    ) -> Result<Self> {
        let mut s = slot.lock()?;
        while let Some(done) = s.flight.clone() {
            // A later arrival can own the slot before we wake. Keep the
            // original completion even then; never infer it from last_code.
            while done.get().is_none() && !s.closed {
                usage.check_peer()?;
                (s, _) = slot
                    .ready
                    .wait_timeout(s, Duration::from_millis(200))
                    .map_err(|_| Code::Failed)?;
            }
            if s.closed {
                return Err(Code::Failed);
            }
            if let Some(Some(failed)) = done.get() {
                usage.statuses.clone_from(&failed.statuses);
                usage.retry_after_secs = failed.retry_after_secs;
                return Err(failed.code);
            }
        }
        usage.check_peer()?;
        s.expire((cache.clock)());
        s.flight = Some(Arc::default());
        let client = s.client.take();
        s.stop = client.as_ref().map(|c| c.process.stop.clone());
        Ok(Self {
            cache,
            master,
            slot,
            client,
            failure: None,
        })
    }
    // A new client's open proves the entire set already. A subsequent
    // version would spend a second request for the same evidence.
    fn ensure_open(&mut self, usage: &mut Usage) -> Result<bool> {
        let now = (self.cache.clock)();
        if self.client.as_ref().is_some_and(|c| !c.expired(now)) {
            return Ok(false);
        }
        self.client = None;
        self.failure = None;
        usage.check_peer()?;
        let env = &self.slot.envelope;
        let token = token(self.master, env)?;
        let started = (self.cache.clock)();
        let process = match self.cache.launcher.launch() {
            Ok(process) => process,
            Err(code) => {
                self.failure = Some(Failure {
                    code,
                    statuses: Vec::new(),
                    retry_after_secs: None,
                });
                return Err(code);
            }
        };
        let mut client = Client::new(process, env.source(), started);
        self.slot.lock()?.stop = Some(client.process.stop.clone());
        usage.check_peer()?;
        let asked = (self.cache.clock)();
        client.used = asked;
        let reply = client.open(usage, &token, Some(env.vaults())).map_err(|e| {
            if e == Code::TokenRefused {
                Code::Revoked
            } else {
                e
            }
        });
        drop(token);
        let opened = self.record(reply, None, asked, usage)?;
        self.slot.observe_all(&opened.vaults, asked)?;
        self.client = Some(client);
        self.check_age(asked)?;
        Ok(true)
    }
    fn check_age(&self, asked: BootInstant) -> Result<()> {
        if (self.cache.clock)().duration_since(asked) >= PROOF {
            return Err(Code::Unreachable);
        }
        Ok(())
    }
    fn record<T>(
        &mut self,
        result: Result<T>,
        named: Option<&str>,
        asked: BootInstant,
        usage: &Usage,
    ) -> Result<T> {
        let mut s = self.slot.lock()?;
        s.last = result.as_ref().err().copied();
        self.failure = s
            .last
            .filter(|e| {
                e.fatal()
                    || matches!(
                        e,
                        Code::Unreachable
                            | Code::Deadline
                            | Code::Limit
                            | Code::PipeEnded
                            | Code::Truncated
                    )
                    || (*e == Code::VaultGone && named.is_none())
            })
            .map(|code| Failure {
                code,
                statuses: usage.statuses.clone(),
                retry_after_secs: usage.retry_after_secs,
            });
        if let Err(e) = result {
            if e == Code::VaultGone {
                if let Some(vault) = named {
                    s.observe(vault, None, asked);
                } else {
                    // Only a named operation can report loss of just one vault.
                    for id in self.slot.envelope.vaults() {
                        s.observe(id, None, asked);
                    }
                    self.client = None;
                }
            } else if e.fatal() {
                s.held.clear();
                s.proofs.clear();
                self.client = None;
            } else if matches!(
                e,
                Code::Failed
                    | Code::Unreachable
                    | Code::Deadline
                    | Code::PipeEnded
                    | Code::Truncated
            ) {
                self.client = None;
            }
        }
        result
    }
    fn send(
        &mut self,
        usage: &mut Usage,
        request: Request<'_>,
        asked: BootInstant,
    ) -> Result<Frame> {
        // Disconnection is not a provider result. In particular keep a
        // successful open when the caller disappeared during that exchange.
        usage.check_peer()?;
        let named = request.vault();
        let client = self.client.as_mut().ok_or(Code::Failed)?;
        if client.expired(asked) {
            self.client = None;
            return Err(Code::Unreachable);
        }
        client.used = asked;
        let result = client.send(usage, request);
        self.record(result, named, asked, usage)
    }
    pub fn list(&mut self, usage: &mut Usage, vault: &str) -> Result<(Frame, BootInstant)> {
        usage.with_restart(|usage| {
            self.ensure_open(usage)?;
            let asked = (self.cache.clock)();
            let frame = self.send(usage, Request::List { vault }, asked)?;
            Ok((frame, asked))
        })
    }
    pub fn version(&mut self, usage: &mut Usage) -> Result<()> {
        usage.with_restart(|usage| self.version_once(usage))
    }
    fn version_once(&mut self, usage: &mut Usage) -> Result<()> {
        if self.ensure_open(usage)? {
            return Ok(());
        }
        let asked = (self.cache.clock)();
        let frame = self.send(usage, Request::Version, asked)?;
        let v: wire::Version = wire::parse(&frame)?;
        if !v.proof {
            return Err(Code::Failed);
        }
        let valid = wire::validate_vaults(&v.vaults, Some(self.slot.envelope.vaults()));
        self.record(valid, None, asked, usage)?;
        self.slot.observe_all(&v.vaults, asked)?;
        self.check_age(asked)
    }
    // An echoed version never moves a proof's clock. Discard a mismatched
    // non-proof and its payload, prove once, then read again under that proof.
    pub fn with_proof<'b>(
        &mut self,
        usage: &mut Usage,
        vault: &str,
        request: impl Fn(Option<u64>) -> Request<'b>,
    ) -> Result<(Frame, u64)> {
        usage.with_restart(|usage| self.proven_request(usage, vault, &request))
    }
    fn proven_request<'b>(
        &mut self,
        usage: &mut Usage,
        vault: &str,
        request: impl Fn(Option<u64>) -> Request<'b>,
    ) -> Result<(Frame, u64)> {
        for attempt in 0..2 {
            self.refresh(usage, [vault])?;
            self.ensure_open(usage)?;
            let asked = (self.cache.clock)();
            let proven = self
                .slot
                .lock()?
                .fresh(vault, asked)
                .ok_or(Code::Unreachable)?
                .ok_or(Code::VaultGone)?;
            let wall = crate::current_unix_secs().map_err(|_| Code::Failed)?;
            let frame = self.send(usage, request(Some(proven)), asked)?;
            let evidence: wire::Evidence = wire::parse(&frame)?;
            if evidence.proof {
                self.slot.observe(vault, evidence.content_version, asked)?;
            } else if evidence.content_version != proven {
                drop(frame);
                let mut s = self.slot.lock()?;
                s.held.retain(|k, _| k.0 != vault);
                s.proofs.remove(vault);
                drop(s);
                if attempt != 0 {
                    return Err(Code::Failed);
                }
                self.version(usage)?;
                continue;
            }
            match self
                .slot
                .check_fresh(self.cache, vault, evidence.content_version)
            {
                Ok(()) => return Ok((frame, wall)),
                Err(Code::Unreachable) if attempt == 0 => {
                    // The proof expired during the read. Discard even an
                    // unchanged echo and ask afresh before reading again.
                    drop(frame);
                    self.version(usage)?;
                }
                Err(e) => return Err(e),
            }
        }
        Err(Code::Failed)
    }
    pub fn refresh<'b>(
        &mut self,
        usage: &mut Usage,
        vaults: impl IntoIterator<Item = &'b str>,
    ) -> Result<()> {
        let ids: Vec<_> = vaults.into_iter().collect();
        let stale = {
            let s = self.slot.lock()?;
            let now = (self.cache.clock)();
            ids.iter().any(|v| s.fresh(v, now).is_none())
        };
        if stale {
            let start = (self.cache.clock)();
            if let Err(e) = self.version(usage) {
                // Go also reports its own deadline as unreachable. Do not
                // retry once even its shortest (HTTP) deadline could have
                // passed. Rust pipe deadlines are always terminal.
                if e != Code::Unreachable
                    || (self.cache.clock)().duration_since(start) >= Duration::from_secs(20)
                {
                    return Err(e);
                }
                self.version(usage)?;
            }
        }
        let s = self.slot.lock()?;
        if ids
            .iter()
            .any(|v| s.fresh(v, (self.cache.clock)()) == Some(None))
        {
            return Err(Code::VaultGone);
        }
        Ok(())
    }
    fn fill(&mut self, usage: &mut Usage, keys: &[Key]) -> Result<()> {
        self.refresh(usage, keys.iter().map(|k| k.0.as_str()))?;
        // A read can itself prove a changed vault. Recompute the missing set
        // after every reply, including earlier items in this very delivery.
        for _ in 0..keys.len() * 2 {
            let missing = {
                let mut s = self.slot.lock()?;
                s.expire((self.cache.clock)());
                let mut groups = BTreeMap::<(&str, &str), Vec<&str>>::new();
                for key in keys.iter().filter(|k| !s.held.contains_key(*k)) {
                    groups.entry((&key.0, &key.1)).or_default().push(&key.2);
                }
                groups.into_iter().next()
            };
            let Some(((vault, item), mut fields)) = missing else {
                return Ok(());
            };
            fields.truncate(128);
            let (frame, _) = self.with_proof(usage, vault, |proven| Request::Read {
                vault,
                item,
                fields: &fields,
                proven,
            })?;
            let reply: wire::Read = wire::parse(&frame)?;
            if reply.values.len() != fields.len() {
                return Err(Code::Failed);
            }
            let mut values = Vec::new();
            for (value, field) in reply.values.iter().zip(fields) {
                value.check(field, false)?;
                let held = Held::new(
                    value.value.ok_or(Code::Failed)?,
                    (self.cache.clock)(),
                    self.slot,
                )?;
                values.push(((vault.to_owned(), item.to_owned(), field.to_owned()), held));
            }
            let mut s = self.slot.lock()?;
            if s.fresh(vault, (self.cache.clock)()) != Some(Some(reply.content_version)) {
                return Err(Code::Unreachable);
            }
            s.held.extend(values);
        }
        Ok(()) // final snapshot still requires the complete set under one proof
    }
}

// A prepared account holds references, never open values. The other
// accounts may still need network I/O before any field is materialized.
pub(crate) struct Batch {
    slot: Arc<Slot>,
    versions: HashMap<String, u64>,
    keys: std::collections::HashSet<Key>,
}
impl Batch {
    pub fn get(&self, vault: &str, item: &str, field: &str) -> Result<Bytes> {
        let key = (vault.to_owned(), item.to_owned(), field.to_owned());
        if !self.keys.contains(&key) {
            return Err(Code::Failed);
        }
        let s = self.slot.lock()?;
        if s.proofs.get(vault).and_then(|p| p.0) != self.versions.get(vault).copied() {
            return Err(Code::Unreachable);
        }
        s.held.get(&key).ok_or(Code::Unreachable)?.open()
    }

    // A slow later account can outlive an earlier proof. Take one more
    // pass over the original slots (never recreate one across forget),
    // before opening any local material. Handover itself cannot retry.
    pub fn prepare_all(
        cache: &Cache,
        master: &AgentMasterCache,
        usage: &mut Usage,
        batches: &mut BTreeMap<String, Self>,
    ) -> Result<()> {
        if Self::fresh_all(cache, batches)? {
            return Ok(());
        }
        let _permit = cache.admit(usage)?;
        for batch in batches.values_mut() {
            let keys = batch.keys.iter().cloned().collect::<Vec<_>>();
            *batch = cache.fill_slot(master, usage, &batch.slot, &keys)?;
        }
        Self::check_all(cache, batches)
    }

    pub fn check_all(cache: &Cache, batches: &BTreeMap<String, Self>) -> Result<()> {
        Self::fresh_all(cache, batches)?
            .then_some(())
            .ok_or(Code::Unreachable)
    }

    // Acquire in source-id order only, and read the clock once *after* the
    // last lock. No store, grant, network, or registry lock is held here.
    fn fresh_all(cache: &Cache, batches: &BTreeMap<String, Self>) -> Result<bool> {
        let states = batches
            .values()
            .map(|b| b.slot.lock())
            .collect::<Result<Vec<_>>>()?;
        let now = (cache.clock)();
        let mut fresh = true;
        for (batch, s) in batches.values().zip(states.iter()) {
            for (id, v) in &batch.versions {
                // Never treat concurrent invalidation or revocation as
                // simple expiry: only an unchanged proof can be refreshed.
                if s.proofs.get(id).and_then(|p| p.0) != Some(*v) {
                    return Err(Code::Unreachable);
                }
                fresh &= s.fresh(id, now).is_some();
            }
        }
        Ok(fresh)
    }
}
impl Cache {
    fn snapshot(&self, slot: &Arc<Slot>, keys: &[Key]) -> Result<Option<Batch>> {
        let mut s = slot.lock()?;
        let now = (self.clock)();
        s.expire(now);
        let mut versions = HashMap::new();
        for key in keys {
            let Some(Some(version)) = s.fresh(&key.0, now) else {
                return Ok(None);
            };
            if !s.held.contains_key(key) {
                return Ok(None);
            }
            versions.insert(key.0.clone(), version);
        }
        for k in keys {
            s.held.get_mut(k).ok_or(Code::Failed)?.used = now;
        }
        if let Some(client) = s.client.as_mut() {
            client.used = now;
        }
        Ok(Some(Batch {
            slot: slot.clone(),
            versions,
            keys: keys.iter().cloned().collect(),
        }))
    }
    pub(crate) fn batch(
        &self,
        master: &AgentMasterCache,
        usage: &mut Usage,
        env: &SourceEnvelope,
        keys: &[Key],
    ) -> Result<Batch> {
        let slot = self.slot(master, env)?;
        // A value held under a live proof asks nobody and needs no place.
        if let Some(hit) = self.snapshot(&slot, keys)? {
            return Ok(hit);
        }
        let _permit = self.admit(usage)?;
        self.fill_slot(master, usage, &slot, keys)
    }

    fn fill_slot(
        &self,
        master: &AgentMasterCache,
        usage: &mut Usage,
        slot: &Arc<Slot>,
        keys: &[Key],
    ) -> Result<Batch> {
        if let Some(hit) = self.snapshot(slot, keys)? {
            return Ok(hit);
        }
        let mut flight = Flight::begin(self, master, slot, usage)?;
        flight.fill(usage, keys)?;
        self.snapshot(slot, keys)?.ok_or(Code::Unreachable)
    }
}
