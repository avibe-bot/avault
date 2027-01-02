//! A slot belongs to an exact authenticated capability, not a source id. No
//! grant or store lock participates in the per-slot single flight.
use super::{
    process::{Frame, Launcher, Stop},
    wire::{self, Client, Request},
    Code, Result, Usage,
};
use crate::{AgentClock, AgentMasterCache, Engine, MasterKey, B64};
use avault_core::{external_source::SourceEnvelope, Sealed};
use avault_store::BootInstant;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Condvar, Mutex, MutexGuard},
    time::Duration,
};
use zeroize::Zeroizing;

const PROOF: Duration = Duration::from_secs(300);
const IDLE: Duration = Duration::from_secs(900);
pub(super) type Key = (String, String);
pub(super) type Bytes = Zeroizing<Vec<u8>>;

struct Held {
    key: MasterKey,
    sealed: Sealed,
    used: BootInstant,
}
impl Held {
    fn new(encoded: &str, now: BootInstant) -> Result<Self> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(encoded.len()));
        B64.decode_vec(encoded, &mut bytes)
            .map_err(|_| Code::Failed)?;
        if bytes.len() > 262144 {
            return Err(Code::TooLarge);
        }
        if bytes.is_empty() {
            return Err(Code::NotFound);
        }
        let key = MasterKey::new_cache_key().map_err(|_| Code::Failed)?;
        // A unique, never-persisted key per value. No user-provided AAD or fallback.
        let sealed = avault_core::seal(key.as_bytes(), "avault:source-cache:v1", &bytes)
            .map_err(|_| Code::Failed)?;
        Ok(Self {
            key,
            sealed,
            used: now,
        })
    }
    fn open(&self) -> Result<Bytes> {
        avault_core::open_strict_name(self.key.as_bytes(), "avault:source-cache:v1", &self.sealed)
            .map_err(|_| Code::Failed)
    }
}

#[derive(Default)]
struct State {
    closed: bool,
    busy: bool,
    client: Option<Client>,
    stop: Option<Stop>,
    proof: Option<(u64, BootInstant)>,
    last: Option<Code>,
    held: HashMap<Key, Held>,
}
impl State {
    fn expire(&mut self, now: BootInstant) {
        self.held.retain(|_, v| now.duration_since(v.used) < IDLE);
        if self.held.is_empty() {
            self.client = None;
        }
    }
    fn fresh(&self, now: BootInstant) -> bool {
        self.proof
            .is_some_and(|(_, at)| now.duration_since(at) < PROOF)
    }
    fn observe(&mut self, version: u64, asked: BootInstant) {
        if self.proof.map(|p| p.0) != Some(version) {
            self.held.clear();
        }
        self.proof = Some((version, asked));
    }
    fn status(&self, now: BootInstant) -> Value {
        json!({"content_version":self.proof.map(|p|p.0),"proof_age_secs":self.proof.map(|p|now.duration_since(p.1).as_secs()),"held_values":self.held.len(),"last_code":self.last})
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
    pub fn observe(&self, version: u64, asked: BootInstant) -> Result<()> {
        self.lock()?.observe(version, asked);
        Ok(())
    }
    pub fn check_fresh(&self, cache: &Cache, version: u64) -> Result<()> {
        let s = self.lock()?;
        if !s.fresh((cache.clock)()) || s.proof.map(|p| p.0) != Some(version) {
            return Err(Code::Unreachable);
        }
        Ok(())
    }
    pub fn status(&self, cache: &Cache) -> Result<Value> {
        let mut state = self.lock()?;
        let now = (cache.clock)();
        state.expire(now);
        Ok(state.status(now))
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
}
impl Default for Cache {
    fn default() -> Self {
        Self {
            launcher: Launcher::default(),
            clock: Box::new(BootInstant::now),
            registry: Mutex::default(),
        }
    }
}
impl Cache {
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
}
impl Drop for Flight<'_> {
    fn drop(&mut self) {
        let mut s = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
        s.busy = false;
        s.stop = None;
        s.expire((self.cache.clock)());
        if !s.closed && !s.held.is_empty() {
            s.client = self.client.take();
        }
        self.slot.ready.notify_all();
    }
}
impl<'a> Flight<'a> {
    pub fn begin(cache: &'a Cache, master: &'a AgentMasterCache, slot: &'a Slot) -> Result<Self> {
        let mut s = slot
            .ready
            .wait_while(slot.lock()?, |s| s.busy && !s.closed)
            .map_err(|_| Code::Failed)?;
        if s.closed {
            return Err(Code::Failed);
        }
        s.expire((cache.clock)());
        s.busy = true;
        let client = s.client.take();
        s.stop = client.as_ref().map(|c| c.process.stop.clone());
        Ok(Self {
            cache,
            master,
            slot,
            client,
        })
    }
    fn ensure_open(&mut self, usage: &mut Usage) -> Result<()> {
        if self.client.is_some() {
            return Ok(());
        }
        let env = &self.slot.envelope;
        let token = token(self.master, env)?;
        let mut client = Client::new(self.cache.launcher.launch()?);
        self.slot.lock()?.stop = Some(client.process.stop.clone());
        let opened = client.open(usage, &token, Some(env.vault())).map_err(|e| {
            if e == Code::TokenRefused {
                Code::Revoked
            } else {
                e
            }
        })?;
        // Only invalidate here. A replacement client's open must not make a
        // failed version retry into a fresh proof for the next delivery.
        let mut s = self.slot.lock()?;
        if s.proof.is_some_and(|p| p.0 != opened.vault.content_version) {
            s.held.clear();
        }
        drop(s);
        self.client = Some(client);
        Ok(())
    }
    pub fn request(
        &mut self,
        usage: &mut Usage,
        request: Request<'_>,
    ) -> Result<(Frame, BootInstant, u64)> {
        let result = self.ensure_open(usage).and_then(|()| {
            let asked = (self.cache.clock)();
            let wall = crate::current_unix_secs().map_err(|_| Code::Failed)?;
            let frame = self
                .client
                .as_mut()
                .ok_or(Code::Failed)?
                .send(usage, request)?;
            Ok((frame, asked, wall))
        });
        let mut s = self.slot.lock()?;
        s.last = result.as_ref().err().copied();
        if let Err(e) = result {
            if e.fatal() {
                s.held.clear();
                s.proof = None;
            }
            if e.fatal() || matches!(e, Code::Failed | Code::Unreachable) {
                self.client = None;
            }
        }
        result
    }
    pub fn version(&mut self, usage: &mut Usage) -> Result<()> {
        let (frame, asked, _) = self.request(usage, Request::Version)?;
        let v: wire::Version = wire::parse(&frame)?;
        self.slot.observe(v.content_version, asked)?;
        if !self.slot.lock()?.fresh((self.cache.clock)()) {
            return Err(Code::Unreachable);
        }
        Ok(())
    }
    pub fn refresh(&mut self, usage: &mut Usage) -> Result<()> {
        let stale = {
            let s = self.slot.lock()?;
            s.proof.is_some() && !s.fresh((self.cache.clock)())
        };
        if stale {
            if let Err(e) = self.version(usage) {
                if e.fatal() {
                    return Err(e);
                }
                self.version(usage)?;
            }
        }
        Ok(())
    }
    fn fill(&mut self, usage: &mut Usage, keys: &[Key]) -> Result<()> {
        self.refresh(usage)?;
        // A read can itself prove a changed vault. Recompute the missing set
        // after every reply, including earlier items in this very delivery.
        for _ in 0..keys.len() * 2 {
            let missing = {
                let mut s = self.slot.lock()?;
                s.expire((self.cache.clock)());
                let mut groups = BTreeMap::<&str, Vec<&str>>::new();
                for key in keys.iter().filter(|k| !s.held.contains_key(*k)) {
                    groups.entry(&key.0).or_default().push(&key.1);
                }
                groups.into_iter().next()
            };
            let Some((item, mut fields)) = missing else {
                return Ok(());
            };
            fields.truncate(128);
            let (frame, asked, _) = self.request(
                usage,
                Request::Read {
                    item,
                    fields: &fields,
                },
            )?;
            let reply: wire::Read = wire::parse(&frame)?;
            self.slot.observe(reply.content_version, asked)?;
            if reply.values.len() != fields.len() {
                return Err(Code::Failed);
            }
            let mut values = Vec::new();
            for (value, field) in reply.values.iter().zip(fields) {
                value.check(field, false)?;
                let held = Held::new(value.value.ok_or(Code::Failed)?, (self.cache.clock)())?;
                values.push(((item.to_owned(), field.to_owned()), held));
            }
            let mut s = self.slot.lock()?;
            if !s.fresh((self.cache.clock)()) {
                return Err(Code::Unreachable);
            }
            s.held.extend(values);
        }
        Ok(()) // final snapshot still requires the complete set under one proof
    }
}

pub(crate) struct Batch {
    slot: Arc<Slot>,
    version: u64,
    values: HashMap<Key, Bytes>,
}
impl Batch {
    pub fn get(&self, item: &str, field: &str) -> Result<Bytes> {
        self.values
            .get(&(item.to_owned(), field.to_owned()))
            .cloned()
            .ok_or(Code::Failed)
    }
    pub fn check(&self, cache: &Cache) -> Result<()> {
        self.slot.check_fresh(cache, self.version)
    }
}
impl Cache {
    fn snapshot(&self, slot: &Arc<Slot>, keys: &[Key]) -> Result<Option<Batch>> {
        let mut s = slot.lock()?;
        let now = (self.clock)();
        s.expire(now);
        if !s.fresh(now) || !keys.iter().all(|k| s.held.contains_key(k)) {
            return Ok(None);
        }
        let version = s.proof.ok_or(Code::Failed)?.0;
        let mut values = HashMap::new();
        for k in keys {
            values.insert(k.clone(), s.held[k].open()?);
        }
        let now = (self.clock)();
        if !s.fresh(now) {
            return Err(Code::Unreachable);
        }
        for k in keys {
            s.held.get_mut(k).ok_or(Code::Failed)?.used = now;
        }
        Ok(Some(Batch {
            slot: slot.clone(),
            version,
            values,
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
        if let Some(hit) = self.snapshot(&slot, keys)? {
            return Ok(hit);
        }
        let mut flight = Flight::begin(self, master, &slot)?;
        flight.fill(usage, keys)?;
        self.snapshot(&slot, keys)?.ok_or(Code::Unreachable)
    }
}
