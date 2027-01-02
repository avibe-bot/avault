//! One-shot client. No retained material, retry after admission or caller-supplied version.
use super::{
    records::{Records, MAX_REQUEST},
    wire::{self, Frame, Request},
    Code, Result, Usage,
};
use avault_core::external_source::SourceEnvelope;
use avault_store::windows_source::{self as os, Bootstrap, PipeError};
use rand::{rngs::OsRng, RngCore};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Write},
    sync::mpsc,
    time::Duration,
};
use zeroize::Zeroizing;

// The only synchronous Win32 reads/writes live in this one-shot child, never in the
// service. A timeout aborts the exchange. Closing the process cancels outstanding I/O;
// in particular no second worker may send or receive a record on a timed-out channel.
fn bounded<T: Send + 'static>(
    seconds: u64,
    op: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .spawn(move || {
            let _ = send.send(op());
        })
        .map_err(|_| Code::Failed)?;
    receive
        .recv_timeout(Duration::from_secs(seconds))
        .unwrap_or(Err(Code::Failed))
}

struct Pair(File, File);
impl Read for Pair {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.0.read(dst)
    }
}
impl Write for Pair {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        self.1.write(src)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.1.flush()
    }
}

pub(super) fn check_token(token: &[u8]) -> Result<&str> {
    if !(100..=8192).contains(&token.len())
        || !token.starts_with(b"ops_")
        || !token[4..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-_=/+".contains(b))
    {
        return Err(Code::TokenRefused);
    }
    std::str::from_utf8(token).map_err(|_| Code::TokenRefused)
}
fn pin() -> Result<&'static str> {
    crate::op_helper_pin().ok_or(Code::HelperUnavailable)
}

fn serialize(input: &impl Serialize) -> Result<Frame> {
    let mut body = Zeroizing::new(Vec::with_capacity(MAX_REQUEST));
    serde_json::to_writer(&mut *body, input).map_err(|_| Code::Failed)?;
    if body.len() > MAX_REQUEST {
        return Err(Code::TooLarge);
    }
    Ok(body)
}

#[derive(Serialize)]
struct Start<'a> {
    source: &'a str,
    token: &'a str,
    pin: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    vaults: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    once: Option<&'a str>,
}

const PROOF: u64 = 6;
const OPEN: u64 = 50;
const COMMIT: u64 = 6;

enum Link {
    Bootstrap,
    Ensure,
    Delivery,
}

struct Channel {
    io: Pair,
    records: Records,
}
impl Channel {
    fn prove(mut io: Pair, start: Start<'_>, link: Link) -> Result<Self> {
        // A successful owner-checked open can precede the winner's SDK open.
        // Its first random is the readiness signal on this very handle. Only
        // ensure waits through bootstrap; never send a proof twice or redial.
        let (bootstrap, hello_limit) = match link {
            Link::Bootstrap => (Some(serialize(&start)?), PROOF),
            Link::Ensure => (None, PROOF + OPEN + COMMIT),
            Link::Delivery => (None, PROOF),
        };
        let (mut io, salt) = bounded(hello_limit, move || {
            if let Some(body) = bootstrap {
                io.write_all(&(body.len() as u32).to_be_bytes())
                    .and_then(|()| io.write_all(&body))
                    .map_err(|_| Code::Failed)?;
            }
            let salt = Records::hello(&mut io)?;
            Ok((io, salt))
        })?;
        let token = Zeroizing::new(start.token.as_bytes().to_vec());
        let source = start.source.to_owned();
        let ids = start.vaults.unwrap_or_default().to_vec();
        let pin = pin()?;
        bounded(PROOF, move || {
            let records = Records::prove(&mut io, &salt, &token, &source, pin, &ids)?;
            Ok(Self { io, records })
        })
    }
    fn request(mut self, body: Frame, open: bool) -> Result<(Self, Frame)> {
        bounded(if open { OPEN } else { 30 }, move || {
            self.records.send(&mut self.io, &body)?;
            let answer = self.records.receive(&mut self.io, 1, 1_000_000)?;
            Ok((self, answer))
        })
    }
    fn commit(mut self) -> Result<()> {
        bounded(COMMIT, move || {
            self.records.send(&mut self.io, b"commit")?;
            if self.records.receive(&mut self.io, 5, 5)?.as_slice() != b"ready" {
                return Err(Code::Failed);
            }
            Ok(())
        })
    }
}

fn launch() -> Result<Bootstrap> {
    let pin = pin()?;
    os::launch(&crate::op_helper_file(pin), |file| {
        let mut hash = Sha256::new();
        io::copy(file, &mut hash).is_ok() && hex::encode(hash.finalize()) == pin
    })
    .map_err(|_| Code::HelperUnavailable)
}

// None is only the dedicated pre-SDK collision exit. The client must independently
// establish the winner's ownership and proof. Never replay open after dispatch.
pub(super) fn start<T>(
    usage: &mut Usage,
    source: &str,
    token: &[u8],
    vaults: Option<&[String]>,
    once: Option<&str>,
    accept: impl FnOnce(wire::Opened) -> Result<T>,
) -> Result<Option<(u32, T)>> {
    let plan = Start {
        source,
        token: check_token(token)?,
        pin: pin()?,
        vaults,
        once,
    };
    let child = launch()?;
    let io = Pair(
        child.output.try_clone().map_err(|_| Code::Failed)?,
        child.input.try_clone().map_err(|_| Code::Failed)?,
    );
    let channel = match Channel::prove(io, plan, Link::Bootstrap) {
        Err(_) if child.lost_claim() => return Ok(None),
        answer => answer?,
    };
    usage.charge(source);
    let (channel, frame) =
        channel.request(Zeroizing::new(br#"{"id":1,"op":"open"}"#.to_vec()), true)?;
    let frame = wire::checked(usage, source, 1, frame)?;
    let opened: wire::Opened = wire::parse(&frame)?;
    if !opened.proof || opened.protocol != 1 {
        return Err(Code::Failed);
    }
    wire::validate_vaults(&opened.vaults, vaults)?;
    let accepted = accept(opened)?;
    channel.commit()?;
    Ok(Some((child.commit(), accepted)))
}

pub(super) struct Client {
    source: String,
    id: u64,
    channel: Option<Channel>,
}
impl Client {
    fn prove(file: File, env: &SourceEnvelope, token: &[u8], link: Link) -> Result<Self> {
        let plan = Start {
            source: env.source(),
            token: check_token(token)?,
            pin: pin()?,
            vaults: Some(env.vaults()),
            once: None,
        };
        let io = Pair(file.try_clone().map_err(|_| Code::Failed)?, file);
        let channel = Channel::prove(io, plan, link)?;
        Ok(Self {
            source: env.source().into(),
            id: 0,
            channel: Some(channel),
        })
    }
    pub(super) fn connect(usage: &mut Usage, env: &SourceEnvelope, token: &[u8]) -> Result<Self> {
        let once = usage.once.get(env.source()).map(String::as_str);
        let file = os::connect(env.source(), once).map_err(|err| match err {
            PipeError::Untrusted => Code::PipeUntrusted,
            PipeError::Busy if !usage.admitted => Code::Busy,
            PipeError::Missing | PipeError::OwnDenied if !usage.admitted && once.is_none() => {
                Code::HelperUnavailable
            }
            _ => Code::Failed,
        })?;
        if once.is_some() {
            usage.private.insert(env.source().into());
        }
        let client = Self::prove(file, env, token, Link::Delivery)?;
        usage.admitted = true;
        Ok(client)
    }
    pub(super) fn send(&mut self, usage: &mut Usage, request: Request<'_>) -> Result<Frame> {
        self.id = self.id.checked_add(1).ok_or(Code::Failed)?;
        let body = serialize(&wire::Message {
            id: self.id,
            request,
        })?;
        let channel = self.channel.take().ok_or(Code::Failed)?;
        usage.charge(&self.source);
        let (channel, reply) = channel.request(body, false)?;
        let frame = wire::checked(usage, &self.source, self.id, reply)?;
        self.channel = Some(channel);
        Ok(frame)
    }
}

pub(super) fn ensure(usage: &mut Usage, env: &SourceEnvelope, token: &[u8]) -> Result<Value> {
    let id = env.source();
    let once = match os::connect(id, None) {
        Ok(file) => {
            Client::prove(file, env, token, Link::Ensure)?;
            return Ok(json!({"started":false}));
        }
        Err(PipeError::Untrusted) => return Err(Code::PipeUntrusted),
        Err(PipeError::Busy) => return Err(Code::Busy),
        Err(PipeError::Missing) => None,
        Err(PipeError::OwnDenied) => {
            let mut bytes = [0; 16];
            OsRng.try_fill_bytes(&mut bytes).map_err(|_| Code::Failed)?;
            usage.private.insert(id.into());
            Some(hex::encode(bytes))
        }
    };
    if let Some((pid, ())) = start(
        usage,
        id,
        token,
        Some(env.vaults()),
        once.as_deref(),
        |_| Ok(()),
    )? {
        return Ok(json!({"started":true,"pid":pid,"once":once}));
    }
    if once.is_some() {
        return Err(Code::Failed);
    }
    let winner = os::connect(id, None).map_err(|err| match err {
        PipeError::Untrusted => Code::PipeUntrusted,
        PipeError::Busy => Code::Busy,
        PipeError::Missing | PipeError::OwnDenied => Code::HelperUnavailable,
    })?;
    Client::prove(winner, env, token, Link::Ensure)?;
    Ok(json!({"started":false}))
}

pub(super) fn end(id: &str, once: Option<&str>) -> Result<Value> {
    match os::connect(id, once) {
        Ok(mut pipe) => bounded(5, move || pipe.write_all(b"END1").map_err(|_| Code::Failed))?,
        Err(PipeError::Missing) => (),
        Err(PipeError::Busy) => return Err(Code::Busy),
        Err(PipeError::OwnDenied) => return Err(Code::HelperUnavailable),
        Err(PipeError::Untrusted) => return Err(Code::PipeUntrusted),
    }
    Ok(json!({"forgotten":true}))
}
