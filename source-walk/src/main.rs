//! Disposable protocol exercise, never part of an avault release.
#![forbid(unsafe_code)]

use anyhow::{ensure, Context, Result};
use avault_core::{seal_blind_box, BlindBoxContext};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_os = "linux")]
mod linux;
mod witness;

fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}
fn stamp() -> String {
    let time = now();
    let s = time.as_secs();
    format!(
        "{:02}:{:02}:{:02}.{}Z",
        s / 3600 % 24,
        s / 60 % 60,
        s % 60,
        time.subsec_millis() / 100
    )
}

fn safe_arg(arg: &[u8]) -> bool {
    (1..=96).contains(&arg.len())
        && arg.iter().all(u8::is_ascii_graphic)
        && !arg.windows(4).any(|w| w.eq_ignore_ascii_case(b"ops_"))
        && !arg
            .windows(24)
            .any(|w| w.eq_ignore_ascii_case(b"OP_SERVICE_ACCOUNT_TOKEN"))
}

// The only ambient inputs allowed are the six proxy variables used by avault.
// No userinfo, query, path, opaque credentials or DNS name for the relay.
fn proxy(name: &str, value: &str) -> bool {
    if !value.is_empty() && !safe_arg(value.as_bytes()) {
        return false;
    }
    match name {
        "NO_PROXY" | "no_proxy" => value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".,:-_[]/".contains(&b)),
        "HTTPS_PROXY" | "https_proxy" | "HTTP_PROXY" | "http_proxy" => {
            let address = value
                .strip_prefix("http://")
                .unwrap_or(value)
                .trim_end_matches('/');
            value.is_empty()
                || address
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|a| a.port() != 0 && a.ip().is_loopback())
        }
        _ => false,
    }
}

// One allocation, never grown, moved into this function. No buffered stdin or String copy.
const MAX: usize = 8192;
fn connect_frame(public: &str, mut line: Zeroizing<Vec<u8>>, used: usize) -> Result<Value> {
    let token = line
        .get(..used)
        .and_then(|s| s.strip_suffix(b"\n"))
        .context("line")?;
    ensure!((1..=MAX).contains(&token.len()) && token.iter().all(u8::is_ascii_graphic));
    let mut id = [0; 16];
    let mut nonce = [0; 32];
    OsRng.try_fill_bytes(&mut id)?;
    OsRng.try_fill_bytes(&mut nonce)?;
    let source = hex::encode(id);
    let end = now().as_secs() + 240;
    let context = BlindBoxContext::external_source_connect(&source, &nonce, end)?;
    let sealed = seal_blind_box(public, token, &context);
    line.zeroize();
    Ok(
        json!({"type":"source.connect","source_id":source,"blind_box":sealed?,
        "approval":{"nonce":STANDARD.encode(nonce),"expires_at_unix":end}}),
    )
}

struct Reply {
    code: &'static str,
    requests: u64,
    data: Value,
}
impl Reply {
    fn ok(self) -> Result<Value> {
        ensure!(self.code == "ok");
        Ok(self.data)
    }
}

// Do not deserialize an OTP into an owned JSON string. It borrows the wiping frame,
// and only the validated length escapes. Never pass through diagnostics, even codes.
fn decode(bytes: &[u8], kind: &str) -> Result<Reply> {
    #[derive(Deserialize)]
    struct Header<'a> {
        ok: bool,
        code: Option<&'a str>,
        requests: Option<u64>,
        #[serde(borrow)]
        result: Option<&'a RawValue>,
    }
    #[derive(Deserialize)]
    struct Otp<'a> {
        code: &'a str,
    }
    let h: Header = serde_json::from_slice(bytes)?;
    let requests = if kind == "pubkey" {
        0
    } else {
        h.requests.context("meter")?
    };
    if !h.ok {
        let code = [
            "unreachable",
            "busy",
            "memory_limit",
            "token_refused",
            "revoked",
            "limit",
            "not_found",
            "vault_gone",
            "too_large",
            "too_many_vaults",
            "failed",
            "helper_unavailable",
            "cannot_open",
            "wrong_kind",
            "keychain_authorization_required",
            "delivery_failed",
        ]
        .into_iter()
        .find(|&s| Some(s) == h.code)
        .unwrap_or("unclassified");
        return Ok(Reply {
            code,
            requests,
            data: Value::Null,
        });
    }
    let raw = h.result.context("result")?.get();
    let data = if kind == "totp" {
        let otp: Otp = serde_json::from_str(raw)?;
        ensure!(matches!(otp.code.len(), 6 | 8) && otp.code.bytes().all(|c| c.is_ascii_digit()));
        json!({"length":otp.code.len()})
    } else {
        serde_json::from_str(raw)?
    };
    Ok(Reply {
        code: "ok",
        requests,
        data,
    })
}

fn number(v: &Value) -> Result<u64> {
    v.as_u64().context("number")
}
fn text(v: &Value) -> Result<&str> {
    v.as_str().context("string")
}
fn rows(v: &Value) -> Result<&[Value]> {
    v.as_array().map(Vec::as_slice).context("list")
}
fn unique(v: &Value, selector: impl Fn(&Value) -> bool) -> Result<&Value> {
    let mut found = rows(v)?.iter().filter(|v| selector(v));
    let first = found.next().context("not found")?;
    ensure!(found.next().is_none());
    Ok(first)
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    // Do not use Result as main's return type: its Debug output is not a safe log.
    match linux::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("{} walk stopped", stamp());
            std::process::ExitCode::FAILURE
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_line_and_purpose() {
        let kp = avault_core::generate_blind_box_keypair();
        let seal =
            |s: &[u8]| connect_frame(&kp.public_key_b64(), Zeroizing::new(s.to_vec()), s.len());
        for bad in [b"".as_slice(), b"\n", b"x", b"x\ny\n", b"x\r\n", b"x \n"] {
            assert!(seal(bad).is_err());
        }
        assert!(seal(&[vec![b'x'; MAX + 1], vec![b'\n']].concat()).is_err());
        let v = seal(b"x\n").unwrap();
        let a = &v["approval"];
        let ctx = BlindBoxContext::external_source_connect(
            text(&v["source_id"]).unwrap(),
            &STANDARD.decode(text(&a["nonce"]).unwrap()).unwrap(),
            number(&a["expires_at_unix"]).unwrap(),
        )
        .unwrap();
        let sealed = serde_json::from_value(v["blind_box"].clone()).unwrap();
        assert!(kp.open(&sealed, &ctx).is_ok());
        assert!(kp.open(&sealed, &BlindBoxContext::seal("other")).is_err());
    }
    #[test]
    fn proxy_only() {
        for key in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
            assert!(proxy(key, "http://127.0.0.1:8000"));
            assert!(!proxy(key, "http://user@127.0.0.1:8000"));
            assert!(!proxy(key, "http://192.0.2.1:8000"));
        }
        for key in ["NO_PROXY", "no_proxy"] {
            assert!(proxy(key, "127.0.0.1,::1"));
            assert!(!proxy(key, "ops_"));
        }
        assert!(!proxy("OP_SERVICE_ACCOUNT_TOKEN", ""));
        assert!(!proxy("OTHER", ""));
    }
    #[test]
    fn output_is_closed() {
        let fail = decode(
            br#"{"ok":false,"requests":3,"code":"unexpected","error":"text"}"#,
            "totp",
        )
        .unwrap();
        assert_eq!(fail.code, "unclassified");
        assert!(fail.data.is_null());
        let code = decode(
            br#"{"ok":true,"result":{"code":"000000"},"requests":1}"#,
            "totp",
        )
        .unwrap();
        assert_eq!(code.requests, 1);
        assert_eq!(code.ok().unwrap(), json!({"length":6}));
        assert!(!safe_arg(b"prefix-OPS_"));
        assert!(!safe_arg(b"OP_SERVICE_ACCOUNT_TOKEN="));
        assert!(!safe_arg(&[b'x'; 100]));
        assert!(safe_arg(b"field"));
        assert!(unique(&json!([1, 1]), |_| true).is_err());
        assert_eq!(rows(&json!([])).unwrap().len(), 0);
        assert!(stamp().ends_with('Z'));
    }
}
