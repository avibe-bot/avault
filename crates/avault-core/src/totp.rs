//! RFC 6238 TOTP / RFC 4226 HOTP computation over Base32 secrets or `otpauth://totp/...` URIs.
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero network or filesystem I/O, pinned RustCrypto
//! primitives (`hmac`, `sha1`, `sha2`), and deterministic zeroization of all secret material
//! and intermediate MAC buffers. Error messages and `Debug` output never include raw secret
//! bytes or URIs.

use anyhow::{anyhow, bail};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Default TOTP period in seconds (RFC 6238 §4.1).
pub const DEFAULT_TOTP_PERIOD_SECS: u64 = 30;
/// Default number of decimal OTP digits.
pub const DEFAULT_TOTP_DIGITS: u8 = 6;
/// Maximum allowed TOTP period (5 minutes) to avoid overflow or nonsensical windows.
pub const MAX_TOTP_PERIOD_SECS: u64 = 300;
/// Maximum decoded TOTP secret length in bytes (4096 bits is well above any RFC 6238 key).
pub const MAX_TOTP_SECRET_BYTES: usize = 512;
/// Maximum raw input string length (URI or Base32).
pub const MAX_TOTP_INPUT_BYTES: usize = 4096;

/// Supported RFC 6238 HMAC hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Ok(Self::Sha1),
            "SHA256" | "SHA-256" => Ok(Self::Sha256),
            "SHA512" | "SHA-512" => Ok(Self::Sha512),
            _ => bail!("unsupported TOTP algorithm"),
        }
    }
}

/// Parsed TOTP parameters with zeroized secret bytes.
///
/// `Debug` is intentionally redacted so secret bytes can never appear in logs or errors.
pub struct TotpSpec {
    secret: Zeroizing<Vec<u8>>,
    algorithm: TotpAlgorithm,
    digits: u8,
    period: u64,
}

impl fmt::Debug for TotpSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpSpec")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("secret", &"[redacted]")
            .finish()
    }
}

impl TotpSpec {
    /// Parse either an `otpauth://totp/...` URI or a raw RFC 4648 Base32 secret.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        if raw.len() > MAX_TOTP_INPUT_BYTES {
            bail!("TOTP seed input exceeds maximum length");
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("TOTP seed input is empty");
        }
        if trimmed
            .get(..10)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://"))
        {
            Self::parse_otpauth_uri(trimmed)
        } else {
            let secret = decode_base32(trimmed)?;
            Ok(Self {
                secret,
                algorithm: TotpAlgorithm::Sha1,
                digits: DEFAULT_TOTP_DIGITS,
                period: DEFAULT_TOTP_PERIOD_SECS,
            })
        }
    }

    /// Construct a TOTP spec directly from raw secret bytes (used in tests and vectors).
    pub fn from_raw_bytes(
        secret: &[u8],
        algorithm: TotpAlgorithm,
        digits: u8,
        period: u64,
    ) -> anyhow::Result<Self> {
        if secret.is_empty() || secret.len() > MAX_TOTP_SECRET_BYTES {
            bail!("invalid TOTP secret length");
        }
        if digits != 6 && digits != 8 {
            bail!("TOTP digits must be 6 or 8");
        }
        if period == 0 || period > MAX_TOTP_PERIOD_SECS {
            bail!("TOTP period must be between 1 and {MAX_TOTP_PERIOD_SECS} seconds");
        }
        Ok(Self {
            secret: Zeroizing::new(secret.to_vec()),
            algorithm,
            digits,
            period,
        })
    }

    pub fn algorithm(&self) -> TotpAlgorithm {
        self.algorithm
    }

    pub fn digits(&self) -> u8 {
        self.digits
    }

    pub fn period(&self) -> u64 {
        self.period
    }

    fn parse_otpauth_uri(uri: &str) -> anyhow::Result<Self> {
        let rest = &uri[10..];
        let (kind_and_path, query) = rest
            .split_once('?')
            .ok_or_else(|| anyhow!("otpauth URI is missing query parameters"))?;
        let kind = kind_and_path.split('/').next().unwrap_or("");
        if !kind.eq_ignore_ascii_case("totp") {
            bail!("only otpauth://totp URIs are supported");
        }
        // Strip any URL fragment after '#'.
        let query = query.split('#').next().unwrap_or(query);

        let mut secret_param: Option<Zeroizing<String>> = None;
        let mut algorithm = TotpAlgorithm::Sha1;
        let mut digits = DEFAULT_TOTP_DIGITS;
        let mut period = DEFAULT_TOTP_PERIOD_SECS;

        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_val) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            let key = percent_decode(raw_key)?.to_ascii_lowercase();
            match key.as_str() {
                "secret" => {
                    secret_param = Some(percent_decode(raw_val)?);
                }
                "algorithm" => {
                    let val = percent_decode(raw_val)?;
                    if !val.trim().is_empty() {
                        algorithm = TotpAlgorithm::parse(val.as_str())?;
                    }
                }
                "digits" => {
                    let val = percent_decode(raw_val)?;
                    let parsed: u8 = val
                        .trim()
                        .parse()
                        .map_err(|_| anyhow!("invalid TOTP digits parameter"))?;
                    if parsed != 6 && parsed != 8 {
                        bail!("TOTP digits must be 6 or 8");
                    }
                    digits = parsed;
                }
                "period" => {
                    let val = percent_decode(raw_val)?;
                    let parsed: u64 = val
                        .trim()
                        .parse()
                        .map_err(|_| anyhow!("invalid TOTP period parameter"))?;
                    if parsed == 0 || parsed > MAX_TOTP_PERIOD_SECS {
                        bail!("TOTP period must be between 1 and {MAX_TOTP_PERIOD_SECS} seconds");
                    }
                    period = parsed;
                }
                _ => {
                    // Ignore non-cryptographic label params such as issuer, image, encoder.
                }
            }
        }

        let secret_b32 =
            secret_param.ok_or_else(|| anyhow!("otpauth URI is missing secret parameter"))?;
        let secret = decode_base32(secret_b32.as_str())?;
        Ok(Self {
            secret,
            algorithm,
            digits,
            period,
        })
    }
}

/// Generated ephemeral TOTP code and its validity window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining_seconds: u64,
    pub expires_at_unix: u64,
}

fn truncate_hotp(mac: &[u8], digits: u8) -> String {
    // RFC 4226 §5.3 dynamic truncation.
    let offset = (mac[mac.len() - 1] & 0x0f) as usize;
    let binary = (u32::from(mac[offset] & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);

    let modulus = 10u32.pow(u32::from(digits));
    let otp = binary % modulus;
    format!("{otp:0width$}", width = usize::from(digits))
}

/// Compute the RFC 6238 TOTP code at the given Unix timestamp (seconds since 1970-01-01T00:00:00Z).
pub fn generate_totp_at(spec: &TotpSpec, unix_seconds: u64) -> TotpCode {
    let counter = unix_seconds / spec.period;
    let counter_bytes = counter.to_be_bytes();
    let code = match spec.algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&spec.secret)
                .expect("HMAC-SHA1 accepts keys of any length");
            mac.update(&counter_bytes);
            let digest = Zeroizing::new(mac.finalize().into_bytes());
            truncate_hotp(digest.as_slice(), spec.digits)
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&spec.secret)
                .expect("HMAC-SHA256 accepts keys of any length");
            mac.update(&counter_bytes);
            let digest = Zeroizing::new(mac.finalize().into_bytes());
            truncate_hotp(digest.as_slice(), spec.digits)
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&spec.secret)
                .expect("HMAC-SHA512 accepts keys of any length");
            mac.update(&counter_bytes);
            let digest = Zeroizing::new(mac.finalize().into_bytes());
            truncate_hotp(digest.as_slice(), spec.digits)
        }
    };

    let remaining_seconds = spec.period - (unix_seconds % spec.period);
    let expires_at_unix = unix_seconds.saturating_add(remaining_seconds);

    TotpCode {
        code,
        period: spec.period,
        remaining_seconds,
        expires_at_unix,
    }
}

/// Decode RFC 4648 Base32 (case-insensitive, tolerating spaces/hyphens and optional `=` padding).
fn decode_base32(raw: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut cleaned = Zeroizing::new(Vec::with_capacity(raw.len()));
    let mut seen_padding = false;
    for byte in raw.bytes() {
        if byte == b' ' || byte == b'-' || byte == b'\t' || byte == b'\r' || byte == b'\n' {
            continue;
        }
        if byte == b'=' {
            seen_padding = true;
            continue;
        }
        if seen_padding {
            bail!("invalid Base32 padding");
        }
        cleaned.push(byte.to_ascii_uppercase());
    }
    if cleaned.is_empty() {
        bail!("TOTP Base32 secret is empty");
    }

    let mut out = Zeroizing::new(Vec::with_capacity((cleaned.len() * 5) / 8 + 1));
    let mut buffer = Zeroizing::new(0u32);
    let mut bits: u8 = 0;

    for &ch in cleaned.iter() {
        let val: u32 = match ch {
            b'A'..=b'Z' => u32::from(ch - b'A'),
            b'2'..=b'7' => u32::from(ch - b'2' + 26),
            _ => bail!("invalid Base32 character in TOTP secret"),
        };
        *buffer = (*buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((*buffer >> bits) & 0xff) as u8);
            if out.len() > MAX_TOTP_SECRET_BYTES {
                bail!("TOTP secret exceeds maximum length");
            }
        }
    }

    if out.is_empty() {
        bail!("TOTP Base32 secret decoded to zero bytes");
    }
    Ok(out)
}

/// Percent-decode an otpauth URI component while preserving deterministic zeroization on every
/// path, including invalid UTF-8 rejections.
fn percent_decode(input: &str) -> anyhow::Result<Zeroizing<String>> {
    let bytes = input.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    bail!("malformed percent-encoding in otpauth URI");
                }
                let hi = hex_nibble(bytes[i + 1])?;
                let lo = hex_nibble(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    let raw = std::mem::take(&mut *out);
    match String::from_utf8(raw) {
        Ok(decoded) => Ok(Zeroizing::new(decoded)),
        Err(err) => {
            let mut failed = err.into_bytes();
            failed.zeroize();
            bail!("invalid UTF-8 in otpauth URI");
        }
    }
}

fn hex_nibble(b: u8) -> anyhow::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid percent-encoding hex digit in otpauth URI"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B test vectors (SHA1, SHA256, SHA512; 8 digits; 30s period).
    #[test]
    fn rfc6238_appendix_b_vectors() {
        let seed_sha1 = b"12345678901234567890";
        let seed_sha256 = b"12345678901234567890123456789012";
        let seed_sha512 = b"1234567890123456789012345678901234567890123456789012345678901234";

        let vectors = [
            (59u64, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];

        let spec_sha1 = TotpSpec::from_raw_bytes(seed_sha1, TotpAlgorithm::Sha1, 8, 30).unwrap();
        let spec_sha256 =
            TotpSpec::from_raw_bytes(seed_sha256, TotpAlgorithm::Sha256, 8, 30).unwrap();
        let spec_sha512 =
            TotpSpec::from_raw_bytes(seed_sha512, TotpAlgorithm::Sha512, 8, 30).unwrap();

        for (ts, expected_sha1, expected_sha256, expected_sha512) in vectors {
            assert_eq!(generate_totp_at(&spec_sha1, ts).code, expected_sha1);
            assert_eq!(generate_totp_at(&spec_sha256, ts).code, expected_sha256);
            assert_eq!(generate_totp_at(&spec_sha512, ts).code, expected_sha512);
        }
    }

    #[test]
    fn parses_base32_with_spaces_hyphens_and_lowercase() {
        // Base32("12345678901234567890") = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        let spec = TotpSpec::parse("gezd-gnbv gy3t qojq gezd gnbv gy3t qojq===").unwrap();
        assert_eq!(spec.algorithm(), TotpAlgorithm::Sha1);
        assert_eq!(spec.digits(), 6);
        assert_eq!(spec.period(), 30);
        let code = generate_totp_at(&spec, 59);
        assert_eq!(code.code, "287082");
        assert_eq!(code.remaining_seconds, 1);
        assert_eq!(code.expires_at_unix, 60);
    }

    #[test]
    fn parses_otpauth_totp_uri_with_algorithm_digits_and_period() {
        let uri = "otpauth://totp/GitHub:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&algorithm=SHA1&digits=8&period=30";
        let spec = TotpSpec::parse(uri).unwrap();
        assert_eq!(spec.algorithm(), TotpAlgorithm::Sha1);
        assert_eq!(spec.digits(), 8);
        assert_eq!(spec.period(), 30);
        assert_eq!(generate_totp_at(&spec, 1_234_567_890).code, "89005924");
    }

    #[test]
    fn rejects_hotp_and_invalid_inputs_without_leaking_secret() {
        let sentinel = "JBSWY3DPEHPK3PXP";
        let err = TotpSpec::parse(&format!("otpauth://hotp/Test?secret={sentinel}")).unwrap_err();
        assert!(!format!("{err:#}").contains(sentinel));

        let invalid_utf8 =
            TotpSpec::parse(&format!("otpauth://totp/Test?secret={sentinel}%FF")).unwrap_err();
        assert!(!format!("{invalid_utf8:#}").contains(sentinel));

        assert!(TotpSpec::parse("").is_err());
        assert!(TotpSpec::parse("NOT!VALID*BASE32").is_err());
        assert!(TotpSpec::parse(&format!(
            "otpauth://totp/Test?secret={sentinel}&algorithm=MD5"
        ))
        .is_err());
        assert!(
            TotpSpec::parse(&format!("otpauth://totp/Test?secret={sentinel}&digits=7")).is_err()
        );
        assert!(
            TotpSpec::parse(&format!("otpauth://totp/Test?secret={sentinel}&period=0")).is_err()
        );

        let spec = TotpSpec::parse(sentinel).unwrap();
        assert!(!format!("{spec:?}").contains(sentinel));
    }
}
