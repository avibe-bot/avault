//! A service account token opens one or more vaults. Neither a User Vault envelope nor
//! a runtime credential can stand in for this envelope, even after retagging.

#[cfg(not(windows))]
use crate::WRAP_SCHEME;
use crate::{
    decode_nonce, decrypt_with_key, seal_with_aads, slice_to_key, unb64, unwrap_dek_with_aad,
    KEY_BYTES, WRAP_META_VERSION,
};
// Only external sources get a platform-specific scheme. Both layers authenticate it.
#[cfg(windows)]
const WRAP_SCHEME: &str = "machine-dpapi-aesgcm-v1";
use anyhow::ensure;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub(crate) const DOMAIN: &str = "external-source";
const PROVIDER: &str = "onepassword";

/// A page-generated 128-bit identifier, encoded without case folding.
pub fn valid_source(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Vault and item ids, never names or reference strings.
pub fn valid_provider_id(id: &str) -> bool {
    id.len() == 26
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}

fn valid_vaults(vaults: &[String]) -> bool {
    (1..=64).contains(&vaults.len())
        && vaults.iter().all(|v| valid_provider_id(v))
        && vaults.windows(2).all(|p| p[0] < p[1])
}

// Reject noncanonical wire input before callers can even request a store key.
fn deserialize_vaults<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let vaults = Vec::<String>::deserialize(d)?;
    if !valid_vaults(&vaults) {
        return Err(serde::de::Error::custom("invalid source vaults"));
    }
    Ok(vaults)
}

fn aad(source: &str, vaults: &[String]) -> anyhow::Result<Vec<u8>> {
    ensure!(
        valid_source(source) && valid_vaults(vaults),
        "invalid source identity"
    );
    let vaults = serde_json::to_string(vaults)?;
    Ok(format!(r#"{{"domain":"avault:external-source:aad:v1","provider":"{PROVIDER}","scheme":"{WRAP_SCHEME}","source":"{source}","vaults":{vaults},"version":{WRAP_META_VERSION}}}"#).into_bytes())
}

/// An opaque source capability. Match the entire authenticated envelope on reuse, not just its id.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceEnvelope {
    v: u8,
    domain: String,
    provider: String,
    scheme: String,
    source: String,
    #[serde(deserialize_with = "deserialize_vaults")]
    vaults: Vec<String>,
    ciphertext: String,
    nonce: String,
    wrap_meta: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wrap {
    v: u8,
    scheme: String,
    wrapped_dek: String,
    dek_nonce: String,
}

impl SourceEnvelope {
    /// Source identifier; not authoritative until open succeeds.
    pub fn source(&self) -> &str {
        &self.source
    }
    /// Canonical vault identifiers; not authoritative until open succeeds.
    pub fn vaults(&self) -> &[String] {
        &self.vaults
    }

    /// Authenticate the provider, source and complete vault set in both layers.
    /// On Windows the payload must already be the user-protected DPAPI blob.
    pub fn seal(
        master: &[u8; KEY_BYTES],
        source: &str,
        vaults: &[String],
        token: &[u8],
    ) -> anyhow::Result<Self> {
        let aad = aad(source, vaults)?;
        ensure!(!token.is_empty(), "empty token");
        let sealed = seal_with_aads(master, token, WRAP_SCHEME, &aad, &aad)?;
        Ok(Self {
            v: WRAP_META_VERSION,
            domain: DOMAIN.into(),
            provider: PROVIDER.into(),
            scheme: WRAP_SCHEME.into(),
            source: source.into(),
            vaults: vaults.to_vec(),
            ciphertext: sealed.ciphertext,
            nonce: sealed.nonce,
            wrap_meta: sealed.wrap_meta,
        })
    }

    /// Open for the pinned provider process only. No legacy AAD, metadata defaults or fallback.
    pub fn open(&self, master: &[u8; KEY_BYTES]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        ensure!(
            self.v == WRAP_META_VERSION
                && self.domain == DOMAIN
                && self.provider == PROVIDER
                && self.scheme == WRAP_SCHEME,
            "invalid source envelope"
        );
        let aad = aad(&self.source, &self.vaults)?;
        let meta: Wrap = serde_json::from_str(&self.wrap_meta)
            .map_err(|_| anyhow::anyhow!("invalid source wrap"))?;
        ensure!(
            meta.v == self.v && meta.scheme == self.scheme,
            "invalid source wrap"
        );
        let dek = unwrap_dek_with_aad(master, &meta.dek_nonce, &meta.wrapped_dek, &aad)?;
        let nonce = decode_nonce(&self.nonce, "nonce")?;
        let ciphertext = unb64(&self.ciphertext, "ciphertext")?;
        decrypt_with_key(slice_to_key(&dek)?, &nonce, &ciphertext, &aad).map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(windows))]
    use crate::{
        derive_blind_box_keypair_from_master, seal_blind_box,
        system_secret::{open_system_secret, SystemSecretEnvelope},
        BlindBox, BlindBoxContext, Sealed,
    };
    #[cfg(not(windows))]
    use serde_json::json;
    use serde_json::Value;

    #[test]
    fn source_scheme_is_platform_bound_in_both_layers() {
        let unix: Value =
            serde_json::from_str(include_str!("../../../tests/vectors/external_source.json"))
                .unwrap();
        let windows: Value = serde_json::from_str(include_str!(
            "../../../tests/vectors/windows_source_envelope.json"
        ))
        .unwrap();
        let key = std::array::from_fn(|i| i as u8);
        for (v, native) in [(&unix["source"], !cfg!(windows)), (&windows, cfg!(windows))] {
            let mut env: SourceEnvelope = serde_json::from_value(v["envelope"].clone()).unwrap();
            if native {
                assert_eq!(
                    v["aad_utf8"],
                    std::str::from_utf8(&aad(env.source(), env.vaults()).unwrap()).unwrap()
                );
                let plain = env.open(&key).unwrap();
                assert_eq!(hex::encode(&*plain), v["plaintext_hex"]);
                let sealed =
                    SourceEnvelope::seal(&key, env.source(), env.vaults(), &plain).unwrap();
                assert!(sealed.open(&key).unwrap() == plain);
                continue;
            }
            assert!(env.open(&key).is_err());
            env.wrap_meta = env.wrap_meta.replace(&env.scheme, WRAP_SCHEME);
            env.scheme = WRAP_SCHEME.into();
            assert!(env.open(&key).is_err());
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn external_source_vectors_and_domain_separation() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../tests/vectors/external_source.json"))
                .unwrap();
        let v = &fixture["source"];
        let key = std::array::from_fn(|i| i as u8);
        let env: SourceEnvelope = serde_json::from_value(v["envelope"].clone()).unwrap();
        let bytes = aad(env.source(), env.vaults()).unwrap();
        assert_eq!(v["aad_hex"], hex::encode(&bytes));
        assert_eq!(v["aad_utf8"], std::str::from_utf8(&bytes).unwrap());
        let plain = env.open(&key).unwrap();
        assert_eq!(hex::encode(&*plain), v["plaintext_hex"]);
        assert!(env.open(&[1; 32]).is_err());
        assert!(
            SourceEnvelope::seal(&key, env.source(), env.vaults(), &plain)
                .unwrap()
                .open(&key)
                .is_ok()
        );
        for (k, value) in [
            ("domain", json!("system")),
            ("provider", json!("other")),
            ("v", json!(2)),
            ("source", json!("a".repeat(32))),
            ("vaults", json!(["z".repeat(26)])),
            ("scheme", json!("other")),
        ] {
            let mut bad = v["envelope"].clone();
            bad[k] = value;
            assert!(serde_json::from_value::<SourceEnvelope>(bad)
                .unwrap()
                .open(&key)
                .is_err());
        }
        assert!(aad(&"A".repeat(32), env.vaults()).is_err());
        assert!(aad(env.source(), &["\"".repeat(26)]).is_err());
        let single: SourceEnvelope =
            serde_json::from_value(fixture["single"]["envelope"].clone()).unwrap();
        assert!(single.open(&key).unwrap() == plain);
        // These three fixtures have valid tags for their own AAD. Refuse
        // their form at decode, before a key or any AEAD operation is needed.
        for case in ["reject_unsorted", "reject_duplicate", "reject_empty"] {
            assert!(
                serde_json::from_value::<SourceEnvelope>(fixture[case]["envelope"].clone())
                    .is_err(),
                "{case}"
            );
        }
        for case in ["reject_added", "reject_removed"] {
            let bad: SourceEnvelope =
                serde_json::from_value(fixture[case]["envelope"].clone()).unwrap();
            assert!(bad.open(&key).is_err(), "{case}");
        }
        assert!(aad(env.source(), &[]).is_err());
        assert!(aad(env.source(), &["z".repeat(26), "z".repeat(26)]).is_err());
        let ids: Vec<_> = (0..65).map(|i| format!("{i:026}")).collect();
        assert!(aad(env.source(), &ids[..64]).is_ok());
        assert!(aad(env.source(), &ids).is_err());
        assert!(serde_json::from_value::<Sealed>(v["envelope"].clone()).is_err());
        assert!(serde_json::from_value::<SystemSecretEnvelope>(v["envelope"].clone()).is_err());
        let raw =
            json!({"ciphertext":env.ciphertext, "nonce":env.nonce, "wrap_meta":env.wrap_meta});
        let user: Sealed = serde_json::from_value(raw.clone()).unwrap();
        assert!(crate::open(&key, env.source(), &user).is_err());
        assert!(serde_json::from_value::<SourceEnvelope>(raw.clone()).is_err());
        let mut sys = raw;
        let name = "sys.demo.op.agent.token";
        sys["domain"] = json!("system");
        sys["v"] = json!(1);
        sys["scheme"] = json!(WRAP_SCHEME);
        sys["key"] = json!(name);
        assert!(open_system_secret(&key, name, &serde_json::from_value(sys).unwrap()).is_err());

        let b = &fixture["blind_box"];
        let kp = derive_blind_box_keypair_from_master(&key);
        let ctx = BlindBoxContext::external_source_connect(env.source(), &[0x44; 16], 1800000300)
            .unwrap();
        assert_eq!(hex::encode(ctx.aad_bytes()), b["aad_hex"]);
        let boxed: BlindBox = serde_json::from_value(b["box"].clone()).unwrap();
        assert!(kp.open(&boxed, &ctx).unwrap() == plain);
        let seal = BlindBoxContext::seal(env.source());
        assert!(kp.open(&boxed, &seal).is_err());
        assert!(kp
            .open(
                &seal_blind_box(&kp.public_key_b64(), &plain, &seal).unwrap(),
                &ctx
            )
            .is_err());
    }
}
