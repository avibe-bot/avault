//! A service account token opens a whole vault. Neither a User Vault envelope nor
//! a runtime credential can stand in for this envelope, even after retagging.

use crate::{
    decode_nonce, decrypt_with_key, seal_with_aads, slice_to_key, unb64, unwrap_dek_with_aad,
    KEY_BYTES, WRAP_META_VERSION, WRAP_SCHEME,
};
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

fn aad(source: &str, vault: &str) -> anyhow::Result<Vec<u8>> {
    ensure!(
        valid_source(source) && valid_provider_id(vault),
        "invalid source identity"
    );
    Ok(format!(r#"{{"domain":"avault:external-source:aad:v1","provider":"{PROVIDER}","scheme":"{WRAP_SCHEME}","source":"{source}","vault":"{vault}","version":{WRAP_META_VERSION}}}"#).into_bytes())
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
    vault: String,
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
    /// Vault identifier; not authoritative until open succeeds.
    pub fn vault(&self) -> &str {
        &self.vault
    }

    /// Authenticate the provider, source and chosen vault in both layers.
    pub fn seal(
        master: &[u8; KEY_BYTES],
        source: &str,
        vault: &str,
        token: &[u8],
    ) -> anyhow::Result<Self> {
        let aad = aad(source, vault)?;
        ensure!(!token.is_empty(), "empty token");
        let sealed = seal_with_aads(master, token, WRAP_SCHEME, &aad, &aad)?;
        Ok(Self {
            v: WRAP_META_VERSION,
            domain: DOMAIN.into(),
            provider: PROVIDER.into(),
            scheme: WRAP_SCHEME.into(),
            source: source.into(),
            vault: vault.into(),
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
        let aad = aad(&self.source, &self.vault)?;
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
    use crate::{
        derive_blind_box_keypair_from_master, seal_blind_box,
        system_secret::{open_system_secret, SystemSecretEnvelope},
        BlindBox, BlindBoxContext, Sealed,
    };
    use serde_json::{json, Value};

    #[test]
    fn external_source_vectors_and_domain_separation() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../tests/vectors/external_source.json"))
                .unwrap();
        let v = &fixture["source"];
        let key = std::array::from_fn(|i| i as u8);
        let env: SourceEnvelope = serde_json::from_value(v["envelope"].clone()).unwrap();
        let bytes = aad(env.source(), env.vault()).unwrap();
        assert_eq!(v["aad_hex"], hex::encode(&bytes));
        assert_eq!(v["aad_utf8"], std::str::from_utf8(&bytes).unwrap());
        let plain = env.open(&key).unwrap();
        assert_eq!(hex::encode(&*plain), v["plaintext_hex"]);
        assert!(env.open(&[1; 32]).is_err());
        assert!(
            SourceEnvelope::seal(&key, env.source(), env.vault(), &plain)
                .unwrap()
                .open(&key)
                .is_ok()
        );
        for (k, value) in [
            ("domain", json!("system")),
            ("provider", json!("other")),
            ("v", json!(2)),
            ("source", json!("a".repeat(32))),
            ("vault", json!("z".repeat(26))),
            ("scheme", json!("other")),
        ] {
            let mut bad = v["envelope"].clone();
            bad[k] = value;
            assert!(serde_json::from_value::<SourceEnvelope>(bad)
                .unwrap()
                .open(&key)
                .is_err());
        }
        assert!(aad(&"A".repeat(32), env.vault()).is_err());
        assert!(aad(env.source(), &"\"".repeat(26)).is_err());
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
