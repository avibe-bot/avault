//! The two user-protection domains. DPAPI protects only the receiver and source token;
//! a Windows password change must not alter the existing store or other secrets.
use super::{client, Code, Result, SourceEnvelope, Usage};
use crate::{ApprovalContextInput, BlindBox, BlindBoxContext, StoreUnlock, B64};
use avault_core::{external_source::valid_source, BlindBoxKeypair};
use avault_store::{
    windows_source::{self as os, ProtectionError},
    MasterKey,
};
use base64::Engine;
use serde_json::{json, Value};
use zeroize::Zeroizing;

impl From<ProtectionError> for Code {
    fn from(err: ProtectionError) -> Self {
        match err {
            ProtectionError::Session => Code::SessionUnavailable,
            ProtectionError::CannotOpen => Code::CannotOpen,
        }
    }
}

struct Approval {
    entropy: Vec<u8>,
    context: BlindBoxContext,
    end: u64,
}
impl Approval {
    fn check(&self) -> Result<()> {
        let now = crate::current_unix_seconds().map_err(|_| Code::Failed)?;
        if self.end <= now || self.end - now > 300 {
            return Err(Code::Failed);
        }
        Ok(())
    }
    fn new(source: &str, input: &ApprovalContextInput) -> Result<Self> {
        if !valid_source(source) {
            return Err(Code::Failed);
        }
        let approval = crate::parse_approval_context(input).map_err(|_| Code::Failed)?;
        let end = approval.expires_at_unix;
        let context = BlindBoxContext::external_source_connect(source, &approval.nonce, end)
            .map_err(|_| Code::Failed)?;
        let entropy = [
            b"avault:source:connect-key:v1:".as_slice(),
            source.as_bytes(),
            &approval.nonce,
        ]
        .concat();
        let result = Self {
            entropy,
            context,
            end,
        };
        result.check()?;
        Ok(result)
    }
    fn open(&self, protected: &str, blind: &BlindBox) -> Result<Zeroizing<Vec<u8>>> {
        let blob = B64.decode(protected).map_err(|_| Code::Failed)?;
        let private = os::unprotect(&blob, &self.entropy)?;
        BlindBoxKeypair::open_with_receiver(&private, blind, &self.context)
            .map_err(|_| Code::Failed)
    }
}

pub(super) fn challenge(source: &str, approval: &ApprovalContextInput) -> Result<Value> {
    let binding = Approval::new(source, approval)?;
    let key = avault_core::generate_blind_box_keypair();
    let protected = key.protect_receiver(|private| os::protect(private, &binding.entropy))?;
    binding.check()?;
    Ok(
        json!({"public_key":key.public_key_b64(),"fingerprint":key.fingerprint_hex(),"protected_receiver":B64.encode(&*protected)}),
    )
}

pub(super) fn connect(
    unlock: &StoreUnlock,
    usage: &mut Usage,
    source: &str,
    approval: &ApprovalContextInput,
    protected: &str,
    blind: &BlindBox,
) -> Result<Value> {
    let binding = Approval::new(source, approval)?;
    let token = binding.open(protected, blind)?;
    client::check_token(&token)?;
    let payload = os::protect(&token, source.as_bytes())?;
    binding.check()?;
    let opened = client::start(usage, source, &token, None, None, |answer| {
        let ids = answer
            .vaults
            .iter()
            .map(|v| v.id.clone())
            .collect::<Vec<_>>();
        let master =
            crate::load_or_create_master_from_unlock(unlock).map_err(|_| Code::CannotOpen)?;
        let envelope = SourceEnvelope::seal(master.as_bytes(), source, &ids, &payload)
            .map_err(|_| Code::Failed)?;
        let result = json!({"source_id":source,"envelope":envelope,"may_write":answer.may_write,"vaults":answer.vaults});
        binding.check()?;
        Ok(result)
    })?;
    let Some((pid, mut result)) = opened else {
        // A discovery cannot adopt another launch's vault set. Still classify foreign owners.
        return Err(match os::connect(source, None) {
            Err(os::PipeError::Untrusted) => Code::PipeUntrusted,
            _ => Code::Failed,
        });
    };
    result["pid"] = json!(pid);
    Ok(result)
}

pub(super) fn token(master: &MasterKey, env: &SourceEnvelope) -> Result<Zeroizing<Vec<u8>>> {
    let payload = env.open(master.as_bytes()).map_err(|_| Code::CannotOpen)?;
    let token = os::unprotect(&payload, env.source().as_bytes())?;
    client::check_token(&token).map_err(|_| Code::CannotOpen)?;
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "123456789abcdef0123456789abcdef0";
    #[test]
    fn challenge_receiver_is_fresh_and_bound() {
        let now = crate::current_unix_seconds().unwrap();
        let mut input = ApprovalContextInput {
            nonce: B64.encode([7; 16]),
            expires_at_unix: now + 120,
        };
        let binding = Approval::new(ID, &input).unwrap();
        let a = challenge(ID, &input).unwrap();
        let b = challenge(ID, &input).unwrap();
        assert_ne!(a["public_key"], b["public_key"]);
        let blind = avault_core::seal_blind_box(
            a["public_key"].as_str().unwrap(),
            &[9; 42],
            &binding.context,
        )
        .unwrap();
        let locked = a["protected_receiver"].as_str().unwrap();
        assert!(binding.open(locked, &blind).unwrap().as_slice() == [9; 42]);
        assert!(binding
            .open(b["protected_receiver"].as_str().unwrap(), &blind)
            .is_err());
        assert!(os::unprotect(&B64.decode(locked).unwrap(), ID.as_bytes()).is_err());
        input.expires_at_unix += 1;
        assert!(Approval::new(ID, &input)
            .unwrap()
            .open(locked, &blind)
            .is_err());
        input.nonce = B64.encode([6; 16]);
        assert!(Approval::new(ID, &input)
            .unwrap()
            .open(locked, &blind)
            .is_err());
        input.expires_at_unix = now;
        assert!(challenge(ID, &input).is_err());
        input.expires_at_unix = now + 600;
        assert!(challenge(ID, &input).is_err());
    }
}
