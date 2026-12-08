//! Transports for Avibe's own runtime credentials, not User Vault records.

use super::{
    load_existing_master_from_unlock, load_or_create_master_from_unlock, read_json_input,
    read_stdin_zeroizing_from, read_store_unlock, CliConfig,
};
use anyhow::{anyhow, bail, Context};
use avault_core::system_secret::{
    open_system_secret, seal_system_secret, validate_system_key, SystemSecretEnvelope,
    SystemSecretError,
};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Write},
};

// serde diagnostics may quote invalid input. Never carry them across either transport.
fn parse_envelope(input: &[u8]) -> Result<SystemSecretEnvelope, SystemSecretError> {
    serde_json::from_slice(input).map_err(|_| SystemSecretError::CorruptEnvelope)
}

// Stdin/Stdout's global buffered readers/writers may retain a copy of a credential even
// after a read/flush. Use unbuffered handles for this plaintext pipe protocol (also binary
// on Windows); only our own zeroizing buffers should stage the value.
#[cfg(unix)]
fn unbuffered(handle: impl std::os::fd::AsFd) -> io::Result<File> {
    Ok(File::from(handle.as_fd().try_clone_to_owned()?))
}
#[cfg(windows)]
fn unbuffered(handle: impl std::os::windows::io::AsHandle) -> io::Result<File> {
    Ok(File::from(handle.as_handle().try_clone_to_owned()?))
}

pub(super) fn command(args: &[OsString], config: &CliConfig) -> anyhow::Result<u8> {
    let input = &mut unbuffered(io::stdin()).context("failed to access credential input")?;
    let [op, flag, key] = args else {
        bail!("expected system seal|unseal --key KEY")
    };
    if flag != "--key" {
        bail!("expected --key KEY");
    }
    let key = key.to_str().ok_or(SystemSecretError::InvalidKey)?;
    validate_system_key(key)?;
    match op.to_str() {
        Some("seal") => {
            let unlock = read_store_unlock(config, input)?;
            let value = read_stdin_zeroizing_from(input)?;
            if value.is_empty() {
                bail!("system credential is empty");
            }
            let sealed = seal_system_secret(
                load_or_create_master_from_unlock(&unlock)?.as_bytes(),
                key,
                &value,
            )?;
            drop(value);
            serde_json::to_writer(io::stdout().lock(), &sealed)
                .context("failed to write system envelope")?;
        }
        Some("unseal") => {
            let unlock = read_store_unlock(config, input)?;
            let bytes = read_json_input(input, "failed to read system envelope")?;
            let envelope = parse_envelope(&bytes)?;
            let value = open_system_secret(
                load_existing_master_from_unlock(&unlock)?.as_bytes(),
                key,
                &envelope,
            )?;
            unbuffered(io::stdout())?
                .write_all(&value)
                .context("failed to write system credential")?;
        }
        _ => return Err(anyhow!("expected system seal or unseal")),
    }
    Ok(0)
}

#[cfg(unix)]
pub(super) mod agent;
