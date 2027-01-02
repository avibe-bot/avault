//! Authenticate the object actually opened, including for an end request.
use crate::{current_user_sid, equal_sid, LocalSecurityDescriptor, Sid};
use std::{
    fs::File,
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY,
        GENERIC_READ, INVALID_HANDLE_VALUE,
    },
    Security::{
        Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT},
        OWNER_SECURITY_INFORMATION,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_WRITE_DATA, OPEN_EXISTING, READ_CONTROL, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    },
};

/// Missing permits a service launch; only OwnDenied permits a private fallback.
#[derive(Debug, PartialEq, Eq)]
pub enum PipeError {
    Missing,
    Busy,
    Untrusted,
    OwnDenied,
}

fn sid_text(sid: &Sid) -> Option<String> {
    let mut raw = null_mut();
    // SAFETY: sid owns the complete SID and raw is an output pointer to a LocalAlloc string.
    if unsafe { ConvertSidToStringSidW(sid.as_psid(), &mut raw) } == 0 {
        return None;
    }
    // SAFETY: the API returns a NUL-terminated wide string and transfers ownership to us.
    unsafe {
        let mut len = 0;
        while *raw.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16(std::slice::from_raw_parts(raw, len)).ok();
        LocalFree(raw.cast());
        text
    }
}

fn owned(file: &File, user: &Sid) -> bool {
    let mut owner = null_mut();
    let mut sd = null_mut();
    // SAFETY: file remains open; owner is borrowed from sd and compared before the guard drops.
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return false;
    }
    let _guard = LocalSecurityDescriptor(sd);
    !owner.is_null() && equal_sid(owner, user.as_psid())
}

fn open(name: &[u16], rights: u32) -> Result<File, u32> {
    // SAFETY: name is the canonical NUL-terminated local pipe name built below. The handle
    // is non-inheritable and even a malicious server may only identify, never impersonate us.
    let h = unsafe {
        CreateFileW(
            name.as_ptr(),
            rights,
            0,
            null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        // SAFETY: immediately follows the failed open in this thread.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: a successful CreateFileW transferred an owning, synchronous handle exactly once.
    Ok(unsafe { File::from_raw_handle(h) })
}

/// Wait for the single place. Never return a handle on which the user SID has not been checked.
pub fn connect(source: &str, once: Option<&str>) -> Result<File, PipeError> {
    fn valid(id: &str) -> bool {
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    }
    if !valid(source) || once.is_some_and(|id| !valid(id)) {
        return Err(PipeError::Untrusted);
    }
    let user = current_user_sid().map_err(|_| PipeError::Untrusted)?;
    let sid = sid_text(&user).ok_or(PipeError::Untrusted)?;
    let mut name = format!(r"\\.\pipe\avault-op-v1-{sid}-{source}");
    if let Some(suffix) = once {
        name.push('-');
        name.push_str(suffix);
    }
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match open(&name, GENERIC_READ | FILE_WRITE_DATA) {
            Ok(file) if owned(&file, &user) => return Ok(file),
            Err(ERROR_FILE_NOT_FOUND) => return Err(PipeError::Missing),
            Err(ERROR_ACCESS_DENIED) => {
                // Access denied is not evidence of integrity level. A new handle proves its own
                // owner only. Never write through it or transfer that check to another open.
                return match open(&name, READ_CONTROL) {
                    Ok(probe) if owned(&probe, &user) => Err(PipeError::OwnDenied),
                    _ => Err(PipeError::Untrusted),
                };
            }
            Err(ERROR_PIPE_BUSY) => {
                let remaining = until.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(PipeError::Busy);
                }
                std::thread::sleep(remaining.min(Duration::from_millis(20)));
            }
            _ => return Err(PipeError::Untrusted),
        }
    }
}
