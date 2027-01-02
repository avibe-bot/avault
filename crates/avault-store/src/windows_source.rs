//! Windows primitives for one-shot external-source custody. Never used for local secrets.
mod launch;
mod pipe;
use super::HandleGuard;
pub use launch::{launch, run_result, Bootstrap};
pub use pipe::{connect, PipeError};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{GetLastError, LocalFree, ERROR_NOT_LOGGED_ON, ERROR_NO_SUCH_LOGON_SESSION},
    Security::{
        Authentication::Identity::{
            LsaFreeReturnBuffer, LsaGetLogonSessionData, SECURITY_LOGON_TYPE,
        },
        Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
        GetTokenInformation, TokenStatistics, TOKEN_QUERY, TOKEN_STATISTICS,
    },
    System::{
        Diagnostics::Debug::{SetUnhandledExceptionFilter, EXCEPTION_POINTERS},
        Threading::{GetCurrentProcess, OpenProcessToken, TerminateProcess},
    },
};
use zeroize::{Zeroize, Zeroizing};

/// Last chance only. No locks, diagnostics, allocation or unwind through compromised state.
pub fn terminate_on_fault() {
    unsafe extern "system" fn terminate(_: *const EXCEPTION_POINTERS) -> i32 {
        // SAFETY: the process pseudo-handle always denotes this process; no exception pointers are read.
        unsafe { TerminateProcess(GetCurrentProcess(), 2) };
        1 // EXCEPTION_EXECUTE_HANDLER if termination itself failed
    }
    // SAFETY: the callback has the OS ABI, static lifetime and does not inspect user memory.
    unsafe { SetUnhandledExceptionFilter(Some(terminate)) };
}

/// User context unavailable is not evidence that the saved token must be replaced.
#[derive(Debug, PartialEq, Eq)]
pub enum ProtectionError {
    Session,
    CannotOpen,
}

// Only consulted after DPAPI fails. A network logon does not supply reusable credentials.
// Do not trust client-controlled environment variables or infer a reset from a bad blob.
fn network_logon() -> bool {
    let mut token = null_mut();
    // SAFETY: query-only token with a live output pointer; closed by the guard below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let _guard = HandleGuard(token);
    let mut stats = std::mem::MaybeUninit::<TOKEN_STATISTICS>::uninit();
    let mut size = 0;
    // SAFETY: the fixed-size output is initialized on success and not read on failure.
    if unsafe {
        GetTokenInformation(
            token,
            TokenStatistics,
            stats.as_mut_ptr().cast(),
            std::mem::size_of::<TOKEN_STATISTICS>() as u32,
            &mut size,
        )
    } == 0
    {
        return false;
    }
    let mut data = null_mut();
    // SAFETY: successful GetTokenInformation initialized AuthenticationId. LSA owns the returned record.
    if unsafe { LsaGetLogonSessionData(&stats.assume_init().AuthenticationId, &mut data) } != 0
        || data.is_null()
    {
        return false;
    }
    // SAFETY: the record returned for our logon is valid until freed exactly once here.
    unsafe {
        let network = (*data).LogonType == SECURITY_LOGON_TYPE::Network.0 as u32;
        LsaFreeReturnBuffer(data.cast());
        network
    }
}

/// Protect under the current user, with caller-provided domain separation. No machine scope or UI.
pub fn protect(input: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, ProtectionError> {
    dpapi(input, entropy, true)
}

/// Recover a user-protected blob with exactly the original additional entropy.
pub fn unprotect(input: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, ProtectionError> {
    dpapi(input, entropy, false)
}

fn dpapi(input: &[u8], entropy: &[u8], seal: bool) -> Result<Zeroizing<Vec<u8>>, ProtectionError> {
    fn blob(s: &[u8]) -> Result<CRYPT_INTEGER_BLOB, ProtectionError> {
        if s.is_empty() {
            return Err(ProtectionError::CannotOpen);
        }
        Ok(CRYPT_INTEGER_BLOB {
            cbData: s
                .len()
                .try_into()
                .map_err(|_| ProtectionError::CannotOpen)?,
            pbData: s.as_ptr().cast_mut(),
        })
    }
    let input = blob(input)?;
    let entropy = blob(entropy)?;
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: both input slices live across the synchronous call and are read-only by contract.
    // The description, reserved and prompt pointers are optional; UI is explicitly forbidden.
    let ok = unsafe {
        if seal {
            CryptProtectData(
                &input,
                null(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        }
    };
    if ok == 0 {
        // SAFETY: read this thread's last error immediately after the failed DPAPI call.
        let err = unsafe { GetLastError() };
        return Err(
            if matches!(err, ERROR_NOT_LOGGED_ON | ERROR_NO_SUCH_LOGON_SESSION) || network_logon() {
                ProtectionError::Session
            } else {
                ProtectionError::CannotOpen
            },
        );
    }
    if out.pbData.is_null() {
        return Err(ProtectionError::CannotOpen);
    }
    // SAFETY: on success DPAPI returns cbData initialized bytes in an exclusively owned
    // LocalAlloc buffer. Wipe *that allocation*, not just the Rust copy, before LocalFree.
    let answer = unsafe {
        let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let answer = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        LocalFree(out.pbData.cast());
        answer
    };
    if answer.is_empty() {
        return Err(ProtectionError::CannotOpen);
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn user_dpapi_requires_exact_entropy() {
        let plain = [73; 32];
        let blob = protect(&plain, b"synthetic-source").unwrap();
        assert!(blob.as_slice() != plain);
        assert!(unprotect(&blob, b"other-source").is_err());
        assert!(unprotect(&blob, b"synthetic-source").unwrap().as_slice() == plain);
    }
}
