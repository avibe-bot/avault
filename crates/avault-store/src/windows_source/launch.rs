//! Launch only from the verified sibling directory. The service supplies one read handle;
//! neither that service's output nor the launcher's own output is on the inheritance list.
use crate::{validate_owner_only_acl, wide_path};
use anyhow::{bail, ensure};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io,
    mem::{size_of, size_of_val, zeroed},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{
        DuplicateHandle, GetHandleInformation, SetHandleInformation, DUPLICATE_SAME_ACCESS, HANDLE,
        HANDLE_FLAG_INHERIT, WAIT_OBJECT_0,
    },
    Storage::FileSystem::{
        GetFileType, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_PIPE,
    },
    System::{Pipes::CreatePipe, Threading::*},
};
use zeroize::Zeroizing;

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn pipe() -> io::Result<(File, File)> {
    let (mut r, mut w) = (null_mut(), null_mut());
    // SAFETY: CreatePipe transfers two distinct non-inheritable handles on success only.
    unsafe {
        check(CreatePipe(&mut r, &mut w, null(), 0))?;
        Ok((File::from_raw_handle(r), File::from_raw_handle(w)))
    }
}

// Duplicate rather than taking ownership of an arbitrary handle number, and make
// the original non-inheritable before the caller may start another process.
fn inherited_pipe(name: &str) -> anyhow::Result<File> {
    let n = env::var(name)?.parse::<usize>()?;
    ensure!((1..=u32::MAX as usize).contains(&n));
    let h = n as HANDLE;
    ensure!(
        h != io::stdin().as_raw_handle()
            && h != io::stdout().as_raw_handle()
            && h != io::stderr().as_raw_handle()
    );
    let mut flags = 0;
    let mut copy = null_mut();
    // SAFETY: these kernel operations validate the numeric handle. We never dereference it
    // or assume ownership. Only the fresh duplicate on success is converted to a File.
    unsafe {
        check(GetHandleInformation(h, &mut flags))?;
        ensure!(flags & HANDLE_FLAG_INHERIT != 0 && GetFileType(h) == FILE_TYPE_PIPE);
        check(SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0))?;
        let me = GetCurrentProcess();
        check(DuplicateHandle(
            me,
            h,
            me,
            &mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        ))?;
        Ok(File::from_raw_handle(copy))
    }
}

/// Dedicated control writer for a command whose normal streams belong to its child.
pub fn run_result() -> anyhow::Result<File> {
    let file = inherited_pipe("AVAULT_SOURCE_RESULT")?;
    env::remove_var("AVAULT_SOURCE_RESULT");
    Ok(file)
}

/// Uncommitted launch; private input and output are closed at handover. Failure before
/// commitment retires this child by its actual handle, never by a recycled PID.
pub struct Bootstrap {
    pub input: File,
    pub output: File,
    process: OwnedHandle,
    pid: u32,
    committed: bool,
}
impl Bootstrap {
    /// A first-instance loser exits with a dedicated status before contacting the SDK.
    pub fn lost_claim(&self) -> bool {
        let mut status = 0;
        let h = self.process.as_raw_handle();
        // SAFETY: a live process handle and a writable exit-code output; wait is bounded.
        unsafe {
            WaitForSingleObject(h, 1000) == WAIT_OBJECT_0
                && GetExitCodeProcess(h, &mut status) != 0
                && status == 4
        }
    }
    /// The authenticated child has acknowledged the commit. The service now owns retirement.
    pub fn commit(mut self) -> u32 {
        self.committed = true;
        self.pid
    }
}
impl Drop for Bootstrap {
    fn drop(&mut self) {
        if !self.committed {
            // SAFETY: only our own uncommitted child, addressed by the original process handle.
            unsafe { TerminateProcess(self.process.as_raw_handle(), 2) };
        }
    }
}

struct Attributes(Vec<usize>);
impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: constructed only after the corresponding initialization on this allocation.
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) };
    }
}

fn handles(list: &[HANDLE]) -> io::Result<Attributes> {
    let mut bytes = 0;
    // SAFETY: first obtain the required size. The word-aligned allocation is kept stable
    // through deletion. The caller keeps the handle array and all owners live through spawn.
    unsafe {
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut bytes);
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        let ptr = storage.as_mut_ptr().cast();
        check(InitializeProcThreadAttributeList(ptr, 1, 0, &mut bytes))?;
        let attrs = Attributes(storage);
        for &h in list {
            check(SetHandleInformation(
                h,
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            ))?;
        }
        check(UpdateProcThreadAttribute(
            ptr,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            list.as_ptr().cast(),
            size_of_val(list),
            null_mut(),
            null(),
        ))?;
        Ok(attrs)
    }
}

fn environment(lifetime: HANDLE) -> Zeroizing<Vec<u16>> {
    let mut block = Zeroizing::new(Vec::with_capacity(32768));
    block.extend(format!("AVAULT_OP_LIFETIME={}\0", lifetime as usize).encode_utf16());
    for name in ["HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"] {
        if let Some(value) = env::var_os(name) {
            block.extend(name.encode_utf16());
            block.push(b'=' as u16);
            block.extend(value.encode_wide());
            block.push(0);
        }
    }
    block.push(0);
    block
}

fn lock_image(path: &Path) -> anyhow::Result<(Vec<File>, File)> {
    // Hold every directory component against rename through CreateProcess, not just
    // the image. Never trust a reparse point or search PATH for an executable.
    let parent = path.parent().ok_or_else(|| anyhow::anyhow!("no parent"))?;
    let mut dirs = Vec::new();
    for dir in parent
        .ancestors()
        .filter(|p| p.file_name().is_some())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        let f = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)?;
        let meta = f.metadata()?;
        ensure!(meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0);
        dirs.push(f);
    }
    validate_owner_only_acl(parent, "source directory")?;
    let f = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = f.metadata()?;
    ensure!(meta.is_file() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0);
    Ok((dirs, f))
}

/// Launch the exact pinned sibling and only that image. No breakaway, console, shell,
/// inherited environment, or handles other than bootstrap stdin/stdout, null stderr and lifetime.
pub fn launch(file: &str, verify: impl FnOnce(&mut File) -> bool) -> anyhow::Result<Bootstrap> {
    ensure!(
        file.ends_with(".exe")
            && file
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    );
    let lifetime = inherited_pipe("AVAULT_OP_LIFETIME")?;
    let exe = fs::canonicalize(env::current_exe()?)?;
    let path = exe.with_file_name(file);
    let (_dirs, mut image) = lock_image(&path)?;
    if !verify(&mut image) {
        bail!("unverified image");
    }
    let (stdin, input) = pipe()?;
    let (output, stdout) = pipe()?;
    let stderr = OpenOptions::new().write(true).open("NUL")?;
    let list = [
        stdin.as_raw_handle(),
        stdout.as_raw_handle(),
        stderr.as_raw_handle(),
        lifetime.as_raw_handle(),
    ];
    let mut attrs = handles(&list)?;
    let block = environment(list[3]);
    let app = wide_path(&path);
    let dir = wide_path(path.parent().ok_or_else(|| anyhow::anyhow!("no parent"))?);
    // SAFETY: both OS structures accept zero as their initial state. All pointers,
    // handles and NUL-terminated buffers remain valid until CreateProcessW returns.
    let (process, pid) = unsafe {
        let mut si: STARTUPINFOEXW = zeroed();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = list[0];
        si.StartupInfo.hStdOutput = list[1];
        si.StartupInfo.hStdError = list[2];
        si.lpAttributeList = attrs.0.as_mut_ptr().cast();
        let mut pi: PROCESS_INFORMATION = zeroed();
        check(CreateProcessW(
            app.as_ptr(),
            null_mut(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            block.as_ptr().cast(),
            dir.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        ))?;
        // SAFETY: the successful call transferred both distinct handles, each adopted once.
        drop(OwnedHandle::from_raw_handle(pi.hThread));
        (OwnedHandle::from_raw_handle(pi.hProcess), pi.dwProcessId)
    };
    Ok(Bootstrap {
        input,
        output,
        process,
        pid,
        committed: false,
    })
}
