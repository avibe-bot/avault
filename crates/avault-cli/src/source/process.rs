//! Process boundary for op-helper/PROTOCOL.md. The installer cannot select an
//! alternate image by setting an environment variable at run time.

use super::{Code, Result};
use avault_store::BootInstant;
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::Duration,
};
use zeroize::Zeroizing;

pub(super) type Frame = Zeroizing<Vec<u8>>;
const PROXIES: [&str; 6] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
];
pub(super) const MAX_REQUEST: usize = 65536;
const MAX_REPLY: usize = 1_000_000;

#[derive(Default, Clone)]
pub(super) struct Launcher {
    pub runtime: PathBuf,
    #[cfg(test)]
    pub fake: Option<Arc<dyn Fn() -> Command + Send + Sync>>,
    #[cfg(test)]
    pub timeout: Option<Duration>,
}

impl Launcher {
    fn pin(&self) -> Result<&'static str> {
        crate::op_helper_pin().ok_or(Code::HelperUnavailable)
    }

    pub fn check(&self) -> Result<()> {
        #[cfg(test)]
        if self.fake.is_some() {
            return Ok(());
        }
        self.pin().map(|_| ())
    }

    fn spawn(&self) -> Result<Child> {
        #[cfg(test)]
        if let Some(fake) = &self.fake {
            return start(fake()).map_err(|_| Code::HelperUnavailable);
        }
        let pin = self.pin()?;
        let path = env::current_exe()
            .map_err(|_| Code::HelperUnavailable)?
            .with_file_name(crate::op_helper_file(pin));
        spawn_checked(&path, pin, &self.runtime).map_err(|_| Code::HelperUnavailable)
    }

    pub fn launch(&self) -> Result<Process> {
        // Keep blocking pipe I/O (including a stuck write) off the caller so
        // it can enforce one deadline for the entire exchange.
        let launcher = self.clone();
        let (ready, started) = mpsc::channel();
        let (tx, rx) = mpsc::channel::<Job>();
        thread::Builder::new()
            .name("source-pipe".into())
            .spawn(move || {
                let mut child = match launcher.spawn() {
                    Ok(child) => child,
                    Err(e) => {
                        let _ = ready.send(Err(e));
                        return;
                    }
                };
                let mut output = child.stdout.take().expect("piped stdout");
                let stop = Stop(Arc::new(Mutex::new(child)), Arc::default());
                if ready.send(Ok(stop.clone())).is_ok() {
                    for job in rx {
                        let reply = exchange(&stop, &mut output, job.request);
                        let broken = reply.is_err();
                        if job.reply.send(reply).is_err() || broken {
                            break;
                        }
                    }
                }
                stop.close();
                let start = BootInstant::now();
                while BootInstant::now().duration_since(start) < Duration::from_secs(2) {
                    if let Ok(Some(_)) = stop.child().try_wait() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                stop.kill();
                let _ = stop.child().wait();
            })
            .map_err(|_| Code::HelperUnavailable)?;
        Ok(Process {
            tx,
            stop: started.recv().map_err(|_| Code::HelperUnavailable)??,
            #[cfg(test)]
            timeout: self.timeout,
        })
    }
}

fn check_sum(file: &mut File, pin: &str) -> io::Result<()> {
    let mut hash = Sha256::new();
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    io::copy(file, &mut hash)?;
    if hex::encode(hash.finalize()) != pin {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn spawn_checked(path: &Path, pin: &str, _runtime: &Path) -> io::Result<Child> {
    let mut file = File::open(path)?;
    check_sum(&mut file, pin)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // /proc/self/fd is resolved at exec, before close-on-exec takes effect.
        start(Command::new(format!("/proc/self/fd/{}", file.as_raw_fd())))
    }
    #[cfg(target_os = "macos")]
    {
        use std::fs;
        use std::io::Seek;
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let dir = _runtime.join("avault-op");
        if let Err(e) = fs::DirBuilder::new().mode(0o700).create(&dir) {
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        let meta = dir.symlink_metadata()?;
        if !meta.is_dir()
            || meta.uid() != avault_store::effective_uid()
            || meta.mode() & 0o777 != 0o700
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let name = crate::op_helper_file(pin);
        let dest = dir.join(&name);
        let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
        file.rewind()?;
        io::copy(&mut file, tmp.as_file_mut())?;
        tmp.as_file_mut().rewind()?;
        check_sum(tmp.as_file_mut(), pin)?;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o700))?;
        drop(tmp.persist(&dest)?);
        for entry in fs::read_dir(&dir)?.flatten() {
            if entry.file_name().to_str().is_some_and(|n| {
                n != name
                    && n.strip_prefix("avault-op-")
                        .is_some_and(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            }) {
                let _ = fs::remove_file(entry.path());
            }
        }
        start(Command::new(dest))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    Err(io::ErrorKind::Unsupported.into())
}

fn start(mut cmd: Command) -> io::Result<Child> {
    cmd.env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for name in PROXIES {
        if let Some(v) = env::var_os(name) {
            cmd.env(name, v);
        }
    }
    #[cfg(test)]
    assert!(cmd.get_envs().all(|(name, _)| PROXIES
        .iter()
        .any(|allowed| name == std::ffi::OsStr::new(allowed))));
    crate::spawn_resident_child(&mut cmd)
}

struct Job {
    request: Frame,
    reply: mpsc::Sender<Result<Frame>>,
}

// Keep kill available to forget/shutdown even while the worker is blocked in I/O.
#[derive(Clone)]
pub(super) struct Stop(Arc<Mutex<Child>>, Arc<std::sync::OnceLock<BootInstant>>);
impl Stop {
    fn child(&self) -> std::sync::MutexGuard<'_, Child> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn same_child(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub fn close(&self) {
        self.1.get_or_init(BootInstant::now);
        self.child().stdin.take();
    }
    fn kill(&self) {
        let _ = self.child().kill();
    }
}

pub(super) struct Process {
    tx: mpsc::Sender<Job>,
    pub stop: Stop,
    #[cfg(test)]
    timeout: Option<Duration>,
}
impl Drop for Process {
    fn drop(&mut self) {
        self.stop.close();
    }
}

impl Process {
    pub fn call(&self, request: Frame, open: bool) -> Result<Frame> {
        let timeout = Duration::from_secs(if open { 50 } else { 30 });
        #[cfg(test)]
        let timeout = self.timeout.unwrap_or(timeout);
        let start = BootInstant::now();
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(Job { request, reply })
            .map_err(|_| Code::Unreachable)?;
        loop {
            let left = timeout.saturating_sub(BootInstant::now().duration_since(start));
            if left.is_zero()
                || self.stop.1.get().is_some_and(|at| {
                    BootInstant::now().duration_since(*at) >= Duration::from_secs(2)
                })
            {
                self.stop.kill();
                return Err(Code::Deadline);
            }
            match rx.recv_timeout(left.min(Duration::from_millis(200))) {
                Ok(result) if BootInstant::now().duration_since(start) < timeout => return result,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                _ => {
                    self.stop.kill();
                    return Err(Code::Deadline);
                }
            }
        }
    }
}

fn exchange(stop: &Stop, output: &mut impl Read, request: Frame) -> Result<Frame> {
    if !(1..=MAX_REQUEST).contains(&request.len()) {
        return Err(Code::TooLarge);
    }
    let mut input = stop.child().stdin.take().ok_or(Code::Unreachable)?;
    input
        .write_all(&(request.len() as u32).to_be_bytes())
        .and_then(|_| input.write_all(&request))
        .map_err(|e| match e.kind() {
            io::ErrorKind::BrokenPipe => Code::PipeEnded,
            _ => Code::Unreachable,
        })?;
    {
        let mut child = stop.child();
        if stop.1.get().is_some() {
            return Err(Code::Unreachable);
        }
        child.stdin = Some(input);
    }
    drop(request);
    let mut len = [0; 4];
    // A helper past its own idle/age limit exits before answering. Only
    // EOF before byte one permits a restart, never a truncated response.
    output
        .read_exact(&mut len[..1])
        .map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => Code::PipeEnded,
            _ => Code::Unreachable,
        })?;
    output
        .read_exact(&mut len[1..])
        .map_err(|_| Code::Truncated)?;
    let len = u32::from_be_bytes(len) as usize;
    if !(1..=MAX_REPLY).contains(&len) {
        return Err(Code::Failed);
    }
    let mut bytes = Zeroizing::new(vec![0; len]);
    output.read_exact(&mut bytes).map_err(|_| Code::Truncated)?;
    Ok(bytes)
}

#[cfg(test)]
#[test]
fn source_wrong_sum_starts_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let exe = Path::new("/usr/bin/true");
    assert!(spawn_checked(exe, &"0".repeat(64), dir.path()).is_err());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    #[cfg(target_os = "linux")]
    {
        let pin = hex::encode(Sha256::digest(std::fs::read(exe).unwrap()));
        let mut child = spawn_checked(exe, &pin, dir.path()).unwrap();
        assert!(child.wait().unwrap().success());
    }
}
