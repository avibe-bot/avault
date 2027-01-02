use super::*;
use rustix::{
    event::{poll, PollFd, PollFlags},
    net::sockopt::socket_peercred,
    process::{self, DumpableBehavior, Resource, Rlimit},
};
use std::{
    env,
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::AsFd,
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{DirBuilderExt, FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread::sleep,
    time::Instant,
};
mod interrupt;
mod steps;

fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}
fn left(deadline: Instant) -> Result<Duration> {
    let d = deadline.saturating_duration_since(Instant::now());
    ensure!(!d.is_zero());
    Ok(d)
}
fn ready(fd: &impl AsFd, wait: Duration) -> Result<bool> {
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    Ok(poll(&mut fds, Some(&wait.try_into()?))? != 0)
}
fn property(status: &str, field: &str) -> Result<u32> {
    Ok(status
        .lines()
        .find_map(|s| s.strip_prefix(field))
        .context("proc")?
        .trim()
        .parse()?)
}
fn tracer(status: &str) -> Result<u32> {
    let pid = property(status, "TracerPid:")?;
    ensure!(pid > 1);
    Ok(pid)
}

// The parent checks that this is a pipe before spawning anything. Read directly into
// the final allocation, including a byte past LF to reject a second line. Require EOF.
fn token(public: &str) -> Result<Value> {
    let mut input = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut buf = Zeroizing::new(vec![0; MAX + 2]);
    let end = Instant::now() + seconds(90);
    let mut used = 0;
    loop {
        ensure!(used < buf.len() && ready(&input, left(end)?)?);
        let n = input.read(&mut buf[used..])?;
        if n == 0 {
            break;
        }
        used += n;
    }
    connect_frame(public, buf, used)
}

// This exec receives only the one deliberately delivered field, never the token.
// Its stdout belongs to the driver's private pipe, not the console or the log.
fn length_child() -> Result<()> {
    let mut vars = env::vars_os();
    let (k, v) = vars.next().context("delivery")?;
    let value = Zeroizing::new(v.into_vec());
    ensure!(k == "WALK_FIELD" && vars.next().is_none() && !value.is_empty());
    ensure!(!value.windows(4).any(|w| w.eq_ignore_ascii_case(b"ops_")));
    let len = u32::try_from(value.len())?;
    drop(value);
    ensure!(fs::metadata("/proc/self/fd/1")?.file_type().is_fifo());
    io::stdout().lock().write_all(&len.to_be_bytes())?;
    Ok(())
}

pub(super) fn run() -> Result<()> {
    process::setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    process::set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    ensure!(process::dumpable_behavior()? == DumpableBehavior::NotDumpable);
    let args = env::args_os().collect::<Vec<_>>();
    ensure!(args.iter().all(|a| safe_arg(a.as_bytes())));
    if args.len() == 2 && args[1] == "--length" {
        return length_child();
    }
    ensure!(args.len() == 6);
    let proxies: Vec<_> = env::vars_os().collect();
    for (key, value) in &proxies {
        ensure!(proxy(
            key.to_str().context("key")?,
            value.to_str().context("proxy")?
        ));
    }
    ensure!(proxies
        .iter()
        .any(|(k, v)| k == "HTTPS_PROXY" && !v.is_empty()));
    ensure!(fs::read_link("/proc/self/fd/0")?
        .as_os_str()
        .as_bytes()
        .starts_with(b"pipe:["));
    ensure!(fs::read_to_string("/proc/swaps")?.lines().count() == 1);
    let parent = tracer(&fs::read_to_string("/proc/self/status")?)?;
    ensure!(fs::read_to_string(format!("/proc/{parent}/comm"))?.trim() == "strace");
    let home = Path::new(&args[1]);
    let dir = home.parent().context("parent")?;
    ensure!(home.is_absolute() && dir.canonicalize()? == dir);
    let m = dir.symlink_metadata()?;
    ensure!(m.uid() == process::geteuid().as_raw() && m.mode() & 0o777 == 0o700);
    ensure!(rustix::fs::statfs(dir)?.f_type == 0x0102_1994); // TMPFS_MAGIC
    let trace = dir.join("trace");
    let log = trace.symlink_metadata()?;
    ensure!(log.is_file() && log.uid() == m.uid() && log.mode() & 0o077 == 0);
    let trace = File::open(trace)?;
    fs::DirBuilder::new().mode(0o700).create(home)?;
    let start = Instant::now();
    let mut agent = Agent::start(home, parent, trace, start + seconds(1170), proxies)?;
    let result = steps::walk(
        &mut agent,
        args[2..].iter().map(|s| s.to_str().unwrap()).collect(),
    );
    let stop = agent.shutdown();
    drop(agent);
    let files = inventory(home);
    stop?;
    let count = files?;
    result?;
    ensure!(count == 1);
    println!(
        "{} walk complete ms={}",
        stamp(),
        start.elapsed().as_millis()
    );
    Ok(())
}

// Only emit the expected closed set of names. A foreign path is a failed
// inventory, not permission to print something that might itself be private.
fn inventory(home: &Path) -> Result<usize> {
    let mut count = 0;
    let mut clean = true;
    for entry in fs::read_dir(home)? {
        let entry = entry?;
        let meta = entry.path().symlink_metadata()?;
        let name = entry.file_name();
        let label = match name.to_str() {
            Some("machine.key") => "machine.key",
            Some("agent.sock") => "agent.sock",
            _ => "unexpected_name_withheld",
        };
        println!("{} home {label} bytes={}", stamp(), meta.len());
        clean &= label == "machine.key"
            && meta.is_file()
            && meta.len() == 32
            && meta.mode() & 0o777 == 0o600;
        count += 1;
    }
    println!("{} home files={count}", stamp());
    ensure!(clean);
    Ok(count)
}

struct Agent {
    child: Child,
    socket: PathBuf,
    identity: Option<(u64, u64)>,
    tracer: u32,
    trace: File,
    deadline: Instant,
}
impl Agent {
    fn start(
        home: &Path,
        tracer: u32,
        trace: File,
        deadline: Instant,
        proxies: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    ) -> Result<Self> {
        let socket = home.join("agent.sock");
        let child = Command::new(env::current_exe()?.with_file_name("avault"))
            .args(["agent", "--store", "file", "--socket"])
            .arg(&socket)
            .env_clear()
            .envs(proxies)
            .env("HOME", home)
            .env("AVAULT_HOME", home)
            .current_dir(home)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut a = Self {
            child,
            socket,
            identity: None,
            tracer,
            trace,
            deadline,
        };
        let end = Instant::now() + seconds(10);
        loop {
            ensure!(Instant::now() < end && a.child.try_wait()?.is_none());
            if let Ok(m) = a.socket.symlink_metadata() {
                ensure!(m.file_type().is_socket() && m.mode() & 0o777 == 0o600);
                a.identity = Some((m.dev(), m.ino()));
                let status = fs::read_to_string(format!("/proc/{}/status", a.child.id()))?;
                ensure!(property(&status, "TracerPid:")? == tracer);
                return Ok(a);
            }
            sleep(Duration::from_millis(20));
        }
    }
    fn shutdown(&mut self) -> Result<()> {
        if let Some(id) = self.identity.take() {
            let m = self.socket.symlink_metadata()?;
            ensure!((m.dev(), m.ino()) == id);
            fs::remove_file(&self.socket)?;
            let end = Instant::now() + seconds(14);
            while Instant::now() < end {
                if let Some(status) = self.child.try_wait()? {
                    ensure!(status.success());
                    return Ok(());
                }
                sleep(Duration::from_millis(50));
            }
        }
        anyhow::bail!("shutdown")
    }
    fn rpc(&mut self, step: &'static str, frame: Value) -> Result<Reply> {
        self.call(step, frame, 0)
    }
    fn call(&mut self, step: &'static str, frame: Value, kills: usize) -> Result<Reply> {
        let start = Instant::now();
        let kind = text(&frame["type"])?;
        let result = self
            .exchange(&frame, kills)
            .and_then(|bytes| decode(&bytes, kind));
        let ms = start.elapsed().as_millis();
        let reply = match result {
            Err(e) => {
                println!("{} {step} incomplete ms={ms} requests=unknown", stamp());
                return Err(e);
            }
            Ok(r) => r,
        };
        let charge = if kills > 0 {
            format!("unknown agent_count={} kills={kills}", reply.requests)
        } else {
            reply.requests.to_string()
        };
        println!(
            "{} {step} {} ms={ms} requests={charge}",
            stamp(),
            reply.code
        );
        Ok(reply)
    }
    fn exchange(&mut self, frame: &Value, kills: usize) -> Result<Zeroizing<Vec<u8>>> {
        let until = self.deadline.min(Instant::now() + seconds(125));
        ensure!(self.child.try_wait()?.is_none());
        let mut s = UnixStream::connect(&self.socket)?;
        let peer = socket_peercred(&s)?;
        ensure!(peer.pid.as_raw_pid() as u32 == self.child.id() && peer.uid == process::geteuid());
        s.set_write_timeout(Some(left(until)?))?;
        let request = Zeroizing::new(serde_json::to_vec(frame)?);
        ensure!(request.len() <= 1 << 20);
        let target = if kills > 0 {
            ensure!(frame["type"] == "totp" && kills <= 2);
            Some(self.arm()?)
        } else {
            None
        };
        s.write_all(&(request.len() as u32).to_be_bytes())?;
        s.write_all(&request)?;
        if let Some(target) = target {
            self.interrupt(&s, target, kills, until)?;
        }
        let mut n = [0; 4];
        s.set_read_timeout(Some(left(until)?))?;
        s.read_exact(&mut n)?;
        let n = u32::from_be_bytes(n) as usize;
        ensure!((1..=1 << 20).contains(&n));
        let mut buf = Zeroizing::new(vec![0; n]);
        s.set_read_timeout(Some(left(until)?))?;
        s.read_exact(&mut buf)?;
        Ok(buf)
    }
}
impl Drop for Agent {
    fn drop(&mut self) {
        if self.identity.is_some() {
            let _ = self.shutdown();
        }
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
