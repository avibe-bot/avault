use super::*;
use crate::witness::Writes;
use rustix::process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
use std::{
    io::{Seek, SeekFrom},
    os::fd::OwnedFd,
};

pub(super) struct Helper {
    pid: u32,
    tid: u32,
    fd: OwnedFd,
}

impl Agent {
    // Only the source-pipe thread of our unreaped agent may supply a PID. A
    // transiently disappearing thread is normal while the previous RPC drains.
    fn children(&self) -> Result<Vec<(u32, u32)>> {
        let mut children = vec![];
        for task in fs::read_dir(format!("/proc/{}/task", self.child.id()))? {
            let task = task?.path();
            let Ok(comm) = fs::read_to_string(task.join("comm")) else {
                continue;
            };
            if comm.trim() != "source-pipe" {
                continue;
            }
            let tid = task
                .file_name()
                .and_then(|s| s.to_str())
                .context("task")?
                .parse()?;
            match fs::read_to_string(task.join("children")) {
                Ok(pids) => {
                    for pid in pids.split_whitespace() {
                        children.push((tid, pid.parse()?));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(children)
    }
    fn check(&self, helper: &Helper) -> Result<()> {
        let status = fs::read_to_string(format!("/proc/{}/status", helper.pid))?;
        ensure!(property(&status, "PPid:")? == self.child.id() && tracer(&status)? == self.tracer);
        ensure!(self.children()? == [(helper.tid, helper.pid)]);
        ensure!(!ready(&helper.fd, Duration::ZERO)?);
        Ok(())
    }
    pub(super) fn helper(&self, previous: Option<u32>) -> Result<Helper> {
        let end = Instant::now() + seconds(6);
        while Instant::now() < end {
            if let [(tid, pid)] = *self.children()?.as_slice() {
                if pid > 1 && Some(pid) != previous {
                    let id = Pid::from_raw(i32::try_from(pid)?).context("pid")?;
                    let fd = pidfd_open(id, PidfdFlags::empty())?;
                    let candidate = Helper { pid, tid, fd };
                    self.check(&candidate)?;
                    return Ok(candidate);
                }
            }
            sleep(Duration::from_millis(15));
        }
        anyhow::bail!("child")
    }
    pub(super) fn arm(&mut self) -> Result<Helper> {
        let helper = self.helper(None)?;
        self.trace.seek(SeekFrom::End(0))?;
        Ok(helper)
    }
    pub(super) fn interrupt(
        &mut self,
        s: &UnixStream,
        mut helper: Helper,
        count: usize,
        until: Instant,
    ) -> Result<()> {
        for i in 0..count {
            if i > 0 {
                helper = self.helper(Some(helper.pid))?;
            }
            let mut observer = Writes::default();
            let end = until.min(Instant::now() + seconds(if i == 0 { 5 } else { 56 }));
            loop {
                ensure!(Instant::now() < end && !ready(s, Duration::ZERO)?);
                let frames = observer.observe(&mut self.trace, helper.tid)?;
                ensure!(frames <= i + 1);
                if frames == i + 1 {
                    break;
                }
                sleep(Duration::from_millis(5));
            }
            // Allow the helper to begin the read. No outstanding RPC, no kill.
            sleep(Duration::from_millis(15));
            self.check(&helper)?;
            ensure!(!ready(s, Duration::ZERO)?);
            pidfd_send_signal(&helper.fd, Signal::KILL)?;
            ensure!(ready(&helper.fd, seconds(3))?);
        }
        Ok(())
    }
    pub(super) fn no_helper(&self) -> Result<()> {
        let end = Instant::now() + seconds(5);
        while !self.children()?.is_empty() {
            ensure!(Instant::now() < end);
            sleep(Duration::from_millis(30));
        }
        println!("{} helper count=0", stamp());
        Ok(())
    }
}
impl Helper {
    pub(super) fn replaced(&self, a: &Agent) -> Result<()> {
        ensure!(ready(&self.fd, Duration::ZERO)?);
        a.helper(Some(self.pid))?;
        println!("{} replacement count=1", stamp());
        Ok(())
    }
}
