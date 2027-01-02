//! Look for the dedicated source-pipe worker finishing two writes: four bytes
//! then one frame. On the replacement wait for BOTH the open and the read.
//! The trace is never a source of target PIDs, paths, text or commands.
use anyhow::{ensure, Result};
use std::io::Read;
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct Writes {
    partial: Zeroizing<Vec<u8>>,
    resumed: bool,
    header: bool,
    frames: usize,
}
impl Writes {
    fn line(&mut self, tid: u32) {
        let Ok(line) = std::str::from_utf8(&self.partial) else {
            return;
        };
        let Some((pid, call)) = line.trim_start().split_once(char::is_whitespace) else {
            return;
        };
        if pid.parse::<u32>().ok() != Some(tid) {
            return;
        }
        let call = call.trim_start();
        if !(call.starts_with("write(") || self.resumed && call.starts_with("<... write resumed>"))
        {
            return;
        }
        self.resumed = call.ends_with("<unfinished ...>");
        if self.resumed {
            return;
        }
        let n = call
            .rsplit_once('=')
            .and_then(|(_, n)| n.trim().parse::<usize>().ok());
        if self.header && matches!(n, Some(5..=65536)) {
            self.frames += 1;
        }
        self.header = n == Some(4);
    }
    pub(crate) fn observe(&mut self, trace: &mut impl Read, tid: u32) -> Result<usize> {
        let mut block = Zeroizing::new([0; 8192]);
        for _ in 0..32 {
            let n = trace.read(&mut block[..])?;
            if n == 0 {
                break;
            }
            for &b in &block[..n] {
                if b == b'\n' {
                    self.line(tid);
                    self.partial.fill(0);
                    self.partial.clear();
                } else {
                    ensure!(self.partial.len() < 8192);
                    if self.partial.capacity() == 0 {
                        self.partial.reserve_exact(8192);
                    }
                    self.partial.push(b);
                }
            }
        }
        Ok(self.frames)
    }
}

#[test]
fn traced_write_matching_is_per_worker_and_requires_completion() {
    let mut writes = Writes::default();
    for (line, expected) in [
        (
            "99 write(8, \"\"..., 4) = 4\n42 write(8, \"\"..., 400) = 400\n",
            0,
        ),
        ("42    write(8, \"\"..., 4 <unfinished ...>\n", 0),
        (
            "  42  <... write resumed>) = 4\n42 write(8, \"\"..., 70) ",
            0,
        ),
        (" = 70\n", 1),
        (
            "42 write(8, \"\"..., 4) = 4\n42 write(8, \"\"..., 70) = -1 EPIPE\n",
            1,
        ),
        (
            "42 write(8, 0x123, 4) = 4\n42 write(8, 0x234, 95) = 95\n",
            2,
        ),
    ] {
        assert_eq!(writes.observe(&mut line.as_bytes(), 42).unwrap(), expected);
    }
}
