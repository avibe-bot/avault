//! Shared stdin helper for CLI integration tests.

use std::io::{self, Write};
use std::process::Child;

/// Writes `input` to `child`'s piped stdin, tolerating `BrokenPipe` when the
/// child exits before reading all of stdin. Any other write error panics.
pub fn write_stdin_allowing_early_exit(child: &mut Child, input: &[u8]) {
    write_all_allowing_broken_pipe(child.stdin.take().expect("piped stdin"), input)
        .expect("writing child stdin");
}

pub fn write_all_allowing_broken_pipe(mut writer: impl Write, input: &[u8]) -> io::Result<()> {
    match writer.write_all(input) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err),
    }
}
