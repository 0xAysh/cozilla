//! Injectable CLI I/O streams (`CliIo`, `BufferedCliIo`) and re-exported TTY approval seam (`CLI-02`).

use std::io::{BufRead, Cursor, Write};

use cz_core::KernelError;

pub use crate::approval::{
    OsTtyApproval, ScriptedTtyApproval, TtyApproval, generate_challenge, run_challenge_protocol,
};

/// Write a single line to a CLI `stdout` stream, mapping I/O errors to [`KernelError::Storage`].
pub(crate) fn write_stdout_line(out: &mut dyn Write, line: &str) -> Result<(), KernelError> {
    writeln!(out, "{line}").map_err(|e| KernelError::Storage(format!("stdout write error: {e}")))
}

/// Borrowed CLI standard I/O streams injected into command, hook, and MCP handlers.
pub struct CliIo<'a> {
    /// Standard input stream.
    pub stdin: &'a mut dyn BufRead,
    /// Standard output stream.
    pub stdout: &'a mut dyn Write,
    /// Standard error stream.
    pub stderr: &'a mut dyn Write,
}

/// Owned in-memory `CliIo` backing buffer for deterministic tests.
#[derive(Clone, Debug, Default)]
pub struct BufferedCliIo {
    /// Buffered stdin cursor.
    pub stdin: Cursor<Vec<u8>>,
    /// Captured stdout bytes.
    pub stdout: Vec<u8>,
    /// Captured stderr bytes.
    pub stderr: Vec<u8>,
}

impl BufferedCliIo {
    /// Create an empty `BufferedCliIo`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a `BufferedCliIo` pre-populated with UTF-8 `stdin` content.
    pub fn with_stdin(input: &str) -> Self {
        Self {
            stdin: Cursor::new(input.as_bytes().to_vec()),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    /// Borrow this buffer as a mutable [`CliIo`].
    pub fn as_io(&mut self) -> CliIo<'_> {
        CliIo {
            stdin: &mut self.stdin,
            stdout: &mut self.stdout,
            stderr: &mut self.stderr,
        }
    }

    /// Return captured stdout as UTF-8 text.
    pub fn stdout_str(&self) -> &str {
        std::str::from_utf8(&self.stdout).unwrap_or_default()
    }

    /// Return captured stderr as UTF-8 text.
    pub fn stderr_str(&self) -> &str {
        std::str::from_utf8(&self.stderr).unwrap_or_default()
    }
}
