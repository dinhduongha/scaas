// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `--log <file>` (spec §8): no log by default; with it the file is created `0600`, opened append-only, a symlink refused
//! (`O_NOFOLLOW`). Its lines are the TUI's own: the name of each command sent to the SDK (CLI-style, `Cmd`'s `Debug`) and of
//! each result with its code (`Msg`'s `Debug`): never a form value, a secret, a URL or a decrypted amount. The SDK emits no
//! `tracing` lines today, so none are written. Write errors are ignored (a log never stops the TUI). UNAUDITED.

use crate::app::{Cmd, Msg};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub struct Log(std::fs::File);

impl Log {
    /// `path` opened for appending (created `0600`); a symlink is refused by the open itself.
    pub fn open(path: &Path) -> std::io::Result<Log> {
        let nofollow = i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or(0);
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(nofollow)
            .open(path)
            .map(Log)
    }

    fn line(&mut self, s: &str) {
        let _ = writeln!(self.0, "{s}");
    }

    pub fn cmd(&mut self, c: &Cmd) {
        self.line(&format!("cmd {c:?}"));
    }

    pub fn msg(&mut self, m: &Msg) {
        self.line(&format!("msg {m:?}"));
    }
}
