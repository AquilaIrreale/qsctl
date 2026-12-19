// qsctl: interact with Quick Share devices from the command line
// Copyright (C) 2026 Simone Cimarelli
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

//! Stderr, shared by log lines, progress bars and the peer picker.
//!
//! Log lines are written while the bars are hidden, so they always land above
//! them instead of being drawn over. They go to stderr directly rather than
//! through the bars' own output, which is dropped when stderr isn't a terminal.
//! While the picker owns the screen, log lines are held back for it to show,
//! and whatever it leaves is written out once it closes.

use std::io::{self, Write};
use std::mem;
use std::sync::{Arc, Mutex, PoisonError};

use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use tokio::sync::Notify;
use tracing_subscriber::fmt::MakeWriter;

/// Handle on stderr, making writers that put each log line above any
/// progress bars.
#[derive(Clone, Default)]
pub struct Console {
    bars: MultiProgress,
    /// Log lines held back while something else owns the screen.
    held: Arc<Mutex<Option<Vec<u8>>>>,
    /// Signalled whenever a line is held back.
    arrived: Arc<Notify>,
}

impl Console {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a bar counting the bytes of a `total`-byte transfer.
    pub fn transfer_bar(&self, total: u64) -> ProgressBar {
        let style = ProgressStyle::with_template(
            "{msg} [{wide_bar}] {binary_bytes} / {binary_total_bytes} {binary_bytes_per_sec} ETA {eta}",
        )
        .expect("progress template is valid")
        .progress_chars("=> ");
        self.bars.add(ProgressBar::new(total).with_style(style))
    }

    /// Holds log lines back until the returned guard is dropped, when they are
    /// written out in order.
    pub fn hold_logs(&self) -> HeldLogs {
        self.lock_held().get_or_insert_default();
        HeldLogs {
            console: self.clone(),
        }
    }

    fn lock_held(&self) -> std::sync::MutexGuard<'_, Option<Vec<u8>>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_line(&self, line: &[u8]) {
        if let Some(held) = self.lock_held().as_mut() {
            held.extend_from_slice(line);
            self.arrived.notify_one();
            return;
        }
        self.bars.suspend(|| {
            let _ = io::stderr().write_all(line);
        });
    }
}

impl<'a> MakeWriter<'a> for Console {
    type Writer = LogLine;

    fn make_writer(&'a self) -> LogLine {
        LogLine {
            console: self.clone(),
            line: Vec::new(),
        }
    }
}

/// One log line, buffered until it can be written whole.
pub struct LogLine {
    console: Console,
    line: Vec<u8>,
}

impl Write for LogLine {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.line.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for LogLine {
    fn drop(&mut self) {
        self.console.write_line(&self.line);
    }
}

/// Log lines held back by [`Console::hold_logs`], written out when dropped.
pub struct HeldLogs {
    console: Console,
}

impl HeldLogs {
    /// Waits until a line is held back, if none was since the last wait.
    ///
    /// Cancel-safe: a line held back meanwhile still ends the next wait.
    pub async fn arrived(&self) {
        self.console.arrived.notified().await;
    }

    /// Takes the lines held back so far, leaving logs held.
    pub fn take(&self) -> Vec<u8> {
        self.console
            .lock_held()
            .as_mut()
            .map(mem::take)
            .unwrap_or_default()
    }
}

impl Drop for HeldLogs {
    fn drop(&mut self) {
        let held = self.console.lock_held().take();
        if let Some(held) = held {
            self.console.write_line(&held);
        }
    }
}
