//! Progress bars sharing stderr with log lines.
//!
//! Log lines are written while the bars are hidden, so they always land above
//! them instead of being drawn over. They go to stderr directly rather than
//! through the bars' own output, which is dropped when stderr isn't a terminal.

use std::io::{self, Write};

use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use tracing_subscriber::fmt::MakeWriter;

/// Makes writers putting each log line on stderr, above any progress bars.
#[derive(Clone)]
pub struct LogWriter {
    bars: MultiProgress,
}

impl LogWriter {
    pub fn new(bars: MultiProgress) -> Self {
        Self { bars }
    }
}

impl<'a> MakeWriter<'a> for LogWriter {
    type Writer = LogLine;

    fn make_writer(&'a self) -> LogLine {
        LogLine {
            bars: self.bars.clone(),
            line: Vec::new(),
        }
    }
}

/// One log line, buffered until it can be written with the bars hidden.
pub struct LogLine {
    bars: MultiProgress,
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
        self.bars.suspend(|| {
            let _ = io::stderr().write_all(&self.line);
        });
    }
}

/// Adds a bar counting the bytes of a `total`-byte transfer.
pub fn transfer_bar(bars: &MultiProgress, total: u64) -> ProgressBar {
    let style = ProgressStyle::with_template(
        "{msg} [{wide_bar}] {binary_bytes} / {binary_total_bytes} {binary_bytes_per_sec} ETA {eta}",
    )
    .expect("progress template is valid")
    .progress_chars("=> ");
    bars.add(ProgressBar::new(total).with_style(style))
}
