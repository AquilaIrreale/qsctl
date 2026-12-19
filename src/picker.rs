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

//! Interactive choice of a peer, from a list kept current by a scan.
//!
//! The list is drawn inline below the cursor, leaving earlier terminal
//! contents in view, and is cleared again once the user has chosen. Log lines
//! written meanwhile appear above it.

use std::io::{self, Stderr};

use ansi_to_tui::IntoText;
use anyhow::Context;
use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use futures_util::{Stream, StreamExt};
use ratatui::backend::{Backend, ClearType, CrosstermBackend};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::Stylize;
use ratatui::text::Line;
use ratatui::widgets::{Paragraph, Row, Table, TableState, Widget, Wrap};
use ratatui::{Frame, Terminal, TerminalOptions, Viewport};
use tracing::info;

use crate::console::{Console, HeldLogs};
use crate::discovery::{Peer, SCAN_STOPPED};

/// Lines taken by the picker: a header, then the peers.
const HEIGHT: u16 = 6;

/// Lets the user choose a peer, or returns `None` if they cancel.
pub async fn choose_peer(console: &Console) -> anyhow::Result<Option<Peer>> {
    info!("Scanning for Quick Share devices...");
    let mut scan = Peer::scan()?;
    let held = console.hold_logs();
    // Placing the picker asks the terminal for the cursor position, which not
    // all terminals answer.
    let mut terminal = inline_terminal().context(
        "this terminal can't show the device picker; \
         find the device with `qsctl list-peers` and pass its ID with --to",
    )?;
    enable_raw_mode()?;
    let chosen = pick(&mut terminal, &mut scan, &held).await;
    // Blank the picker, leaving the cursor where it started.
    draw(&mut terminal, |_| {})?;
    terminal.show_cursor()?;
    disable_raw_mode()?;
    chosen
}

/// Redraws the picker whenever a key is pressed, the peers change or a log
/// line arrives, until the user chooses or cancels.
async fn pick(
    terminal: &mut Terminal<CrosstermBackend<Stderr>>,
    scan: &mut (impl Stream<Item = Vec<Peer>> + Unpin),
    held: &HeldLogs,
) -> anyhow::Result<Option<Peer>> {
    let mut keys = EventStream::new();
    let mut peers = Vec::new();
    let mut selection = TableState::default();
    loop {
        let logs = held.take();
        if !logs.is_empty() {
            // Inserting lines above the picker asks the terminal for the cursor
            // position (see `draw`), so the stream must let go of the input
            // first. Dropping it does, but creating one takes the input briefly
            // too, so the old stream goes before the new one comes.
            drop(keys);
            show_logs(terminal, &logs)?;
            keys = EventStream::new();
        }
        // Drawing an empty table clears the selection.
        if selection.selected().is_none() {
            selection.select_first();
        }
        draw(terminal, |frame| render(frame, &peers, &mut selection))?;
        tokio::select! {
            event = keys.next() => match event.transpose()? {
                Some(Event::Key(key)) if key.kind == KeyEventKind::Press => match key.code {
                    KeyCode::Up => selection.select_previous(),
                    KeyCode::Down => selection.select_next(),
                    KeyCode::Enter => {
                        if let Some(peer) = selection.selected().and_then(|i| peers.get(i)) {
                            return Ok(Some(peer.clone()));
                        }
                    }
                    KeyCode::Esc => return Ok(None),
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        return Ok(None);
                    }
                    _ => {}
                },
                // Rather than let ratatui resize, which clears the whole screen
                // when the terminal narrows, clear only the picker and place it
                // anew. `draw` left the cursor at its top left corner, which
                // stays at the start of its line even if the terminal rewrapped
                // lines. The stream let go of the terminal input to deliver
                // this, so placing the picker can ask for the cursor position.
                Some(Event::Resize(..)) => {
                    terminal.backend_mut().clear_region(ClearType::AfterCursor)?;
                    *terminal = inline_terminal()?;
                }
                Some(_) => {}
                None => return Ok(None),
            },
            update = scan.next() => {
                let update = update.context(SCAN_STOPPED)?;
                // Keep the same device selected, wherever it moved in the list.
                let selected = selection.selected().and_then(|i| peers.get(i));
                let hostname = selected.map(|peer| peer.hostname().to_owned());
                peers = update;
                if let Some(i) = peers
                    .iter()
                    .position(|peer| Some(peer.hostname()) == hostname.as_deref())
                {
                    selection.select(Some(i));
                }
            }
            () = held.arrived() => {}
        }
    }
}

/// Draws a frame like [`Terminal::draw`], but without resizing the viewport
/// first if the terminal size changed, and leaving the cursor hidden at the
/// viewport's top left corner.
///
/// Resizing an inline viewport asks the terminal for the cursor position, and
/// crossterm reads the answer from the same input as key presses. While an
/// [`EventStream`] waits for a key, it holds that input, so the query would
/// time out. [`pick`] therefore resizes only when the stream has just
/// delivered [`Event::Resize`] and let go of the input, using the cursor to
/// find where the picker went. Until then, at most a frame or so is drawn at
/// the old size.
fn draw(
    terminal: &mut Terminal<CrosstermBackend<Stderr>>,
    render: impl FnOnce(&mut Frame),
) -> io::Result<()> {
    let mut frame = terminal.get_frame();
    let origin = frame.area().as_position();
    render(&mut frame);
    terminal.apply_buffer()?;
    terminal.set_cursor_position(origin)
}

/// A terminal whose inline viewport for the picker starts at the cursor.
fn inline_terminal() -> io::Result<Terminal<CrosstermBackend<Stderr>>> {
    Terminal::with_options(
        CrosstermBackend::new(io::stderr()),
        TerminalOptions {
            viewport: Viewport::Inline(HEIGHT),
        },
    )
}

/// Writes log lines above the picker.
fn show_logs(terminal: &mut Terminal<CrosstermBackend<Stderr>>, logs: &[u8]) -> anyhow::Result<()> {
    let logs = Paragraph::new(logs.trim_ascii_end().into_text()?).wrap(Wrap { trim: false });
    let height = logs.line_count(terminal.size()?.width);
    terminal.insert_before(u16::try_from(height)?, |buf| logs.render(buf.area, buf))?;
    Ok(())
}

fn render(frame: &mut Frame, peers: &[Peer], selection: &mut TableState) {
    let [header, list] =
        Layout::vertical([Constraint::Length(1), Constraint::Fill(1)]).areas(frame.area());
    if !peers.is_empty() {
        frame.render_widget(
            "Choose a device (↑/↓ to move, Enter to send, Esc to cancel):",
            header,
        );
    }
    let rows: Vec<[Line; 4]> = peers.iter().map(describe).collect();
    // Each column is as wide as its widest cell, except the addresses, which
    // take the rest of the line.
    let mut widths: Vec<Constraint> = (0..3)
        .map(|column| {
            let width = rows.iter().map(|row| row[column].width());
            Constraint::Length(u16::try_from(width.max().unwrap_or(0)).unwrap_or(u16::MAX))
        })
        .collect();
    widths.push(Constraint::Fill(1));
    let table = Table::new(rows.into_iter().map(Row::new), widths)
        .column_spacing(2)
        .highlight_symbol("> ".light_blue());
    frame.render_stateful_widget(table, list, selection);
}

/// The columns shown for a peer; addresses are listed in the order they are
/// tried.
fn describe(peer: &Peer) -> [Line<'_>; 4] {
    let addresses: Vec<String> = peer
        .addresses()
        .iter()
        .map(|addr| addr.ip().to_string())
        .collect();
    [
        peer.endpoint_id().into(),
        peer.device_type().to_string().into(),
        peer.name()
            .map_or_else(|| "hidden".dark_gray().into(), Line::from),
        addresses.join(" ").into(),
    ]
}
