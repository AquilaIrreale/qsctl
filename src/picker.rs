//! Interactive choice of a peer, from a list kept current by a scan.
//!
//! The list is drawn inline below the cursor, leaving earlier terminal
//! contents in view, and is cleared again once the user has chosen. Log lines
//! written meanwhile appear above it.

use std::io::{self, Stderr};
use std::time::Duration;

use ansi_to_tui::IntoText;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::Stylize;
use ratatui::text::Line;
use ratatui::widgets::{Paragraph, Row, Table, TableState, Widget, Wrap};
use ratatui::{Frame, Terminal, TerminalOptions, Viewport};
use tracing::info;

use crate::console::{Console, HeldLogs};
use crate::discovery::{Peer, Scan};

/// Lines taken by the picker: a header, then the peers.
const HEIGHT: u16 = 6;

/// How long to wait for a key press before checking the scan again.
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Lets the user choose a peer, or returns `None` if they cancel.
pub fn choose_peer(console: &Console) -> anyhow::Result<Option<Peer>> {
    info!("Scanning for Quick Share devices...");
    let mut scan = Scan::start()?;
    let held = console.hold_logs();
    enable_raw_mode()?;
    let mut terminal = Terminal::with_options(
        CrosstermBackend::new(io::stderr()),
        TerminalOptions {
            viewport: Viewport::Inline(HEIGHT),
        },
    )?;
    let chosen = pick(&mut terminal, &mut scan, &held);
    // Blank the picker, leaving the cursor where it started.
    terminal.draw(|frame| frame.set_cursor_position(frame.area().as_position()))?;
    disable_raw_mode()?;
    chosen
}

fn pick(
    terminal: &mut Terminal<CrosstermBackend<Stderr>>,
    scan: &mut Scan,
    held: &HeldLogs,
) -> anyhow::Result<Option<Peer>> {
    let mut peers = scan.peers();
    let mut selection = TableState::default();
    loop {
        show_logs(terminal, &held.take())?;
        // Drawing an empty table clears the selection.
        if selection.selected().is_none() {
            selection.select_first();
        }
        terminal.draw(|frame| draw(frame, &peers, &mut selection))?;
        if event::poll(POLL_INTERVAL)?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            match key.code {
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
            }
        }
        if scan.update(Duration::ZERO)? {
            // Keep the same device selected, wherever it moved in the list.
            let selected = selection.selected().and_then(|i| peers.get(i));
            let hostname = selected.map(|peer| peer.hostname().to_owned());
            peers = scan.peers();
            if let Some(i) = peers
                .iter()
                .position(|peer| Some(peer.hostname()) == hostname.as_deref())
            {
                selection.select(Some(i));
            }
        }
    }
}

/// Writes log lines above the picker.
fn show_logs(terminal: &mut Terminal<CrosstermBackend<Stderr>>, logs: &[u8]) -> anyhow::Result<()> {
    if logs.is_empty() {
        return Ok(());
    }
    let logs = Paragraph::new(logs.trim_ascii_end().into_text()?).wrap(Wrap { trim: false });
    let height = logs.line_count(terminal.size()?.width);
    terminal.insert_before(u16::try_from(height)?, |buf| logs.render(buf.area, buf))?;
    Ok(())
}

fn draw(frame: &mut Frame, peers: &[Peer], selection: &mut TableState) {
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
