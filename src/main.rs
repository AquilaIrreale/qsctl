mod connection;
mod console;
mod discovery;
mod endpoint;
mod payload;
mod picker;
mod proto;
mod sharing;

use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{ArgAction, Parser, Subcommand};
use connection::{Connection, LocalEndpoint};
use console::Console;
use discovery::Peer;
use endpoint::DeviceType;
use ratatui::crossterm::style::Stylize;
use sharing::{OutgoingFile, Session};
use tracing::{Level, debug, error, info};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::prelude::*;

/// How long to scan for peers.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Log more: -v for qsctl's debug messages, -vv to include dependencies,
    /// -vvv for everything
    #[arg(short, long, action = ArgAction::Count, global = true)]
    verbose: u8,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List Quick Share peers visible on the local network
    ListPeers,
    /// Send files to a Quick Share peer
    Send {
        /// Endpoint ID of the receiving peer, as shown by `list-peers`
        /// [default: choose interactively]
        #[arg(long, value_name = "ENDPOINT_ID")]
        to: Option<String>,
        /// Files to send
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Name shown to the receiving device [default: this machine's hostname]
        #[arg(long)]
        device_name: Option<String>,
        /// Show a progress bar while sending
        #[arg(short = 'P', long)]
        progress: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let console = Console::new();
    init_logging(cli.verbose, console.clone());
    match run(cli.command, &console) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!("{err:#}");
            ExitCode::FAILURE
        }
    }
}

/// Logs to stderr through `console`.
fn init_logging(verbosity: u8, console: Console) {
    let filter = match verbosity {
        0 => Targets::new().with_default(Level::INFO),
        1 => Targets::new()
            .with_default(Level::INFO)
            .with_target("qsctl", Level::DEBUG),
        2 => Targets::new().with_default(Level::DEBUG),
        _ => Targets::new().with_default(Level::TRACE),
    };
    let format = tracing_subscriber::fmt::layer()
        .with_writer(console)
        .without_time()
        // Name the module once dependencies log too, to tell them apart.
        .with_target(verbosity >= 2)
        .with_ansi(io::stderr().is_terminal());
    tracing_subscriber::registry()
        .with(format)
        .with(filter)
        .init();
}

fn run(command: Command, console: &Console) -> anyhow::Result<()> {
    match command {
        Command::ListPeers => list_peers(),
        Command::Send {
            to,
            files,
            device_name,
            progress,
        } => send(to.as_deref(), &files, device_name, progress, console),
    }
}

fn list_peers() -> anyhow::Result<()> {
    info!("Scanning for Quick Share devices...");
    let peers = Peer::discover(DISCOVERY_TIMEOUT).context("discovery failed")?;
    let hidden = if io::stdout().is_terminal() {
        "hidden".dark_grey().to_string()
    } else {
        "hidden".to_owned()
    };
    for peer in peers {
        println!(
            "{} {} {} {:?}:{}",
            peer.endpoint_id(),
            peer.device_type(),
            peer.name().unwrap_or(&hidden),
            peer.addresses(),
            peer.port()
        );
    }
    Ok(())
}

/// Sends the files at `paths` to the peer with id `to`, or one the user
/// chooses, optionally showing progress.
fn send(
    to: Option<&str>,
    paths: &[PathBuf],
    device_name: Option<String>,
    progress: bool,
    console: &Console,
) -> anyhow::Result<()> {
    let files = paths
        .iter()
        .map(OutgoingFile::from_path)
        .collect::<anyhow::Result<Vec<_>>>()?;
    let device_name =
        device_name.unwrap_or_else(|| gethostname::gethostname().to_string_lossy().into_owned());

    let peer = match to {
        Some(endpoint_id) => find_peer(endpoint_id)?,
        None if io::stdin().is_terminal() && io::stderr().is_terminal() => {
            picker::choose_peer(console)?.context("no device chosen")?
        }
        None => bail!("no target given; pass --to <ENDPOINT_ID> (see list-peers)"),
    };

    let local = LocalEndpoint::new(device_name, DeviceType::Laptop);
    let connection = connect(&peer, &local)?
        .secure()
        .context("securing connection")?;
    let mut session = Session::start(connection)?;

    info!(
        "PIN {}: check it matches the receiving device, then accept there",
        session.pin()
    );

    let total = files.iter().map(OutgoingFile::size).sum();
    // Created once sending starts, so no bar shows while the peer decides.
    let mut bar = None;
    let sent = session.send_files(&files, |file, len| {
        if progress {
            let bar = bar.get_or_insert_with(|| console.transfer_bar(total));
            bar.set_message(file.name().to_owned());
            bar.inc(len);
        }
    });
    if let Some(bar) = bar {
        bar.finish_and_clear();
    }
    sent?;
    session.close()?;
    info!("Done");
    Ok(())
}

fn find_peer(endpoint_id: &str) -> anyhow::Result<Peer> {
    info!("Scanning for Quick Share devices...");
    Peer::discover(DISCOVERY_TIMEOUT)
        .context("discovery failed")?
        .into_iter()
        .find(|peer| peer.endpoint_id() == endpoint_id)
        .with_context(|| format!("no Quick Share device with ID {endpoint_id} found"))
}

/// Connects to the first of the peer's addresses that accepts.
fn connect(peer: &Peer, local: &LocalEndpoint) -> anyhow::Result<Connection> {
    for &ip in peer.addresses() {
        let addr = (ip, peer.port()).into();
        match Connection::open(addr, local) {
            Ok(connection) => return Ok(connection),
            Err(err) => debug!(%addr, "connection failed: {err:#}"),
        }
    }
    bail!(
        "could not connect to {} at any of its addresses",
        peer.endpoint_id()
    )
}
