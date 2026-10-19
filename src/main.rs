mod connection;
mod discovery;
mod endpoint;
mod payload;
mod proto;
mod sharing;

use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use connection::{Connection, LocalEndpoint};
use discovery::Peer;
use endpoint::DeviceType;
use sharing::OutgoingFile;
use tracing::{debug, error, info};

/// How long to scan for peers.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(version, about)]
struct Cli {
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
        endpoint_id: String,
        /// Files to send
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Name shown to the receiving device [default: this machine's hostname]
        #[arg(long)]
        device_name: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging();
    match run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!("{err:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_logging() {
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .without_time()
        .with_target(false)
        .with_ansi(io::stderr().is_terminal())
        .init();
}

fn run(command: Command) -> anyhow::Result<()> {
    match command {
        Command::ListPeers => list_peers(),
        Command::Send {
            endpoint_id,
            files,
            device_name,
        } => send(&endpoint_id, &files, device_name),
    }
}

fn list_peers() -> anyhow::Result<()> {
    info!("Scanning for Quick Share devices...");
    let peers = Peer::discover(DISCOVERY_TIMEOUT).context("discovery failed")?;
    for peer in peers {
        println!(
            "{} {} {:?} {:?}:{}",
            peer.endpoint_id(),
            peer.device_type(),
            peer.name(),
            peer.addresses(),
            peer.port()
        );
    }
    Ok(())
}

fn send(endpoint_id: &str, paths: &[PathBuf], device_name: Option<String>) -> anyhow::Result<()> {
    let files = paths
        .iter()
        .map(OutgoingFile::from_path)
        .collect::<anyhow::Result<Vec<_>>>()?;
    let device_name =
        device_name.unwrap_or_else(|| gethostname::gethostname().to_string_lossy().into_owned());

    info!("Scanning for Quick Share devices...");
    let peer = Peer::discover(DISCOVERY_TIMEOUT)
        .context("discovery failed")?
        .into_iter()
        .find(|peer| peer.endpoint_id() == endpoint_id)
        .with_context(|| format!("no Quick Share device with ID {endpoint_id} found"))?;

    let local = LocalEndpoint::new(device_name, DeviceType::Laptop);
    let mut connection = connect(&peer, &local)?
        .secure()
        .context("securing connection")?;
    sharing::exchange_paired_keys(&mut connection)?;

    info!(
        "PIN {}: check it matches the receiving device, then accept there",
        sharing::pin(connection.auth_string())
    );
    sharing::introduce(&mut connection, &files)?;

    info!("Sending {} file(s)...", files.len());
    sharing::send_files(&mut connection, &files)?;
    connection.close()?;
    info!("Done");
    Ok(())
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
