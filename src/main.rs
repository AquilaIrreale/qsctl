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

mod connection;
mod console;
mod discovery;
mod endpoint;
mod payload;
mod picker;
mod proto;
mod sharing;

use std::io::{self, IsTerminal};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{ArgAction, Parser, Subcommand};
use connection::Connection;
use console::Console;
use crossterm::style::Stylize;
use discovery::{Advertisement, Peer};
use endpoint::{DeviceType, Endpoint};
use proto::sharing::connection_response_frame::Status;
use sharing::{IncomingFile, OutgoingFile, Session};
use tokio::net::{TcpListener, TcpStream};
use tracing::{Level, debug, error, info, warn};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::prelude::*;

/// How long to scan for peers, or at most for the one asked for.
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
        #[arg(short, long, value_name = "ENDPOINT_ID")]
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
    /// Receive files from Quick Share devices, until interrupted
    Recv {
        /// Directory to save received files in
        #[arg(short, long, default_value = ".")]
        dir: PathBuf,
        /// Accept every transfer without asking (required for now)
        #[arg(long)]
        accept: bool,
        /// Name shown to sending devices [default: this machine's hostname]
        #[arg(long)]
        device_name: Option<String>,
    },
}

#[tokio::main(flavor = "local")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let console = Console::new();
    init_logging(cli.verbose, console.clone());
    match run(cli.command, &console).await {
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

async fn run(command: Command, console: &Console) -> anyhow::Result<()> {
    match command {
        Command::ListPeers => list_peers().await,
        Command::Send {
            to,
            files,
            device_name,
            progress,
        } => send(to.as_deref(), &files, device_name, progress, console).await,
        Command::Recv {
            dir,
            accept,
            device_name,
        } => recv(&dir, accept, device_name).await,
    }
}

/// The name to show other devices: `device_name`, or this machine's hostname.
fn device_name_or_hostname(device_name: Option<String>) -> String {
    device_name.unwrap_or_else(|| gethostname::gethostname().to_string_lossy().into_owned())
}

async fn list_peers() -> anyhow::Result<()> {
    info!("Scanning for Quick Share devices...");
    let peers = Peer::discover(DISCOVERY_TIMEOUT)
        .await
        .context("discovery failed")?;
    let hidden = if io::stdout().is_terminal() {
        "hidden".dark_grey().to_string()
    } else {
        "hidden".to_owned()
    };
    for peer in peers {
        println!(
            "{} {} {} {:?}",
            peer.endpoint_id(),
            peer.device_type(),
            peer.name().unwrap_or(&hidden),
            peer.addresses()
        );
    }
    Ok(())
}

/// Sends the files at `paths` to the peer with id `to`, or one the user
/// chooses, optionally showing progress.
async fn send(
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
    let device_name = device_name_or_hostname(device_name);

    let peer = match to {
        Some(endpoint_id) => find_peer(endpoint_id).await?,
        None if io::stdin().is_terminal() && io::stderr().is_terminal() => {
            picker::choose_peer(console)
                .await?
                .context("no device chosen")?
        }
        None => bail!("no target given; pass --to <ENDPOINT_ID> (see list-peers)"),
    };

    let local = Endpoint::local(device_name, DeviceType::Laptop);
    let connection = Connection::open(peer.addresses(), &local)
        .await
        .with_context(|| format!("connecting to {}", peer.endpoint_id()))?
        .secure()
        .await
        .context("securing connection")?;
    let mut session = Session::start(connection).await?;

    info!(
        "PIN {}: check it matches the receiving device, then accept there",
        session.pin()
    );

    let total = files.iter().map(OutgoingFile::size).sum();
    // Created once sending starts, so no bar shows while the peer decides.
    let mut bar = None;
    let sent = session
        .send_files(&files, |file, len| {
            if progress {
                let bar = bar.get_or_insert_with(|| console.transfer_bar(total));
                bar.set_message(file.name().to_owned());
                bar.inc(len);
            }
        })
        .await;
    if let Some(bar) = bar {
        bar.finish_and_clear();
    }
    sent?;
    session.close().await?;
    info!("Done");
    Ok(())
}

/// Advertises this device as a Quick Share receiver and takes transfers one at
/// a time, saving files in `dir`, until the process is stopped. A failed
/// transfer is logged, and receiving goes on.
async fn recv(dir: &Path, accept: bool, device_name: Option<String>) -> anyhow::Result<()> {
    if !accept {
        bail!("pass --accept: asking before each transfer isn't implemented yet");
    }
    if !dir.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    let device_name = device_name_or_hostname(device_name);
    let local = Endpoint::local(&device_name, DeviceType::Laptop);

    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .context("listening for connections")?;
    let port = listener.local_addr()?.port();
    let _advertisement =
        Advertisement::start(local.id(), &local.info(), port).context("advertising over mDNS")?;
    info!(
        "Visible as {device_name} ({}), saving files in {}. Press Ctrl-C to stop",
        local.id(),
        dir.display()
    );

    loop {
        let (stream, addr) = listener.accept().await.context("accepting a connection")?;
        debug!(%addr, "incoming connection");
        if let Err(err) = receive_transfer(stream, dir).await {
            warn!("Transfer from {addr} failed: {err:#}");
        }
    }
}

/// Takes one transfer over `stream`, accepting every file and saving it in
/// `dir`. Anything other than files is declined as unsupported.
async fn receive_transfer(stream: TcpStream, dir: &Path) -> anyhow::Result<()> {
    let (connection, sender) = Connection::accept(stream).await?;
    let connection = connection.secure().await.context("securing connection")?;
    let mut session = Session::start(connection).await?;

    let introduction = session.receive_introduction().await?;
    info!(
        "{sender} is sending {} (PIN {})",
        describe_files(&introduction.files),
        session.pin()
    );
    if introduction.unsupported > 0 || introduction.files.is_empty() {
        session.respond(Status::UnsupportedAttachmentType).await?;
        // The peer may hang up first, having nothing more to say.
        let _ = session.disconnect().await;
        bail!("{sender} offered texts, Wi-Fi networks or other content qsctl can't receive yet");
    }

    session.respond(Status::Accept).await?;
    let saved = session.receive_files(&introduction.files, dir).await?;
    session.disconnect().await?;
    info!("Received {} file(s) from {sender}", saved.len());
    Ok(())
}

/// Summarises offered files for the log: the name of a single one, or how many.
fn describe_files(files: &[IncomingFile]) -> String {
    match files {
        [file] => file.name().to_owned(),
        files => format!("{} files", files.len()),
    }
}

async fn find_peer(endpoint_id: &str) -> anyhow::Result<Peer> {
    info!("Scanning for Quick Share devices...");
    Peer::find(endpoint_id, DISCOVERY_TIMEOUT)
        .await
        .context("discovery failed")?
        .with_context(|| format!("no Quick Share device with ID {endpoint_id} found"))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;
    use tokio::task;

    use super::*;

    /// Sends `files` the way `send` does, to the receiver listening at `addr`.
    async fn send_to(addr: std::net::SocketAddr, files: &[OutgoingFile]) -> anyhow::Result<()> {
        let local = Endpoint::local("sender", DeviceType::Phone);
        let connection = Connection::open(addr, &local).await?.secure().await?;
        let mut session = Session::start(connection).await?;
        session.send_files(files, |_, _| {}).await?;
        session.close().await
    }

    #[tokio::test(flavor = "local")]
    async fn sent_files_are_received() {
        let src = TempDir::new().unwrap();
        fs::write(src.path().join("a.txt"), b"first").unwrap();
        fs::write(src.path().join("b.bin"), vec![9; 3_000_000]).unwrap();
        let files =
            ["a.txt", "b.bin"].map(|name| OutgoingFile::from_path(src.path().join(name)).unwrap());
        let dest = TempDir::new().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dest_path = dest.path().to_owned();
        let receiver = task::spawn_local(async move {
            let (stream, _) = listener.accept().await?;
            receive_transfer(stream, &dest_path).await
        });

        // The sender returns once the receiver hangs up, so this also checks
        // the receiver disconnects rather than waiting for the sender to.
        Box::pin(time_limit(send_to(addr, &files))).await.unwrap();
        receiver.await.unwrap().unwrap();
        assert_eq!(fs::read(dest.path().join("a.txt")).unwrap(), b"first");
        assert_eq!(
            fs::read(dest.path().join("b.bin")).unwrap(),
            vec![9; 3_000_000]
        );
    }

    /// Fails if `future` takes long enough to suggest one side waited for the
    /// other's timeout.
    async fn time_limit<T>(future: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
        tokio::time::timeout(Duration::from_secs(5), future)
            .await
            .context("took too long")?
    }

    #[tokio::test(flavor = "local")]
    async fn recv_requires_a_directory() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, b"").unwrap();
        let err = recv(&file, true, None).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("{} is not a directory", file.display())
        );
    }
}
