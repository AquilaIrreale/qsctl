#[allow(dead_code, reason = "not used until the send command lands")]
mod connection;
mod discovery;
mod endpoint;
#[allow(dead_code, reason = "not used until the send command lands")]
mod payload;
mod proto;
#[allow(dead_code, reason = "not used until the send command lands")]
mod sharing;

use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use discovery::Peer;
use tracing::info;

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
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().command {
        Command::ListPeers => list_peers(),
    }
}

fn list_peers() -> anyhow::Result<()> {
    info!("Scanning for Quick Share devices...");
    let peers = Peer::discover(Duration::from_secs(5)).context("discovery failed")?;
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
