mod discovery;

use std::time::Duration;

use clap::{Parser, Subcommand};
use discovery::Peer;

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

fn main() {
    match Cli::parse().command {
        Command::ListPeers => list_peers(),
    }
}

fn list_peers() {
    eprintln!("Scanning for Quick Share devices...");
    let peers = Peer::discover(Duration::from_secs(5)).expect("discovery failed");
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
}
