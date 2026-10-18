mod discovery;

use std::time::Duration;

use discovery::Peer;

fn main() {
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
