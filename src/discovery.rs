//! Discovery of Quick Share peers advertising themselves over mDNS.
//!
//! Visible Quick Share receivers register a service of type
//! `_FC9F5ED42C8A._tcp.local.`. The instance name and the `n` TXT record are
//! URL-safe base64 blobs carrying the endpoint id and the endpoint info
//! (device type and name) respectively.

use std::collections::{HashMap, HashSet};
use std::net::{SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD_INDIFFERENT as B64;
use getter_methods::Getters;
use mdns_sd::{Receiver, RecvTimeoutError, ResolvedService, ScopedIp, ServiceDaemon, ServiceEvent};
use tracing::warn;

use crate::endpoint::{DeviceType, parse_endpoint_info};

pub const SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";

#[derive(Debug, Clone, PartialEq, Eq, Getters)]
pub struct Peer {
    /// 4-character endpoint id taken from the mDNS instance name.
    endpoint_id: String,
    #[getters(skip)]
    name: Option<String>,
    #[getters(copy)]
    device_type: DeviceType,
    /// mDNS host name, which unlike the endpoint id stays the same over time.
    hostname: String,
    /// Addresses to connect to, IPv4 first. Link-local IPv6 addresses carry the
    /// interface they were found on, without which they can't be reached.
    addresses: Vec<SocketAddr>,
}

impl Peer {
    /// Advertised device name; absent for peers that hide their identity.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Browses the local network for `timeout` and returns every Quick Share peer
    /// that was resolved and not withdrawn in the meantime.
    pub fn discover(timeout: Duration) -> anyhow::Result<Vec<Self>> {
        let mut scan = Scan::start()?;
        let deadline = Instant::now() + timeout;
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            scan.update(remaining)?;
        }
        Ok(scan.peers())
    }

    /// Browses the local network until the peer with `endpoint_id` shows up,
    /// for at most `timeout`.
    pub fn find(endpoint_id: &str, timeout: Duration) -> anyhow::Result<Option<Self>> {
        let mut scan = Scan::start()?;
        let deadline = Instant::now() + timeout;
        loop {
            let peer = scan
                .peers()
                .into_iter()
                .find(|peer| peer.endpoint_id == endpoint_id);
            if peer.is_some() {
                return Ok(peer);
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(None);
            };
            scan.update(remaining)?;
        }
    }
}

/// An ongoing scan for Quick Share peers, stopped when dropped.
pub struct Scan {
    mdns: ServiceDaemon,
    events: Receiver<ServiceEvent>,
    /// Peers by mDNS service full name.
    peers: HashMap<String, Peer>,
    /// Non-compliant services already warned about.
    skipped: HashSet<String>,
}

impl Scan {
    pub fn start() -> anyhow::Result<Self> {
        let mdns = ServiceDaemon::new()?;
        let events = mdns.browse(SERVICE_TYPE)?;
        Ok(Self {
            mdns,
            events,
            peers: HashMap::new(),
            skipped: HashSet::new(),
        })
    }

    /// Waits up to `timeout` for the set of peers to change, returning whether
    /// it did. News that arrived together with the change is applied too.
    pub fn update(&mut self, timeout: Duration) -> anyhow::Result<bool> {
        let deadline = Instant::now() + timeout;
        loop {
            match self
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(event) => {
                    if self.apply(event) {
                        while let Ok(event) = self.events.try_recv() {
                            self.apply(event);
                        }
                        return Ok(true);
                    }
                }
                Err(RecvTimeoutError::Timeout) => return Ok(false),
                Err(RecvTimeoutError::Disconnected) => {
                    bail!("mDNS daemon stopped during discovery")
                }
            }
        }
    }

    /// The peers currently visible, ordered by endpoint id.
    pub fn peers(&self) -> Vec<Peer> {
        let mut peers: Vec<Peer> = self.peers.values().cloned().collect();
        peers.sort_by(|a, b| a.endpoint_id.cmp(&b.endpoint_id));
        peers
    }

    /// Applies one browsing event, returning whether the set of peers changed.
    fn apply(&mut self, event: ServiceEvent) -> bool {
        match event {
            ServiceEvent::ServiceResolved(service) => match Peer::try_from(&*service) {
                Ok(peer) => {
                    let previous = self.peers.insert(service.get_fullname().to_owned(), peer);
                    previous.as_ref() != self.peers.get(service.get_fullname())
                }
                Err(err) => {
                    if self.skipped.insert(service.get_fullname().to_owned()) {
                        warn!(
                            service = service.get_fullname(),
                            "skipping non-compliant Quick Share service: {err:#}"
                        );
                    }
                    false
                }
            },
            ServiceEvent::ServiceRemoved(_, fullname) => self.peers.remove(&fullname).is_some(),
            _ => false,
        }
    }
}

impl Drop for Scan {
    fn drop(&mut self) {
        let _ = self.mdns.stop_browse(SERVICE_TYPE);
        let _ = self.mdns.shutdown();
    }
}

/// Fails if the service is not a Quick Share peer.
impl TryFrom<&ResolvedService> for Peer {
    type Error = anyhow::Error;

    fn try_from(service: &ResolvedService) -> anyhow::Result<Self> {
        let instance = service
            .get_fullname()
            .strip_suffix(SERVICE_TYPE)
            .and_then(|name| name.strip_suffix('.'))
            .context("service is not of the Quick Share type")?;
        let endpoint_id =
            parse_instance_name(instance).context("not a Quick Share instance name")?;

        let (device_type, name) = service
            .get_property_val_str("n")
            .and_then(|n| B64.decode(n).ok())
            .and_then(|info| parse_endpoint_info(&info))
            .unwrap_or((DeviceType::Unknown, None));

        let port = service.get_port();
        let mut addresses: Vec<SocketAddr> = service
            .get_addresses()
            .iter()
            .map(|ip| socket_addr(ip, port))
            .collect();
        addresses.sort();

        Ok(Peer {
            endpoint_id,
            name,
            device_type,
            hostname: service.get_hostname().to_owned(),
            addresses,
        })
    }
}

/// Joins `ip` and `port`, keeping the interface of a link-local IPv6 address.
fn socket_addr(ip: &ScopedIp, port: u16) -> SocketAddr {
    match ip {
        ScopedIp::V6(v6) if v6.addr().is_unicast_link_local() => {
            SocketAddrV6::new(*v6.addr(), port, 0, v6.scope_id().index).into()
        }
        ip => (ip.to_ip_addr(), port).into(),
    }
}

/// Decodes the instance name, which is exactly 10 bytes matching
/// `[0x23, id @ .., 0xFC, 0x9F, 0x5E, _, _]`:
///
/// - `0x23` (1 byte): the PCP (Nearby Connections strategy), `P2P_POINT_TO_POINT`.
/// - `id` (4 bytes): the endpoint id, returned as a string.
/// - `0xFC, 0x9F, 0x5E` (3 bytes): the service id hash, i.e. the first three
///   bytes of SHA-256("NearbySharing").
/// - `_, _` (2 bytes): reserved, ignored.
fn parse_instance_name(instance: &str) -> anyhow::Result<String> {
    let bytes: [u8; 10] = B64
        .decode(instance)?
        .try_into()
        .map_err(|bytes: Vec<u8>| anyhow!("expected 10 bytes, got {}", bytes.len()))?;
    match bytes {
        [0x23, id @ .., 0xFC, 0x9F, 0x5E, _, _] => Ok(String::from_utf8(id.to_vec())?),
        [0x23, .., a, b, c, _, _] => bail!("unexpected service id hash {:02x?}", [a, b, c]),
        [pcp, ..] => bail!("unexpected PCP {pcp:#04x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_name_round_trip() {
        let mut raw = vec![0x23];
        raw.extend_from_slice(b"AB12");
        raw.extend_from_slice(&[0xFC, 0x9F, 0x5E]);
        raw.extend_from_slice(&[0, 0]);
        let instance = B64.encode(&raw);
        assert_eq!(parse_instance_name(&instance).unwrap(), "AB12");
    }

    #[test]
    fn instance_name_rejects_other_services() {
        let mut raw = vec![0x23];
        raw.extend_from_slice(b"AB12");
        raw.extend_from_slice(&[0, 0, 0, 0, 0]);
        let err = parse_instance_name(&B64.encode(&raw)).unwrap_err();
        assert_eq!(err.to_string(), "unexpected service id hash [00, 00, 00]");
    }

    #[test]
    fn instance_name_rejects_other_pcp() {
        let mut raw = vec![0x24];
        raw.extend_from_slice(b"AB12");
        raw.extend_from_slice(&[0xFC, 0x9F, 0x5E, 0, 0]);
        let err = parse_instance_name(&B64.encode(&raw)).unwrap_err();
        assert_eq!(err.to_string(), "unexpected PCP 0x24");
    }
}
