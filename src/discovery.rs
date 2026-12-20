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

//! Quick Share over mDNS: discovering the peers that advertise themselves, and
//! advertising this device.
//!
//! Visible Quick Share receivers register a service of type
//! `_FC9F5ED42C8A._tcp.local.`. The instance name and the `n` TXT record are
//! URL-safe base64 blobs carrying the endpoint id and the endpoint info
//! (device type and name) respectively.

use std::collections::{HashMap, HashSet};
use std::net::{SocketAddr, SocketAddrV6};
use std::pin::pin;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD_INDIFFERENT as B64;
use futures_util::{Stream, StreamExt, future};
use getter_methods::Getters;
use mdns_sd::{IfKind, ResolvedService, ScopedIp, ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::time;
use tracing::warn;

use crate::endpoint::{DeviceType, parse_endpoint_info};

pub const SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";

/// Why a scan ended, which only happens if the mDNS daemon stops.
pub const SCAN_STOPPED: &str = "mDNS daemon stopped during discovery";

/// Most browsing events applied at once, when several are ready together.
const EVENT_BATCH: usize = 32;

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

    /// Browses the local network for Quick Share peers, yielding the visible
    /// ones, ordered by endpoint id, each time they change. Events that arrive
    /// together are applied together.
    ///
    /// Browsing stops when the stream is dropped. The stream only ends if the
    /// mDNS daemon stops.
    pub fn scan() -> anyhow::Result<impl Stream<Item = Vec<Self>> + Unpin> {
        let mdns = ServiceDaemon::new()?;
        let events = mdns.browse(SERVICE_TYPE)?.into_stream();
        let mut scan = Scan {
            mdns,
            peers: HashMap::new(),
            skipped: HashSet::new(),
        };
        Ok(events.ready_chunks(EVENT_BATCH).filter_map(move |events| {
            let changed = events
                .into_iter()
                .fold(false, |changed, event| scan.apply(event) | changed);
            future::ready(changed.then(|| scan.peers()))
        }))
    }

    /// Browses the local network for `timeout` and returns every Quick Share peer
    /// that was resolved and not withdrawn in the meantime.
    pub async fn discover(timeout: Duration) -> anyhow::Result<Vec<Self>> {
        let mut deadline = pin!(time::sleep(timeout));
        let peers = Self::scan()?
            .take_until(deadline.as_mut())
            .fold(Vec::new(), |_, peers| future::ready(peers))
            .await;
        if !deadline.is_elapsed() {
            bail!(SCAN_STOPPED);
        }
        Ok(peers)
    }

    /// Browses the local network until the peer with `endpoint_id` shows up,
    /// for at most `timeout`.
    pub async fn find(endpoint_id: &str, timeout: Duration) -> anyhow::Result<Option<Self>> {
        let wanted = |peers: Vec<Self>| {
            future::ready(
                peers
                    .into_iter()
                    .find(|peer| peer.endpoint_id == endpoint_id),
            )
        };
        match time::timeout(timeout, Self::scan()?.filter_map(wanted).next()).await {
            Ok(Some(peer)) => Ok(Some(peer)),
            Ok(None) => bail!(SCAN_STOPPED),
            Err(_elapsed) => Ok(None),
        }
    }
}

/// The state of a scan, which stops browsing when dropped.
struct Scan {
    mdns: ServiceDaemon,
    /// Peers by mDNS service full name.
    peers: HashMap<String, Peer>,
    /// Non-compliant services already warned about.
    skipped: HashSet<String>,
}

impl Scan {
    /// The peers currently visible, ordered by endpoint id.
    fn peers(&self) -> Vec<Peer> {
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

/// This device advertised as a visible Quick Share receiver, until dropped.
pub struct Advertisement {
    mdns: ServiceDaemon,
    fullname: String,
}

impl Advertisement {
    /// Advertises the endpoint `endpoint_id`, described by `endpoint_info`, as
    /// accepting connections on `port`.
    ///
    /// Only IPv4 addresses are advertised, matching a listener bound to IPv4.
    /// Listening on IPv6 too would need a dual-stack socket, whose setup
    /// differs between platforms.
    pub fn start(endpoint_id: &str, endpoint_info: &[u8], port: u16) -> anyhow::Result<Self> {
        let instance = B64.encode(encode_instance_name(endpoint_id)?);
        let info = B64.encode(endpoint_info);
        // A host name of our own, so as not to answer for the machine's.
        let host = format!("qsctl-{}.local.", endpoint_id.to_ascii_lowercase());
        let mut service = ServiceInfo::new(
            SERVICE_TYPE,
            &instance,
            &host,
            "",
            port,
            &[("n", &*info)][..],
        )?
        .enable_addr_auto();
        service.set_interfaces(vec![IfKind::IPv4]);
        let fullname = service.get_fullname().to_owned();

        let mdns = ServiceDaemon::new()?;
        mdns.register(service)?;
        Ok(Self { mdns, fullname })
    }
}

impl Drop for Advertisement {
    fn drop(&mut self) {
        let _ = self.mdns.unregister(&self.fullname);
        let _ = self.mdns.shutdown();
    }
}

/// Encodes the instance name for `endpoint_id`, the inverse of
/// [`parse_instance_name`].
fn encode_instance_name(endpoint_id: &str) -> anyhow::Result<[u8; 10]> {
    let id: [u8; 4] = endpoint_id
        .as_bytes()
        .try_into()
        .with_context(|| format!("endpoint id {endpoint_id:?} is not 4 bytes long"))?;
    let [a, b, c, d] = id;
    Ok([0x23, a, b, c, d, 0xFC, 0x9F, 0x5E, 0, 0])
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
    fn encoded_instance_name_parses_back() {
        let instance = B64.encode(encode_instance_name("XY9Z").unwrap());
        assert_eq!(parse_instance_name(&instance).unwrap(), "XY9Z");
    }

    #[test]
    fn instance_name_needs_a_four_byte_id() {
        let err = encode_instance_name("ABCDE").unwrap_err();
        assert_eq!(
            err.to_string(),
            r#"endpoint id "ABCDE" is not 4 bytes long"#
        );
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
