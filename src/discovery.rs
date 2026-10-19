//! Discovery of Quick Share peers advertising themselves over mDNS.
//!
//! Visible Quick Share receivers register a service of type
//! `_FC9F5ED42C8A._tcp.local.`. The instance name and the `n` TXT record are
//! URL-safe base64 blobs carrying the endpoint id and the endpoint info
//! (device type and name) respectively.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD_INDIFFERENT as B64;
use bitfield_struct::{bitenum, bitfield};
use derive_more::Display;
use getter_methods::Getters;
use mdns_sd::{RecvTimeoutError, ResolvedService, ScopedIp, ServiceDaemon, ServiceEvent};
use tracing::warn;

pub const SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";

#[bitenum]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Display)]
#[display(rename_all = "lowercase")]
#[repr(u8)]
pub enum DeviceType {
    #[fallback]
    Unknown = 0,
    Phone = 1,
    Tablet = 2,
    Laptop = 3,
}

#[derive(Debug, Clone, Getters)]
pub struct Peer {
    /// 4-character endpoint id taken from the mDNS instance name.
    endpoint_id: String,
    #[getters(skip)]
    name: Option<String>,
    #[getters(copy)]
    device_type: DeviceType,
    addresses: Vec<IpAddr>,
    port: u16,
}

impl Peer {
    /// Advertised device name; absent for peers that hide their identity.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Browses the local network for `timeout` and returns every Quick Share peer
    /// that was resolved and not withdrawn in the meantime.
    pub fn discover(timeout: Duration) -> anyhow::Result<Vec<Self>> {
        let mdns = ServiceDaemon::new()?;
        let receiver = mdns.browse(SERVICE_TYPE)?;

        let mut peers: HashMap<String, Peer> = HashMap::new();
        let mut skipped: HashSet<String> = HashSet::new();
        let deadline = Instant::now() + timeout;

        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            match receiver.recv_timeout(remaining) {
                Ok(ServiceEvent::ServiceResolved(service)) => match Peer::try_from(&*service) {
                    Ok(peer) => {
                        peers.insert(service.get_fullname().to_owned(), peer);
                    }
                    Err(err) => {
                        if skipped.insert(service.get_fullname().to_owned()) {
                            warn!(
                                service = service.get_fullname(),
                                "skipping non-compliant Quick Share service: {err:#}"
                            );
                        }
                    }
                },
                Ok(ServiceEvent::ServiceRemoved(_, fullname)) => {
                    peers.remove(&fullname);
                }
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => {
                    bail!("mDNS daemon stopped during discovery")
                }
            }
        }

        let _ = mdns.stop_browse(SERVICE_TYPE);
        let _ = mdns.shutdown();

        let mut peers: Vec<Peer> = peers.into_values().collect();
        peers.sort_by(|a, b| a.endpoint_id.cmp(&b.endpoint_id));
        Ok(peers)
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

        let mut addresses: Vec<IpAddr> = service
            .get_addresses()
            .iter()
            .map(ScopedIp::to_ip_addr)
            .collect();
        addresses.sort();

        Ok(Peer {
            endpoint_id,
            name,
            device_type,
            addresses,
            port: service.get_port(),
        })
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

/// First byte of the endpoint info.
#[bitfield(u8, order = Msb)]
struct EndpointInfoHeader {
    #[bits(3)]
    version: u8,
    hidden: bool,
    #[bits(3)]
    device_type: DeviceType,
    #[bits(1)]
    __: u8,
}

/// Decodes the endpoint info: an [`EndpointInfoHeader`], 16 bytes of
/// salt/metadata key, then an optional length-prefixed UTF-8 device name.
fn parse_endpoint_info(info: &[u8]) -> Option<(DeviceType, Option<String>)> {
    let device_type = EndpointInfoHeader::from_bits(*info.first()?).device_type();

    let name = info.get(17).and_then(|&len| {
        let raw = info.get(18..18 + len as usize)?;
        String::from_utf8(raw.to_vec()).ok()
    });

    Some((device_type, name))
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

    #[test]
    fn endpoint_info_with_name() {
        let mut info = vec![3 << 1];
        info.extend_from_slice(&[0xAA; 16]);
        info.push(5);
        info.extend_from_slice(b"Pixel");
        assert_eq!(
            parse_endpoint_info(&info),
            Some((DeviceType::Laptop, Some("Pixel".to_owned())))
        );
    }

    #[test]
    fn endpoint_info_hidden() {
        let mut info = vec![1 << 1 | 0x10];
        info.extend_from_slice(&[0xAA; 16]);
        assert_eq!(parse_endpoint_info(&info), Some((DeviceType::Phone, None)));
    }
}
