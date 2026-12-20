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

//! Endpoints: how a Quick Share device describes itself, both in its mDNS
//! advertisement and in the connection request it sends.

use std::fmt;

use bitfield_struct::{bitenum, bitfield};
use derive_more::Display;
use getter_methods::Getters;
use rand::RngExt;
use rand::distr::Alphanumeric;

/// A Quick Share device: this one, or a peer as it introduced itself.
#[derive(Debug, Clone, PartialEq, Eq, Getters)]
pub struct Endpoint {
    /// 4-character endpoint id. Devices pick a new one from time to time;
    /// qsctl picks one for each run.
    id: String,
    #[getters(skip)]
    name: Option<String>,
    #[getters(copy)]
    device_type: DeviceType,
}

impl Endpoint {
    pub fn new(id: impl Into<String>, name: Option<String>, device_type: DeviceType) -> Self {
        Self {
            id: id.into(),
            name,
            device_type,
        }
    }

    /// This device, named `name`, under a random id.
    pub fn local(name: impl Into<String>, device_type: DeviceType) -> Self {
        let id: String = rand::rng()
            .sample_iter(Alphanumeric)
            .filter(|b| !b.is_ascii_lowercase())
            .take(4)
            .map(char::from)
            .collect();
        Self::new(id, Some(name.into()), device_type)
    }

    /// Device name; absent for devices that hide it.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Encodes the endpoint info describing this endpoint, as advertised and
    /// sent in connection requests.
    pub fn info(&self) -> Vec<u8> {
        encode_endpoint_info(self.device_type, self.name())
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.name {
            Some(name) => write!(f, "{name} ({}, {})", self.device_type, self.id),
            None => write!(f, "hidden {} ({})", self.device_type, self.id),
        }
    }
}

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
pub fn parse_endpoint_info(info: &[u8]) -> Option<(DeviceType, Option<String>)> {
    let device_type = EndpointInfoHeader::from_bits(*info.first()?).device_type();

    let name = info.get(17).and_then(|&len| {
        let raw = info.get(18..18 + len as usize)?;
        String::from_utf8(raw.to_vec()).ok()
    });

    Some((device_type, name))
}

/// Encodes an endpoint info, the inverse of [`parse_endpoint_info`]. Without
/// a `name`, the header is marked hidden and no name follows.
///
/// `name` is truncated to the 255 bytes its length prefix can describe.
///
/// The header claims version 0, the original layout, which is exactly what is
/// written here: nothing follows the name. Peers advertise version 1, which may
/// allow extra fields after the name; claiming it would promise a layout we
/// don't produce, while version 0 should be accepted by any receiver. Version 0
/// is also what [NearDrop](https://github.com/grishka/NearDrop) sends to real
/// devices.
fn encode_endpoint_info(device_type: DeviceType, name: Option<&str>) -> Vec<u8> {
    let header = EndpointInfoHeader::new()
        .with_version(0)
        .with_hidden(name.is_none())
        .with_device_type(device_type);

    let mut info = vec![header.into_bits()];
    info.extend(rand::random::<[u8; 16]>());
    if let Some(name) = name {
        let name = &name[..name.floor_char_boundary(u8::MAX.into())];
        info.push(u8::try_from(name.len()).expect("name was truncated to 255 bytes"));
        info.extend_from_slice(name.as_bytes());
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn endpoint_info_round_trip() {
        let info = encode_endpoint_info(DeviceType::Laptop, Some("qsctl"));
        assert_eq!(
            parse_endpoint_info(&info),
            Some((DeviceType::Laptop, Some("qsctl".to_owned())))
        );
    }

    #[test]
    fn endpoint_info_truncates_long_names() {
        let name = "é".repeat(200);
        let info = encode_endpoint_info(DeviceType::Laptop, Some(&name));
        let (_, decoded) = parse_endpoint_info(&info).unwrap();
        assert_eq!(decoded.unwrap(), "é".repeat(127));
    }

    #[test]
    fn hidden_endpoint_info_round_trip() {
        let info = encode_endpoint_info(DeviceType::Tablet, None);
        assert_eq!(info.len(), 17);
        assert!(EndpointInfoHeader::from_bits(info[0]).hidden());
        assert_eq!(parse_endpoint_info(&info), Some((DeviceType::Tablet, None)));
    }

    #[test]
    fn local_endpoint_id_is_four_alphanumerics() {
        let local = Endpoint::local("qsctl", DeviceType::Laptop);
        assert_eq!(local.id().len(), 4);
        assert!(
            local
                .id()
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        );
    }

    #[test]
    fn endpoints_are_described() {
        let named = Endpoint::new("AB12", Some("Phone".to_owned()), DeviceType::Phone);
        assert_eq!(named.to_string(), "Phone (phone, AB12)");
        let hidden = Endpoint::new("AB12", None, DeviceType::Unknown);
        assert_eq!(hidden.to_string(), "hidden unknown (AB12)");
    }

    #[test]
    fn endpoint_info_hidden() {
        let mut info = vec![1 << 1 | 0x10];
        info.extend_from_slice(&[0xAA; 16]);
        assert_eq!(parse_endpoint_info(&info), Some((DeviceType::Phone, None)));
    }
}
