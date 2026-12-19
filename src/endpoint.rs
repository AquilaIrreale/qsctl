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

//! Endpoint info: how a Quick Share device describes itself, both in its mDNS
//! advertisement and in the connection request it sends.

use bitfield_struct::{bitenum, bitfield};
use derive_more::Display;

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

/// Encodes a visible endpoint info, the inverse of [`parse_endpoint_info`].
///
/// `name` is truncated to the 255 bytes its length prefix can describe.
///
/// The header claims version 0, the original layout, which is exactly what is
/// written here: nothing follows the name. Peers advertise version 1, which may
/// allow extra fields after the name; claiming it would promise a layout we
/// don't produce, while version 0 should be accepted by any receiver. Version 0
/// is also what [NearDrop](https://github.com/grishka/NearDrop) sends to real
/// devices.
pub fn encode_endpoint_info(device_type: DeviceType, name: &str) -> Vec<u8> {
    let header = EndpointInfoHeader::new()
        .with_version(0)
        .with_device_type(device_type);
    let name = &name[..name.floor_char_boundary(u8::MAX.into())];

    let mut info = vec![header.into_bits()];
    info.extend(rand::random::<[u8; 16]>());
    info.push(u8::try_from(name.len()).expect("name was truncated to 255 bytes"));
    info.extend_from_slice(name.as_bytes());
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
        let info = encode_endpoint_info(DeviceType::Laptop, "qsctl");
        assert_eq!(
            parse_endpoint_info(&info),
            Some((DeviceType::Laptop, Some("qsctl".to_owned())))
        );
    }

    #[test]
    fn endpoint_info_truncates_long_names() {
        let name = "é".repeat(200);
        let info = encode_endpoint_info(DeviceType::Laptop, &name);
        let (_, decoded) = parse_endpoint_info(&info).unwrap();
        assert_eq!(decoded.unwrap(), "é".repeat(127));
    }

    #[test]
    fn endpoint_info_hidden() {
        let mut info = vec![1 << 1 | 0x10];
        info.extend_from_slice(&[0xAA; 16]);
        assert_eq!(parse_endpoint_info(&info), Some((DeviceType::Phone, None)));
    }
}
