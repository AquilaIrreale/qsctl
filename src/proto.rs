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

//! Protocol buffer types generated from `third_party/nearby` by `build.rs`.

#[allow(dead_code, clippy::all, clippy::pedantic, rustdoc::all)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/protos.rs"));
}

/// Nearby Connections frames, exchanged on the raw connection.
pub use generated::location::nearby::connections;
/// Quick Share frames, carried as payloads over the secure channel.
pub use generated::nearby::sharing::service::proto as sharing;

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::connections::{ConnectionRequestFrame, OfflineFrame, V1Frame, v1_frame};

    #[test]
    fn offline_frame_round_trip() {
        let frame = OfflineFrame {
            version: Some(super::connections::offline_frame::Version::V1.into()),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::ConnectionRequest.into()),
                connection_request: Some(ConnectionRequestFrame {
                    endpoint_id: Some("AB12".to_owned()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        let decoded = OfflineFrame::decode(frame.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded, frame);
    }
}
