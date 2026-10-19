//! Protocol buffer types generated from `third_party/nearby` by `build.rs`.

#[allow(dead_code, clippy::all, clippy::pedantic)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/protos.rs"));
}

// Not used outside tests until the connection code lands.
#[allow(unused_imports)]
/// Nearby Connections frames, exchanged on the raw connection.
pub use generated::location::nearby::connections;
#[allow(unused_imports)]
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
