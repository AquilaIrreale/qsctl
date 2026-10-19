//! Nearby Connections transport: length-prefixed frames over TCP.
//!
//! Every frame is a 4-byte big-endian length followed by that many bytes. The
//! first frame a client sends is a plaintext [`OfflineFrame`] carrying a
//! connection request; the UKEY2 handshake follows on the same framing.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

use anyhow::{Context, bail};
use prost::Message;
use rand::Rng;

use crate::endpoint::{DeviceType, encode_endpoint_info};
use crate::proto::connections::{
    ConnectionRequestFrame, OfflineFrame, V1Frame, connection_request_frame::Medium, offline_frame,
    v1_frame,
};

/// Largest frame accepted from a peer.
const MAX_FRAME_LEN: usize = 5 * 1024 * 1024;

/// How this device introduces itself to peers.
#[derive(Debug, Clone)]
pub struct LocalEndpoint {
    /// 4-character endpoint id, freshly generated for each session.
    id: String,
    name: String,
    device_type: DeviceType,
}

impl LocalEndpoint {
    /// Creates an endpoint with a random id.
    pub fn new(name: impl Into<String>, device_type: DeviceType) -> Self {
        const ID_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut rng = rand::thread_rng();
        let id = (0..4)
            .map(|_| char::from(ID_CHARS[rng.gen_range(0..ID_CHARS.len())]))
            .collect();
        Self {
            id,
            name: name.into(),
            device_type,
        }
    }

    fn connection_request(&self) -> OfflineFrame {
        OfflineFrame {
            version: Some(offline_frame::Version::V1.into()),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::ConnectionRequest.into()),
                connection_request: Some(ConnectionRequestFrame {
                    endpoint_id: Some(self.id.clone()),
                    endpoint_name: Some(self.name.clone()),
                    endpoint_info: Some(encode_endpoint_info(self.device_type, &self.name)),
                    mediums: vec![Medium::WifiLan.into()],
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }
}

/// An open connection to a peer.
pub struct Connection {
    stream: TcpStream,
}

impl Connection {
    /// Connects to a peer and sends a connection request introducing `local`.
    pub fn open(addr: SocketAddr, local: &LocalEndpoint) -> anyhow::Result<Self> {
        let stream = TcpStream::connect(addr).with_context(|| format!("connecting to {addr}"))?;
        let mut connection = Self { stream };
        connection
            .write_message(&local.connection_request())
            .context("sending connection request")?;
        Ok(connection)
    }

    pub fn write_message(&mut self, message: &impl Message) -> anyhow::Result<()> {
        write_frame(&mut self.stream, &message.encode_to_vec())
    }

    pub fn read_message<M: Message + Default>(&mut self) -> anyhow::Result<M> {
        Ok(M::decode(read_frame(&mut self.stream)?.as_slice())?)
    }
}

fn write_frame(writer: &mut impl Write, frame: &[u8]) -> anyhow::Result<()> {
    if frame.len() > MAX_FRAME_LEN {
        bail!("frame of {} bytes exceeds {MAX_FRAME_LEN}", frame.len());
    }
    let len = u32::try_from(frame.len()).expect("MAX_FRAME_LEN fits in u32");
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(frame)?;
    Ok(())
}

fn read_frame(reader: &mut impl Read) -> anyhow::Result<Vec<u8>> {
    let mut len = [0; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME_LEN {
        bail!("peer sent a frame of {len} bytes, exceeding {MAX_FRAME_LEN}");
    }
    let mut frame = vec![0; len];
    reader.read_exact(&mut frame)?;
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"hello").unwrap();
        assert_eq!(buf, b"\0\0\0\x05hello");
        assert_eq!(read_frame(&mut buf.as_slice()).unwrap(), b"hello");
    }

    #[test]
    fn read_frame_rejects_oversized_length() {
        let len = u32::try_from(MAX_FRAME_LEN + 1).unwrap().to_be_bytes();
        assert!(read_frame(&mut len.as_slice()).is_err());
    }

    #[test]
    fn local_endpoint_id_is_four_alphanumerics() {
        let local = LocalEndpoint::new("qsctl", DeviceType::Laptop);
        assert_eq!(local.id.len(), 4);
        assert!(
            local
                .id
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        );
    }

    #[test]
    fn connection_request_introduces_local_endpoint() {
        let local = LocalEndpoint::new("qsctl", DeviceType::Laptop);
        let request = local
            .connection_request()
            .v1
            .unwrap()
            .connection_request
            .unwrap();
        assert_eq!(request.endpoint_id.as_deref(), Some(local.id.as_str()));
        assert_eq!(request.endpoint_name.as_deref(), Some("qsctl"));
        assert_eq!(request.mediums, [i32::from(Medium::WifiLan)]);
    }
}
