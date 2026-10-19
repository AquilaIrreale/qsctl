//! Nearby Connections transport: length-prefixed frames over TCP.
//!
//! Every frame is a 4-byte big-endian length followed by that many bytes. The
//! first frame a client sends is a plaintext [`OfflineFrame`] carrying a
//! connection request; the UKEY2 handshake follows on the same framing. Both
//! sides then exchange plaintext connection responses, and every later frame is
//! encrypted with the D2D keys the handshake derived.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

use anyhow::{Context, anyhow, bail};
use crypto_provider_rustcrypto::RustCrypto;
use prost::Message;
use rand::Rng;
use ukey2_connections::{
    D2DConnectionContextV1, D2DHandshakeContext, HandleMessageError, HandshakeImplementation,
    InitiatorD2DHandshakeContext, NextProtocol,
};

use crate::endpoint::{DeviceType, encode_endpoint_info};
use crate::proto::connections::{
    ConnectionRequestFrame, ConnectionResponseFrame, OfflineFrame, OsInfo, V1Frame,
    connection_request_frame::Medium, connection_response_frame::ResponseStatus, offline_frame,
    os_info::OsType, v1_frame,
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

    /// Runs the UKEY2 handshake as the initiator, then exchanges connection
    /// responses: the peer's first, accepting the connection, then ours.
    pub fn secure(mut self) -> anyhow::Result<SecureConnection> {
        let mut handshake = InitiatorD2DHandshakeContext::<RustCrypto>::new(
            HandshakeImplementation::PublicKeyInProtobuf,
            vec![NextProtocol::Aes256CbcHmacSha256],
        );

        let client_init = handshake
            .get_next_handshake_message()
            .context("no UKEY2 client init to send")?;
        write_frame(&mut self.stream, &client_init).context("sending UKEY2 client init")?;
        let server_init = read_frame(&mut self.stream).context("receiving UKEY2 server init")?;
        if let Err(err) = handshake.handle_handshake_message(&server_init) {
            if let HandleMessageError::ErrorMessage(alert) = &err {
                let _ = write_frame(&mut self.stream, alert);
            }
            bail!("UKEY2 server init rejected: {err}");
        }
        let client_finished = handshake
            .get_next_handshake_message()
            .context("no UKEY2 client finished to send")?;
        write_frame(&mut self.stream, &client_finished).context("sending UKEY2 client finished")?;

        let auth_string = handshake
            .completed_handshake()?
            .auth_string::<RustCrypto>()
            .derive_array()
            .context("deriving UKEY2 auth string")?;
        let context = handshake.to_connection_context()?;

        let response: OfflineFrame = self
            .read_message()
            .context("receiving connection response")?;
        let status = response
            .v1
            .and_then(|v1| v1.connection_response)
            .and_then(|response| response.response)
            .map(ResponseStatus::try_from);
        match status {
            Some(Ok(ResponseStatus::Accept)) => {}
            Some(Ok(status)) => bail!("peer answered the connection with {status:?}"),
            Some(Err(_)) | None => bail!("peer sent no valid connection response"),
        }
        self.write_message(&connection_response())
            .context("sending connection response")?;

        Ok(SecureConnection {
            stream: self.stream,
            context,
            auth_string,
        })
    }
}

/// A connection past the handshake, whose frames are encrypted.
pub struct SecureConnection {
    stream: TcpStream,
    context: D2DConnectionContextV1,
    auth_string: [u8; 32],
}

impl SecureConnection {
    /// Secret shared by both ends of the handshake, from which the PIN shown to
    /// users is derived.
    pub fn auth_string(&self) -> &[u8; 32] {
        &self.auth_string
    }

    pub fn write_message(&mut self, message: &impl Message) -> anyhow::Result<()> {
        let frame = self
            .context
            .encode_message_to_peer::<RustCrypto>(&message.encode_to_vec(), None::<&[u8]>);
        write_frame(&mut self.stream, &frame)
    }

    pub fn read_message<M: Message + Default>(&mut self) -> anyhow::Result<M> {
        let frame = read_frame(&mut self.stream)?;
        let message = self
            .context
            .decode_message_from_peer::<RustCrypto>(&frame, None::<&[u8]>)
            .map_err(|err| anyhow!("decrypting frame: {err}"))?;
        Ok(M::decode(message.as_slice())?)
    }
}

fn connection_response() -> OfflineFrame {
    OfflineFrame {
        version: Some(offline_frame::Version::V1.into()),
        v1: Some(V1Frame {
            r#type: Some(v1_frame::FrameType::ConnectionResponse.into()),
            connection_response: Some(ConnectionResponseFrame {
                response: Some(ResponseStatus::Accept.into()),
                os_info: Some(OsInfo {
                    r#type: Some(OsType::Linux.into()),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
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
    use std::net::TcpListener;
    use std::thread::{self, JoinHandle};

    use ukey2_connections::ServerD2DHandshakeContext;

    use super::*;

    struct Responded {
        request: OfflineFrame,
        auth_string: [u8; 32],
        response: OfflineFrame,
    }

    /// Plays the receiving side: answers the handshake with `response`, then
    /// echoes back one encrypted message.
    fn spawn_responder(
        response: OfflineFrame,
    ) -> (SocketAddr, JoinHandle<anyhow::Result<Responded>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let responder = thread::spawn(move || {
            let (mut stream, _) = listener.accept()?;
            let request = OfflineFrame::decode(read_frame(&mut stream)?.as_slice())?;

            let mut handshake = ServerD2DHandshakeContext::<RustCrypto>::new(
                HandshakeImplementation::PublicKeyInProtobuf,
                &[NextProtocol::Aes256CbcHmacSha256],
            );
            handshake.handle_handshake_message(&read_frame(&mut stream)?)?;
            write_frame(
                &mut stream,
                &handshake.get_next_handshake_message().unwrap(),
            )?;
            handshake.handle_handshake_message(&read_frame(&mut stream)?)?;
            let auth_string = handshake
                .completed_handshake()?
                .auth_string::<RustCrypto>()
                .derive_array()
                .unwrap();
            let mut context = handshake.to_connection_context()?;

            write_frame(&mut stream, &response.encode_to_vec())?;
            let response = OfflineFrame::decode(read_frame(&mut stream)?.as_slice())?;

            let message = context
                .decode_message_from_peer::<RustCrypto>(&read_frame(&mut stream)?, None::<&[u8]>)
                .map_err(|err| anyhow!("{err}"))?;
            let echo = context.encode_message_to_peer::<RustCrypto>(&message, None::<&[u8]>);
            write_frame(&mut stream, &echo)?;

            Ok(Responded {
                request,
                auth_string,
                response,
            })
        });
        (addr, responder)
    }

    #[test]
    fn secure_connection_with_responder() {
        let (addr, responder) = spawn_responder(connection_response());
        let local = LocalEndpoint::new("qsctl", DeviceType::Laptop);
        let mut connection = Connection::open(addr, &local).unwrap().secure().unwrap();

        let message = local.connection_request();
        connection.write_message(&message).unwrap();
        assert_eq!(connection.read_message::<OfflineFrame>().unwrap(), message);

        let responded = responder.join().unwrap().unwrap();
        let request = responded.request.v1.unwrap().connection_request.unwrap();
        assert_eq!(request.endpoint_id.as_deref(), Some(local.id.as_str()));
        assert_eq!(request.endpoint_name.as_deref(), Some("qsctl"));
        assert_eq!(&responded.auth_string, connection.auth_string());
        assert_eq!(responded.response, connection_response());
    }

    #[test]
    fn secure_fails_when_peer_rejects() {
        let mut rejection = connection_response();
        rejection
            .v1
            .as_mut()
            .unwrap()
            .connection_response
            .as_mut()
            .unwrap()
            .response = Some(ResponseStatus::Reject.into());
        let (addr, _responder) = spawn_responder(rejection);
        let local = LocalEndpoint::new("qsctl", DeviceType::Laptop);
        let err = Connection::open(addr, &local)
            .unwrap()
            .secure()
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "peer answered the connection with Reject");
    }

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
