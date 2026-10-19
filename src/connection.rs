//! Nearby Connections transport: length-prefixed frames over TCP.
//!
//! Every frame is a 4-byte big-endian length followed by that many bytes. The
//! first frame a client sends is a plaintext [`OfflineFrame`] carrying a
//! connection request; the UKEY2 handshake follows on the same framing. Both
//! sides then exchange plaintext connection responses, and every later frame is
//! encrypted with the D2D keys the handshake derived.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use crypto_provider_rustcrypto::RustCrypto;
use prost::Message;
use rand::Rng;
use rand::distributions::Alphanumeric;
use tracing::debug;
use ukey2_connections::{
    D2DConnectionContextV1, D2DHandshakeContext, HandleMessageError, HandshakeImplementation,
    InitiatorD2DHandshakeContext, NextProtocol,
};

use crate::endpoint::{DeviceType, encode_endpoint_info};
use crate::payload::{Reassembler, bytes_payload, file_chunk, file_end};
use crate::proto::connections::{
    ConnectionRequestFrame, ConnectionResponseFrame, DisconnectionFrame, KeepAliveFrame,
    OfflineFrame, OsInfo, V1Frame, connection_request_frame::Medium,
    connection_response_frame::ResponseStatus, offline_frame, os_info::OsType, v1_frame,
};

/// Largest frame accepted from a peer.
const MAX_FRAME_LEN: usize = 5 * 1024 * 1024;

/// Size of the chunks files are sent in.
const FILE_CHUNK_LEN: u64 = 512 * 1024;

/// How long [`SecureConnection::close`] waits for the peer to hang up.
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(30);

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
        let id = rand::thread_rng()
            .sample_iter(Alphanumeric)
            .filter(|b| !b.is_ascii_lowercase())
            .take(4)
            .map(char::from)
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
#[derive(Debug)]
pub struct Connection {
    stream: TcpStream,
}

impl Connection {
    /// Connects to the first of `addrs` that accepts, and sends a connection
    /// request introducing `local`.
    pub fn open(addrs: impl ToSocketAddrs, local: &LocalEndpoint) -> anyhow::Result<Self> {
        let stream = TcpStream::connect(addrs)?;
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
            reassembler: Reassembler::default(),
            pending: VecDeque::new(),
        })
    }
}

/// A connection past the handshake, whose frames are encrypted.
pub struct SecureConnection {
    stream: TcpStream,
    context: D2DConnectionContextV1,
    auth_string: [u8; 32],
    reassembler: Reassembler,
    /// Bytes payloads received while sending a file, not yet returned by
    /// [`receive_bytes`](Self::receive_bytes).
    pending: VecDeque<Vec<u8>>,
}

/// The peer closed the connection, by a disconnection frame or by dropping it.
#[derive(Debug, thiserror::Error)]
#[error("peer closed the connection")]
pub struct PeerClosed;

/// Whether [`SecureConnection::send_file`] sent the whole file.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum FileTransfer {
    Complete,
    /// The peer sent a bytes payload meanwhile, which
    /// [`SecureConnection::receive_bytes`] returns next.
    Interrupted,
}

/// Shows only the stream: the keys are redacted upstream anyway, and buffered
/// payloads can be megabytes long.
impl fmt::Debug for SecureConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureConnection")
            .field("stream", &self.stream)
            .finish_non_exhaustive()
    }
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
        write_frame(&mut self.stream, &frame).map_err(peer_closed)
    }

    pub fn read_message<M: Message + Default>(&mut self) -> anyhow::Result<M> {
        let frame = read_frame(&mut self.stream).map_err(peer_closed)?;
        let message = self
            .context
            .decode_message_from_peer::<RustCrypto>(&frame, None::<&[u8]>)
            .map_err(|err| anyhow!("decrypting frame: {err}"))?;
        Ok(M::decode(message.as_slice())?)
    }

    /// Sends `data` as a bytes payload with a random id.
    pub fn send_bytes(&mut self, data: &[u8]) -> anyhow::Result<()> {
        for frame in bytes_payload(rand::random(), data) {
            self.write_message(&frame)?;
        }
        Ok(())
    }

    /// Returns the next complete bytes payload from the peer, answering
    /// keep-alives on the way. Fails with [`PeerClosed`] if the peer hangs up.
    pub fn receive_bytes(&mut self) -> anyhow::Result<Vec<u8>> {
        if let Some(data) = self.pending.pop_front() {
            return Ok(data);
        }
        loop {
            let frame = self.read_message()?;
            if let Some(data) = self.handle_frame(frame)? {
                return Ok(data);
            }
        }
    }

    /// Sends the first `size` bytes of `contents` as file payload `id`, calling
    /// `on_chunk` with the length of each chunk once it is sent.
    ///
    /// Between chunks, frames that arrived meanwhile are handled without
    /// waiting for more. Should one complete a bytes payload, such as a
    /// cancellation, sending stops and [`FileTransfer::Interrupted`] is returned.
    pub fn send_file(
        &mut self,
        id: i64,
        contents: impl Read,
        size: u64,
        mut on_chunk: impl FnMut(u64),
    ) -> anyhow::Result<FileTransfer> {
        // Sizes travel as int64, which the frame builders rely on.
        i64::try_from(size).context("file too large")?;
        let mut contents = contents.take(size);
        let mut offset = 0;
        loop {
            let mut body = Vec::new();
            (&mut contents)
                .take(FILE_CHUNK_LEN)
                .read_to_end(&mut body)?;
            if body.is_empty() {
                break;
            }
            let len = body.len() as u64;
            self.write_message(&file_chunk(id, size, offset, body))?;
            offset += len;
            on_chunk(len);

            self.handle_arrived_frames()?;
            if !self.pending.is_empty() {
                return Ok(FileTransfer::Interrupted);
            }
        }
        if offset != size {
            bail!("file shrank while sending: read {offset} of {size} bytes");
        }
        self.write_message(&file_end(id, size))?;
        Ok(FileTransfer::Complete)
    }

    /// Waits for the peer to hang up, answering keep-alives meanwhile, then
    /// closes the connection. If the peer stays connected for
    /// [`DISCONNECT_TIMEOUT`], sends it a disconnection frame first.
    pub fn close(self) -> anyhow::Result<()> {
        self.close_within(DISCONNECT_TIMEOUT)
    }

    fn close_within(mut self, timeout: Duration) -> anyhow::Result<()> {
        let deadline = Instant::now() + timeout;
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            self.stream.set_read_timeout(Some(remaining))?;
            let handled = self
                .read_message()
                .and_then(|frame| self.handle_frame(frame));
            match handled {
                Ok(Some(_)) => debug!("ignoring payload while closing"),
                Ok(None) => {}
                Err(err) if err.is::<PeerClosed>() => return Ok(()),
                Err(err) => match err.downcast_ref::<io::Error>().map(io::Error::kind) {
                    Some(io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => break,
                    _ => return Err(err),
                },
            }
        }

        debug!("peer did not hang up, disconnecting");
        self.write_message(&disconnection())?;
        self.stream.shutdown(Shutdown::Both)?;
        Ok(())
    }

    /// Handles one incoming frame, returning a bytes payload it completes.
    fn handle_frame(&mut self, frame: OfflineFrame) -> anyhow::Result<Option<Vec<u8>>> {
        use v1_frame::FrameType;

        let v1 = frame.v1.context("frame without v1 content")?;
        match v1.r#type.map(FrameType::try_from) {
            Some(Ok(FrameType::PayloadTransfer)) => {
                let transfer = v1
                    .payload_transfer
                    .context("payload transfer frame without payload")?;
                return self.reassembler.accept(transfer);
            }
            Some(Ok(FrameType::KeepAlive)) => self.answer_keep_alive(v1.keep_alive)?,
            Some(Ok(FrameType::Disconnection)) => return Err(PeerClosed.into()),
            frame_type => debug!(?frame_type, "ignoring frame"),
        }
        Ok(None)
    }

    /// Handles the frames that already arrived, queueing completed payloads.
    fn handle_arrived_frames(&mut self) -> anyhow::Result<()> {
        while self.has_arrived()? {
            let frame = self.read_message()?;
            if let Some(data) = self.handle_frame(frame)? {
                self.pending.push_back(data);
            }
        }
        Ok(())
    }

    /// Whether data from the peer is waiting to be read, or it hung up.
    fn has_arrived(&self) -> io::Result<bool> {
        self.stream.set_nonblocking(true)?;
        let peeked = self.stream.peek(&mut [0]);
        self.stream.set_nonblocking(false)?;
        match peeked {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn answer_keep_alive(&mut self, keep_alive: Option<KeepAliveFrame>) -> anyhow::Result<()> {
        let keep_alive = keep_alive.unwrap_or_default();
        if keep_alive.ack == Some(true) {
            return Ok(());
        }
        self.write_message(&keep_alive_ack(keep_alive.seq_num))
    }
}

/// Turns I/O errors meaning the peer went away into [`PeerClosed`].
fn peer_closed(err: anyhow::Error) -> anyhow::Error {
    match err.downcast_ref::<io::Error>().map(io::Error::kind) {
        Some(
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted,
        ) => PeerClosed.into(),
        _ => err,
    }
}

fn disconnection() -> OfflineFrame {
    OfflineFrame {
        version: Some(offline_frame::Version::V1.into()),
        v1: Some(V1Frame {
            r#type: Some(v1_frame::FrameType::Disconnection.into()),
            disconnection: Some(DisconnectionFrame::default()),
            ..Default::default()
        }),
    }
}

fn keep_alive_ack(seq_num: Option<u32>) -> OfflineFrame {
    OfflineFrame {
        version: Some(offline_frame::Version::V1.into()),
        v1: Some(V1Frame {
            r#type: Some(v1_frame::FrameType::KeepAlive.into()),
            keep_alive: Some(KeepAliveFrame {
                ack: Some(true),
                seq_num,
            }),
            ..Default::default()
        }),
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

/// A scripted receiving side to test the client against, over localhost.
#[cfg(test)]
pub mod testing {
    use std::net::{SocketAddr, TcpListener};
    use std::thread::{self, JoinHandle};

    use ukey2_connections::ServerD2DHandshakeContext;

    use super::*;
    use crate::proto::connections::payload_transfer_frame::{
        payload_chunk::Flags, payload_header::PayloadType,
    };

    /// What the peer saw and derived while the connection was set up.
    pub struct PeerView {
        pub request: OfflineFrame,
        pub auth_string: [u8; 32],
        pub response: OfflineFrame,
    }

    /// The receiving side's end of a secured test connection.
    pub struct Peer {
        stream: TcpStream,
        context: D2DConnectionContextV1,
    }

    impl Peer {
        pub fn send(&mut self, frame: &OfflineFrame) -> anyhow::Result<()> {
            let message = self
                .context
                .encode_message_to_peer::<RustCrypto>(&frame.encode_to_vec(), None::<&[u8]>);
            write_frame(&mut self.stream, &message)
        }

        pub fn receive(&mut self) -> anyhow::Result<OfflineFrame> {
            let message = self
                .context
                .decode_message_from_peer::<RustCrypto>(
                    &read_frame(&mut self.stream)?,
                    None::<&[u8]>,
                )
                .map_err(|err| anyhow!("{err}"))?;
            Ok(OfflineFrame::decode(message.as_slice())?)
        }

        /// Sends `data` as a bytes payload.
        pub fn send_bytes(&mut self, data: &[u8]) -> anyhow::Result<()> {
            for frame in bytes_payload(1, data) {
                self.send(&frame)?;
            }
            Ok(())
        }

        /// Returns the id and contents of the next file payload, checking its
        /// chunks arrive in order. Fails on any other frame.
        pub fn receive_file(&mut self) -> anyhow::Result<(i64, Vec<u8>)> {
            let mut contents = Vec::new();
            loop {
                let transfer = self
                    .receive()?
                    .v1
                    .and_then(|v1| v1.payload_transfer)
                    .context("expected a payload transfer")?;
                let header = transfer.payload_header.unwrap();
                let chunk = transfer.payload_chunk.unwrap();
                assert_eq!(header.r#type, Some(PayloadType::File.into()));
                assert_eq!(chunk.offset, Some(i64::try_from(contents.len())?));
                contents.extend(chunk.body.unwrap_or_default());
                if chunk.flags == Some(Flags::LastChunk.into()) {
                    assert_eq!(header.total_size, Some(i64::try_from(contents.len())?));
                    return Ok((header.id.unwrap(), contents));
                }
            }
        }

        /// Returns the next complete bytes payload, ignoring other frames.
        pub fn receive_bytes(&mut self) -> anyhow::Result<Vec<u8>> {
            let mut reassembler = Reassembler::default();
            loop {
                let transfer = self.receive()?.v1.and_then(|v1| v1.payload_transfer);
                if let Some(data) = transfer
                    .map(|t| reassembler.accept(t))
                    .transpose()?
                    .flatten()
                {
                    return Ok(data);
                }
            }
        }
    }

    /// Plays the receiving side: answers the handshake with `response`, then
    /// runs `script` over the secured connection.
    pub fn spawn_responder(
        response: OfflineFrame,
        script: impl FnOnce(&mut Peer) -> anyhow::Result<()> + Send + 'static,
    ) -> (SocketAddr, JoinHandle<anyhow::Result<PeerView>>) {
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
            let context = handshake.to_connection_context()?;

            write_frame(&mut stream, &response.encode_to_vec())?;
            let response = OfflineFrame::decode(read_frame(&mut stream)?.as_slice())?;

            script(&mut Peer { stream, context })?;
            Ok(PeerView {
                request,
                auth_string,
                response,
            })
        });
        (addr, responder)
    }

    /// Like [`spawn_responder`], accepting the connection.
    pub fn spawn_accepting_responder(
        script: impl FnOnce(&mut Peer) -> anyhow::Result<()> + Send + 'static,
    ) -> (SocketAddr, JoinHandle<anyhow::Result<PeerView>>) {
        spawn_responder(connection_response(), script)
    }

    pub fn connect(addr: SocketAddr) -> (LocalEndpoint, SecureConnection) {
        let local = LocalEndpoint::new("qsctl", DeviceType::Laptop);
        let connection = Connection::open(addr, &local).unwrap().secure().unwrap();
        (local, connection)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::testing::{Peer, PeerView, connect, spawn_accepting_responder, spawn_responder};
    use super::*;

    #[test]
    fn secure_connection_with_responder() {
        let (addr, responder) = spawn_accepting_responder(|peer| {
            let frame = peer.receive()?;
            peer.send(&frame)
        });
        let (local, mut connection) = connect(addr);

        let message = local.connection_request();
        connection.write_message(&message).unwrap();
        assert_eq!(connection.read_message::<OfflineFrame>().unwrap(), message);

        let PeerView {
            request,
            auth_string,
            response,
        } = responder.join().unwrap().unwrap();
        let request = request.v1.unwrap().connection_request.unwrap();
        assert_eq!(request.endpoint_id.as_deref(), Some(local.id.as_str()));
        assert_eq!(request.endpoint_name.as_deref(), Some("qsctl"));
        assert_eq!(&auth_string, connection.auth_string());
        assert_eq!(response, connection_response());
    }

    #[test]
    fn bytes_round_trip() {
        let (addr, responder) = spawn_accepting_responder(|peer| {
            for _ in 0..2 {
                let frame = peer.receive()?;
                peer.send(&frame)?;
            }
            Ok(())
        });
        let (_, mut connection) = connect(addr);

        connection.send_bytes(b"hello").unwrap();
        assert_eq!(connection.receive_bytes().unwrap(), b"hello");
        responder.join().unwrap().unwrap();
    }

    fn keep_alive_request(seq_num: u32) -> OfflineFrame {
        let mut frame = keep_alive_ack(Some(seq_num));
        frame.v1.as_mut().unwrap().keep_alive.as_mut().unwrap().ack = None;
        frame
    }

    #[test]
    fn receive_bytes_answers_keep_alives() {
        let (addr, responder) = spawn_accepting_responder(|peer| {
            peer.send(&keep_alive_request(3))?;
            for frame in bytes_payload(1, b"hello") {
                peer.send(&frame)?;
            }
            assert_eq!(peer.receive()?, keep_alive_ack(Some(3)));
            Ok(())
        });
        let (_, mut connection) = connect(addr);

        assert_eq!(connection.receive_bytes().unwrap(), b"hello");
        responder.join().unwrap().unwrap();
    }

    #[test]
    fn receive_bytes_fails_on_disconnection() {
        let (addr, _responder) = spawn_accepting_responder(|peer| {
            peer.send(&OfflineFrame {
                version: Some(offline_frame::Version::V1.into()),
                v1: Some(V1Frame {
                    r#type: Some(v1_frame::FrameType::Disconnection.into()),
                    ..Default::default()
                }),
            })
        });
        let (_, mut connection) = connect(addr);

        let err = connection.receive_bytes().unwrap_err();
        assert!(err.is::<PeerClosed>(), "unexpected error: {err:#}");
    }

    #[test]
    fn file_is_sent_in_chunks() {
        let len = usize::try_from(FILE_CHUNK_LEN).unwrap() * 5 / 2;
        let contents: Vec<u8> = (0..=u8::MAX).cycle().take(len).collect();
        let expected = contents.clone();
        let (addr, responder) = spawn_accepting_responder(move |peer| {
            assert_eq!(peer.receive_file()?, (4, expected));
            peer.send(&disconnection())
        });
        let (_, mut connection) = connect(addr);

        let mut chunks = Vec::new();
        let transfer = connection
            .send_file(4, contents.as_slice(), contents.len() as u64, |len| {
                chunks.push(len);
            })
            .unwrap();
        assert_eq!(transfer, FileTransfer::Complete);
        assert_eq!(chunks, [FILE_CHUNK_LEN, FILE_CHUNK_LEN, FILE_CHUNK_LEN / 2]);
        connection.close().unwrap();
        responder.join().unwrap().unwrap();
    }

    /// Reads frames until the connection fails, keeping it open meanwhile.
    fn drain(peer: &mut Peer) {
        while peer.receive().is_ok() {}
    }

    /// Reads `data`, waiting for `gate` before reading past its first chunk.
    struct GatedReader {
        data: io::Cursor<Vec<u8>>,
        gate: Option<mpsc::Receiver<()>>,
    }

    impl Read for GatedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.data.position() >= FILE_CHUNK_LEN
                && let Some(gate) = self.gate.take()
            {
                gate.recv().unwrap();
            }
            self.data.read(buf)
        }
    }

    #[test]
    fn send_file_stops_when_peer_sends_payload() {
        let (opened, gate) = mpsc::channel();
        let (addr, responder) = spawn_accepting_responder(move |peer| {
            peer.receive()?;
            peer.send_bytes(b"stop")?;
            opened.send(())?;
            drain(peer);
            Ok(())
        });
        let (_, mut connection) = connect(addr);

        let size = FILE_CHUNK_LEN * 4;
        let contents = GatedReader {
            data: io::Cursor::new(vec![0; usize::try_from(size).unwrap()]),
            gate: Some(gate),
        };
        let mut chunks = 0;
        let transfer = connection
            .send_file(1, contents, size, |_| chunks += 1)
            .unwrap();
        assert_eq!(transfer, FileTransfer::Interrupted);
        assert_eq!(chunks, 2);
        assert_eq!(connection.receive_bytes().unwrap(), b"stop");
        drop(connection);
        responder.join().unwrap().unwrap();
    }

    #[test]
    fn send_file_fails_when_peer_hangs_up() {
        let (addr, _responder) = spawn_accepting_responder(|peer| peer.receive().map(drop));
        let (_, mut connection) = connect(addr);

        let size = FILE_CHUNK_LEN * 40;
        let contents = io::repeat(0).take(size);
        let err = connection.send_file(1, contents, size, |_| {}).unwrap_err();
        assert!(err.is::<PeerClosed>(), "unexpected error: {err:#}");
    }

    #[test]
    fn send_file_fails_if_contents_are_short() {
        let (addr, _responder) = spawn_accepting_responder(|peer| {
            drain(peer);
            Ok(())
        });
        let (_, mut connection) = connect(addr);

        let err = connection.send_file(1, &b"abc"[..], 5, |_| {}).unwrap_err();
        assert_eq!(
            err.to_string(),
            "file shrank while sending: read 3 of 5 bytes"
        );
    }

    #[test]
    fn close_returns_when_peer_hangs_up() {
        let (addr, responder) = spawn_accepting_responder(|_| Ok(()));
        let (_, connection) = connect(addr);

        responder.join().unwrap().unwrap();
        connection.close_within(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn close_disconnects_a_lingering_peer() {
        let (addr, responder) = spawn_accepting_responder(|peer| {
            peer.send(&keep_alive_request(1))?;
            assert_eq!(peer.receive()?, keep_alive_ack(Some(1)));
            assert_eq!(peer.receive()?, disconnection());
            Ok(())
        });
        let (_, connection) = connect(addr);

        connection.close_within(Duration::from_millis(200)).unwrap();
        responder.join().unwrap().unwrap();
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
        let (addr, _responder) = spawn_responder(rejection, |_| Ok(()));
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
