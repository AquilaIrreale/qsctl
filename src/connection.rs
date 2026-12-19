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

//! Nearby Connections transport: length-prefixed frames over TCP.
//!
//! Every frame is a 4-byte big-endian length followed by that many bytes. The
//! first frame a client sends is a plaintext [`OfflineFrame`] carrying a
//! connection request; the UKEY2 handshake follows on the same framing. Both
//! sides then exchange plaintext connection responses, and every later frame is
//! encrypted with the D2D keys the handshake derived.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use crypto_provider_rustcrypto::RustCrypto;
use prost::Message;
use rand::RngExt;
use rand::distr::Alphanumeric;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{self, TcpStream, ToSocketAddrs};
use tokio::time::{self, Instant, timeout_at};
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

/// How long each of a peer's addresses gets to accept a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the peer gets to complete [`Connection::secure`].
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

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
        let id = rand::rng()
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
    /// Connects to the first of `addrs` that accepts within
    /// [`CONNECT_TIMEOUT`], and sends a connection request introducing `local`.
    pub async fn open(addrs: impl ToSocketAddrs, local: &LocalEndpoint) -> anyhow::Result<Self> {
        let stream = connect(addrs, CONNECT_TIMEOUT).await?;
        let mut connection = Self { stream };
        connection
            .write_message(&local.connection_request())
            .await
            .context("sending connection request")?;
        Ok(connection)
    }

    pub async fn write_message(&mut self, message: &impl Message) -> anyhow::Result<()> {
        write_frame(&mut self.stream, &message.encode_to_vec()).await
    }

    pub async fn read_message<M: Message + Default>(&mut self) -> anyhow::Result<M> {
        Ok(M::decode(read_frame(&mut self.stream).await?.as_slice())?)
    }

    /// Runs the UKEY2 handshake as the initiator, then exchanges connection
    /// responses: the peer's first, accepting the connection, then ours. Gives
    /// up if the peer takes longer than [`HANDSHAKE_TIMEOUT`].
    pub async fn secure(self) -> anyhow::Result<SecureConnection> {
        self.secure_within(HANDSHAKE_TIMEOUT).await
    }

    async fn secure_within(self, timeout: Duration) -> anyhow::Result<SecureConnection> {
        time::timeout(timeout, self.handshake())
            .await
            .map_err(|_elapsed| anyhow!("peer did not complete the handshake within {timeout:?}"))?
    }

    async fn handshake(mut self) -> anyhow::Result<SecureConnection> {
        let mut handshake = InitiatorD2DHandshakeContext::<RustCrypto>::new(
            HandshakeImplementation::PublicKeyInProtobuf,
            vec![NextProtocol::Aes256CbcHmacSha256],
        );

        let client_init = handshake
            .get_next_handshake_message()
            .context("no UKEY2 client init to send")?;
        write_frame(&mut self.stream, &client_init)
            .await
            .context("sending UKEY2 client init")?;
        let server_init = read_frame(&mut self.stream)
            .await
            .context("receiving UKEY2 server init")?;
        if let Err(err) = handshake.handle_handshake_message(&server_init) {
            if let HandleMessageError::ErrorMessage(alert) = &err {
                let _ = write_frame(&mut self.stream, alert).await;
            }
            bail!("UKEY2 server init rejected: {err}");
        }
        let client_finished = handshake
            .get_next_handshake_message()
            .context("no UKEY2 client finished to send")?;
        write_frame(&mut self.stream, &client_finished)
            .await
            .context("sending UKEY2 client finished")?;

        let auth_string = handshake
            .completed_handshake()?
            .auth_string::<RustCrypto>()
            .derive_array()
            .context("deriving UKEY2 auth string")?;
        let context = handshake.to_connection_context()?;

        let response: OfflineFrame = self
            .read_message()
            .await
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
            .await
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

    pub async fn write_message(&mut self, message: &impl Message) -> anyhow::Result<()> {
        let frame = self
            .context
            .encode_message_to_peer::<RustCrypto>(&message.encode_to_vec(), None::<&[u8]>);
        write_frame(&mut self.stream, &frame)
            .await
            .map_err(peer_closed)
    }

    pub async fn read_message<M: Message + Default>(&mut self) -> anyhow::Result<M> {
        let frame = read_frame(&mut self.stream).await.map_err(peer_closed)?;
        let message = self
            .context
            .decode_message_from_peer::<RustCrypto>(&frame, None::<&[u8]>)
            .map_err(|err| anyhow!("decrypting frame: {err}"))?;
        Ok(M::decode(message.as_slice())?)
    }

    /// Sends `data` as a bytes payload with a random id.
    pub async fn send_bytes(&mut self, data: &[u8]) -> anyhow::Result<()> {
        for frame in bytes_payload(rand::random(), data) {
            self.write_message(&frame).await?;
        }
        Ok(())
    }

    /// Returns the next complete bytes payload from the peer, answering
    /// keep-alives on the way. Fails with [`PeerClosed`] if the peer hangs up.
    pub async fn receive_bytes(&mut self) -> anyhow::Result<Vec<u8>> {
        if let Some(data) = self.pending.pop_front() {
            return Ok(data);
        }
        loop {
            let frame = self.read_message().await?;
            if let Some(data) = self.handle_frame(frame).await? {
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
    pub async fn send_file(
        &mut self,
        id: i64,
        contents: impl AsyncRead + Unpin,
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
                .read_to_end(&mut body)
                .await?;
            if body.is_empty() {
                break;
            }
            let len = body.len() as u64;
            self.write_message(&file_chunk(id, size, offset, body))
                .await?;
            offset += len;
            on_chunk(len);

            self.handle_arrived_frames().await?;
            if !self.pending.is_empty() {
                return Ok(FileTransfer::Interrupted);
            }
        }
        if offset != size {
            bail!("file shrank while sending: read {offset} of {size} bytes");
        }
        self.write_message(&file_end(id, size)).await?;
        Ok(FileTransfer::Complete)
    }

    /// Waits for the peer to hang up, answering keep-alives meanwhile, then
    /// closes the connection. If the peer stays connected for
    /// [`DISCONNECT_TIMEOUT`], sends it a disconnection frame first.
    pub async fn close(self) -> anyhow::Result<()> {
        self.close_within(DISCONNECT_TIMEOUT).await
    }

    async fn close_within(mut self, timeout: Duration) -> anyhow::Result<()> {
        let deadline = Instant::now() + timeout;
        while let Ok(frame) = timeout_at(deadline, self.read_message()).await {
            let handled = match frame {
                Ok(frame) => self.handle_frame(frame).await,
                Err(err) => Err(err),
            };
            match handled {
                Ok(Some(_)) => debug!("ignoring payload while closing"),
                Ok(None) => {}
                Err(err) if err.is::<PeerClosed>() => return Ok(()),
                Err(err) => return Err(err),
            }
        }

        debug!("peer did not hang up, disconnecting");
        self.write_message(&disconnection()).await?;
        self.stream.shutdown().await?;
        Ok(())
    }

    /// Handles one incoming frame, returning a bytes payload it completes.
    async fn handle_frame(&mut self, frame: OfflineFrame) -> anyhow::Result<Option<Vec<u8>>> {
        use v1_frame::FrameType;

        let v1 = frame.v1.context("frame without v1 content")?;
        match v1.r#type.map(FrameType::try_from) {
            Some(Ok(FrameType::PayloadTransfer)) => {
                let transfer = v1
                    .payload_transfer
                    .context("payload transfer frame without payload")?;
                return self.reassembler.accept(transfer);
            }
            Some(Ok(FrameType::KeepAlive)) => self.answer_keep_alive(v1.keep_alive).await?,
            Some(Ok(FrameType::Disconnection)) => return Err(PeerClosed.into()),
            frame_type => debug!(?frame_type, "ignoring frame"),
        }
        Ok(None)
    }

    /// Handles the frames that already arrived, queueing completed payloads.
    async fn handle_arrived_frames(&mut self) -> anyhow::Result<()> {
        while self.has_arrived()? {
            let frame = self.read_message().await?;
            if let Some(data) = self.handle_frame(frame).await? {
                self.pending.push_back(data);
            }
        }
        Ok(())
    }

    /// Whether data from the peer is waiting to be read, or it hung up.
    ///
    /// Peeks rather than checking readiness, which can stay set after the data
    /// was read, and never waits.
    fn has_arrived(&self) -> io::Result<bool> {
        let mut byte = [0];
        let mut cx = TaskContext::from_waker(Waker::noop());
        match self.stream.poll_peek(&mut cx, &mut ReadBuf::new(&mut byte)) {
            Poll::Ready(Ok(_)) => Ok(true),
            Poll::Ready(Err(err)) => Err(err),
            Poll::Pending => Ok(false),
        }
    }

    async fn answer_keep_alive(
        &mut self,
        keep_alive: Option<KeepAliveFrame>,
    ) -> anyhow::Result<()> {
        let keep_alive = keep_alive.unwrap_or_default();
        if keep_alive.ack == Some(true) {
            return Ok(());
        }
        self.write_message(&keep_alive_ack(keep_alive.seq_num))
            .await
    }
}

/// Turns I/O errors meaning the peer went away into [`PeerClosed`].
/// Connects to the first of `addrs` that accepts within `timeout`, failing with
/// the last error otherwise. Like [`TcpStream::connect`], which would wait for
/// as long as the system does for each address.
async fn connect(addrs: impl ToSocketAddrs, timeout: Duration) -> io::Result<TcpStream> {
    let mut last_err = None;
    for addr in net::lookup_host(addrs).await? {
        let err = match time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => err,
            Err(_elapsed) => io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{addr} did not answer within {timeout:?}"),
            ),
        };
        debug!(%addr, "connection failed: {err}");
        last_err = Some(err);
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "no addresses to connect to")
    }))
}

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

async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), frame: &[u8]) -> anyhow::Result<()> {
    if frame.len() > MAX_FRAME_LEN {
        bail!("frame of {} bytes exceeds {MAX_FRAME_LEN}", frame.len());
    }
    let len = u32::try_from(frame.len()).expect("MAX_FRAME_LEN fits in u32");
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(frame).await?;
    Ok(())
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> anyhow::Result<Vec<u8>> {
    let mut len = [0; 4];
    reader.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME_LEN {
        bail!("peer sent a frame of {len} bytes, exceeding {MAX_FRAME_LEN}");
    }
    let mut frame = vec![0; len];
    reader.read_exact(&mut frame).await?;
    Ok(frame)
}

/// A scripted receiving side to test the client against, over localhost.
#[cfg(test)]
pub mod testing {
    use std::net::SocketAddr;

    use tokio::net::TcpListener;
    use tokio::task::{self, JoinHandle};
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
        pub async fn send(&mut self, frame: &OfflineFrame) -> anyhow::Result<()> {
            let message = self
                .context
                .encode_message_to_peer::<RustCrypto>(&frame.encode_to_vec(), None::<&[u8]>);
            write_frame(&mut self.stream, &message).await
        }

        pub async fn receive(&mut self) -> anyhow::Result<OfflineFrame> {
            let message = self
                .context
                .decode_message_from_peer::<RustCrypto>(
                    &read_frame(&mut self.stream).await?,
                    None::<&[u8]>,
                )
                .map_err(|err| anyhow!("{err}"))?;
            Ok(OfflineFrame::decode(message.as_slice())?)
        }

        /// Sends `data` as a bytes payload.
        pub async fn send_bytes(&mut self, data: &[u8]) -> anyhow::Result<()> {
            for frame in bytes_payload(1, data) {
                self.send(&frame).await?;
            }
            Ok(())
        }

        /// Returns the id and contents of the next file payload, checking its
        /// chunks arrive in order. Fails on any other frame.
        pub async fn receive_file(&mut self) -> anyhow::Result<(i64, Vec<u8>)> {
            let mut contents = Vec::new();
            loop {
                let transfer = self
                    .receive()
                    .await?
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
        pub async fn receive_bytes(&mut self) -> anyhow::Result<Vec<u8>> {
            let mut reassembler = Reassembler::default();
            loop {
                let transfer = self.receive().await?.v1.and_then(|v1| v1.payload_transfer);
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

    /// Plays the receiving side in a local task: answers the handshake with
    /// `response`, then runs `script` over the secured connection.
    pub async fn spawn_responder(
        response: OfflineFrame,
        script: impl AsyncFnOnce(&mut Peer) -> anyhow::Result<()> + 'static,
    ) -> (SocketAddr, JoinHandle<anyhow::Result<PeerView>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let responder = task::spawn_local(async move {
            let (mut stream, _) = listener.accept().await?;
            let request = OfflineFrame::decode(read_frame(&mut stream).await?.as_slice())?;

            let mut handshake = ServerD2DHandshakeContext::<RustCrypto>::new(
                HandshakeImplementation::PublicKeyInProtobuf,
                &[NextProtocol::Aes256CbcHmacSha256],
            );
            handshake.handle_handshake_message(&read_frame(&mut stream).await?)?;
            write_frame(
                &mut stream,
                &handshake.get_next_handshake_message().unwrap(),
            )
            .await?;
            handshake.handle_handshake_message(&read_frame(&mut stream).await?)?;
            let auth_string = handshake
                .completed_handshake()?
                .auth_string::<RustCrypto>()
                .derive_array()
                .unwrap();
            let context = handshake.to_connection_context()?;

            write_frame(&mut stream, &response.encode_to_vec()).await?;
            let response = OfflineFrame::decode(read_frame(&mut stream).await?.as_slice())?;

            script(&mut Peer { stream, context }).await?;
            Ok(PeerView {
                request,
                auth_string,
                response,
            })
        });
        (addr, responder)
    }

    /// Like [`spawn_responder`], accepting the connection.
    pub async fn spawn_accepting_responder(
        script: impl AsyncFnOnce(&mut Peer) -> anyhow::Result<()> + 'static,
    ) -> (SocketAddr, JoinHandle<anyhow::Result<PeerView>>) {
        spawn_responder(connection_response(), script).await
    }

    pub async fn connect(addr: SocketAddr) -> (LocalEndpoint, SecureConnection) {
        let local = LocalEndpoint::new("qsctl", DeviceType::Laptop);
        let connection = Connection::open(addr, &local)
            .await
            .unwrap()
            .secure()
            .await
            .unwrap();
        (local, connection)
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;

    use tokio::sync::oneshot;

    use super::testing::{Peer, PeerView, connect, spawn_accepting_responder, spawn_responder};
    use super::*;

    #[tokio::test(flavor = "local")]
    async fn secure_connection_with_responder() {
        let (addr, responder) = spawn_accepting_responder(async |peer| {
            let frame = peer.receive().await?;
            peer.send(&frame).await
        })
        .await;
        let (local, mut connection) = connect(addr).await;

        let message = local.connection_request();
        connection.write_message(&message).await.unwrap();
        assert_eq!(
            connection.read_message::<OfflineFrame>().await.unwrap(),
            message
        );

        let PeerView {
            request,
            auth_string,
            response,
        } = responder.await.unwrap().unwrap();
        let request = request.v1.unwrap().connection_request.unwrap();
        assert_eq!(request.endpoint_id.as_deref(), Some(local.id.as_str()));
        assert_eq!(request.endpoint_name.as_deref(), Some("qsctl"));
        assert_eq!(&auth_string, connection.auth_string());
        assert_eq!(response, connection_response());
    }

    #[tokio::test(flavor = "local")]
    async fn bytes_round_trip() {
        let (addr, responder) = spawn_accepting_responder(async |peer| {
            for _ in 0..2 {
                let frame = peer.receive().await?;
                peer.send(&frame).await?;
            }
            Ok(())
        })
        .await;
        let (_, mut connection) = connect(addr).await;

        connection.send_bytes(b"hello").await.unwrap();
        assert_eq!(connection.receive_bytes().await.unwrap(), b"hello");
        responder.await.unwrap().unwrap();
    }

    fn keep_alive_request(seq_num: u32) -> OfflineFrame {
        let mut frame = keep_alive_ack(Some(seq_num));
        frame.v1.as_mut().unwrap().keep_alive.as_mut().unwrap().ack = None;
        frame
    }

    #[tokio::test(flavor = "local")]
    async fn receive_bytes_answers_keep_alives() {
        let (addr, responder) = spawn_accepting_responder(async |peer| {
            peer.send(&keep_alive_request(3)).await?;
            for frame in bytes_payload(1, b"hello") {
                peer.send(&frame).await?;
            }
            assert_eq!(peer.receive().await?, keep_alive_ack(Some(3)));
            Ok(())
        })
        .await;
        let (_, mut connection) = connect(addr).await;

        assert_eq!(connection.receive_bytes().await.unwrap(), b"hello");
        responder.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "local")]
    async fn receive_bytes_fails_on_disconnection() {
        let (addr, _responder) = spawn_accepting_responder(async |peer| {
            peer.send(&OfflineFrame {
                version: Some(offline_frame::Version::V1.into()),
                v1: Some(V1Frame {
                    r#type: Some(v1_frame::FrameType::Disconnection.into()),
                    ..Default::default()
                }),
            })
            .await
        })
        .await;
        let (_, mut connection) = connect(addr).await;

        let err = connection.receive_bytes().await.unwrap_err();
        assert!(err.is::<PeerClosed>(), "unexpected error: {err:#}");
    }

    #[tokio::test(flavor = "local")]
    async fn file_is_sent_in_chunks() {
        let len = usize::try_from(FILE_CHUNK_LEN).unwrap() * 5 / 2;
        let contents: Vec<u8> = (0..=u8::MAX).cycle().take(len).collect();
        let expected = contents.clone();
        let (addr, responder) = spawn_accepting_responder(async move |peer| {
            assert_eq!(peer.receive_file().await?, (4, expected));
            peer.send(&disconnection()).await
        })
        .await;
        let (_, mut connection) = connect(addr).await;

        let mut chunks = Vec::new();
        let transfer = connection
            .send_file(4, contents.as_slice(), contents.len() as u64, |len| {
                chunks.push(len);
            })
            .await
            .unwrap();
        assert_eq!(transfer, FileTransfer::Complete);
        assert_eq!(chunks, [FILE_CHUNK_LEN, FILE_CHUNK_LEN, FILE_CHUNK_LEN / 2]);
        connection.close().await.unwrap();
        responder.await.unwrap().unwrap();
    }

    /// Reads frames until the connection fails, keeping it open meanwhile.
    async fn drain(peer: &mut Peer) {
        while peer.receive().await.is_ok() {}
    }

    /// Reads `data`, waiting for `gate` before reading past its first chunk.
    struct GatedReader {
        data: io::Cursor<Vec<u8>>,
        gate: Option<oneshot::Receiver<()>>,
    }

    impl AsyncRead for GatedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.data.position() >= FILE_CHUNK_LEN
                && let Some(gate) = self.gate.as_mut()
            {
                if Pin::new(gate).poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.gate = None;
            }
            Pin::new(&mut self.data).poll_read(cx, buf)
        }
    }

    #[tokio::test(flavor = "local")]
    async fn send_file_stops_when_peer_sends_payload() {
        let (opened, gate) = oneshot::channel();
        let (addr, responder) = spawn_accepting_responder(async move |peer| {
            peer.receive().await?;
            peer.send_bytes(b"stop").await?;
            let _ = opened.send(());
            drain(peer).await;
            Ok(())
        })
        .await;
        let (_, mut connection) = connect(addr).await;

        let size = FILE_CHUNK_LEN * 4;
        let contents = GatedReader {
            data: io::Cursor::new(vec![0; usize::try_from(size).unwrap()]),
            gate: Some(gate),
        };
        let mut chunks = 0;
        let transfer = connection
            .send_file(1, contents, size, |_| chunks += 1)
            .await
            .unwrap();
        assert_eq!(transfer, FileTransfer::Interrupted);
        assert_eq!(chunks, 2);
        assert_eq!(connection.receive_bytes().await.unwrap(), b"stop");
        drop(connection);
        responder.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "local")]
    async fn send_file_fails_when_peer_hangs_up() {
        let (addr, _responder) =
            spawn_accepting_responder(async |peer| peer.receive().await.map(drop)).await;
        let (_, mut connection) = connect(addr).await;

        let size = FILE_CHUNK_LEN * 40;
        let contents = tokio::io::repeat(0).take(size);
        let err = connection
            .send_file(1, contents, size, |_| {})
            .await
            .unwrap_err();
        assert!(err.is::<PeerClosed>(), "unexpected error: {err:#}");
    }

    #[tokio::test(flavor = "local")]
    async fn send_file_fails_if_contents_are_short() {
        let (addr, _responder) = spawn_accepting_responder(async |peer| {
            drain(peer).await;
            Ok(())
        })
        .await;
        let (_, mut connection) = connect(addr).await;

        let err = connection
            .send_file(1, &b"abc"[..], 5, |_| {})
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "file shrank while sending: read 3 of 5 bytes"
        );
    }

    #[tokio::test(flavor = "local")]
    async fn close_returns_when_peer_hangs_up() {
        let (addr, responder) = spawn_accepting_responder(async |_| Ok(())).await;
        let (_, connection) = connect(addr).await;

        responder.await.unwrap().unwrap();
        connection
            .close_within(Duration::from_secs(5))
            .await
            .unwrap();
    }

    #[tokio::test(flavor = "local")]
    async fn close_disconnects_a_lingering_peer() {
        let (addr, responder) = spawn_accepting_responder(async |peer| {
            peer.send(&keep_alive_request(1)).await?;
            assert_eq!(peer.receive().await?, keep_alive_ack(Some(1)));
            assert_eq!(peer.receive().await?, disconnection());
            Ok(())
        })
        .await;
        let (_, connection) = connect(addr).await;

        connection
            .close_within(Duration::from_millis(200))
            .await
            .unwrap();
        responder.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "local")]
    async fn secure_fails_when_peer_rejects() {
        let mut rejection = connection_response();
        rejection
            .v1
            .as_mut()
            .unwrap()
            .connection_response
            .as_mut()
            .unwrap()
            .response = Some(ResponseStatus::Reject.into());
        let (addr, _responder) = spawn_responder(rejection, async |_| Ok(())).await;
        let local = LocalEndpoint::new("qsctl", DeviceType::Laptop);
        let err = Connection::open(addr, &local)
            .await
            .unwrap()
            .secure()
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "peer answered the connection with Reject");
    }

    /// An address that never answers: TEST-NET-1 is reserved for
    /// documentation, so connecting either times out or fails at once.
    const UNREACHABLE: &str = "192.0.2.1:9";

    #[tokio::test(flavor = "local")]
    async fn connect_moves_on_from_unanswered_addresses() {
        let listener = net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let addrs = [UNREACHABLE.parse().unwrap(), addr];
        let stream = super::connect(addrs.as_slice(), Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), addr);
    }

    #[tokio::test(flavor = "local")]
    async fn connect_fails_if_no_address_answers() {
        assert!(
            super::connect(UNREACHABLE, Duration::from_millis(200))
                .await
                .is_err()
        );
    }

    #[tokio::test(flavor = "local")]
    async fn secure_gives_up_on_a_silent_peer() {
        // The connection is accepted by the system, but nobody answers on it.
        let listener = net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = LocalEndpoint::new("qsctl", DeviceType::Laptop);
        let connection = Connection::open(listener.local_addr().unwrap(), &local)
            .await
            .unwrap();
        let err = connection
            .secure_within(Duration::from_millis(200))
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "peer did not complete the handshake within 200ms"
        );
    }

    #[tokio::test(flavor = "local")]
    async fn frame_round_trip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"hello").await.unwrap();
        assert_eq!(buf, b"\0\0\0\x05hello");
        assert_eq!(read_frame(&mut buf.as_slice()).await.unwrap(), b"hello");
    }

    #[tokio::test(flavor = "local")]
    async fn read_frame_rejects_oversized_length() {
        let len = u32::try_from(MAX_FRAME_LEN + 1).unwrap().to_be_bytes();
        assert!(read_frame(&mut len.as_slice()).await.is_err());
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
