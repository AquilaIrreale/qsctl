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

//! Quick Share protocol: sharing frames carried as bytes payloads over a
//! secure connection.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use getter_methods::Getters;
use mime_guess::{Mime, mime};
use prost::Message;
use rand::RngExt;
use tokio::time;
use tracing::{debug, info};

use crate::connection::{FileTransfer, SecureConnection};
use crate::proto::sharing::{
    FileMetadata, Frame, IntroductionFrame, PairedKeyEncryptionFrame, PairedKeyResultFrame,
    V1Frame, connection_response_frame, file_metadata, frame, paired_key_result_frame,
    v1_frame::FrameType,
};

/// Length of a real `signed_data`, an ECDSA signature in DER form.
const SIGNED_DATA_LEN: usize = 72;

/// How long the peer gets to complete the paired key exchange.
const PAIRED_KEY_TIMEOUT: Duration = Duration::from_secs(10);

/// A Quick Share session with a peer, over a secure connection.
#[derive(Debug)]
pub struct Session {
    connection: SecureConnection,
}

impl Session {
    /// Starts a session by exchanging paired key frames, which let devices
    /// signed in to related accounts recognise each other.
    ///
    /// Without account certificates there is nothing real to prove, so this
    /// sends random data and reports being unable to verify the peer. The peer
    /// then treats us as an unknown device, which is enough to share with anyone
    /// accepting from everyone.
    ///
    /// Gives up if the peer takes longer than [`PAIRED_KEY_TIMEOUT`].
    pub async fn start(connection: SecureConnection) -> anyhow::Result<Self> {
        Self::start_within(connection, PAIRED_KEY_TIMEOUT).await
    }

    async fn start_within(connection: SecureConnection, timeout: Duration) -> anyhow::Result<Self> {
        let mut session = Self { connection };
        time::timeout(timeout, session.exchange_paired_keys())
            .await
            .map_err(|_elapsed| {
                anyhow!("peer did not complete the paired key exchange within {timeout:?}")
            })??;
        Ok(session)
    }

    async fn exchange_paired_keys(&mut self) -> anyhow::Result<()> {
        self.send(paired_key_encryption())
            .await
            .context("sending paired key encryption")?;
        self.receive(FrameType::PairedKeyEncryption).await?;
        self.send(paired_key_result())
            .await
            .context("sending paired key result")?;
        let result = self.receive(FrameType::PairedKeyResult).await?;
        let status = result
            .paired_key_result
            .and_then(|result| result.status)
            .map(paired_key_result_frame::Status::try_from);
        debug!(?status, "peer paired key result");
        Ok(())
    }

    /// The 4-digit PIN both devices show, for the users to compare.
    pub fn pin(&self) -> String {
        pin(self.connection.auth_string())
    }

    /// Offers `files` to the peer and, once the user on the other side accepts,
    /// sends their contents, calling `on_progress` with each chunk's file and
    /// length once it is sent. Fails with the peer's answer if they decline.
    pub async fn send_files(
        &mut self,
        files: &[OutgoingFile],
        on_progress: impl FnMut(&OutgoingFile, u64),
    ) -> anyhow::Result<()> {
        self.introduce(files).await?;
        info!("Sending {} file(s)...", files.len());
        self.send_contents(files, on_progress).await
    }

    /// Offers `files` to the peer and waits for the user on the other side to
    /// accept, failing with the peer's answer otherwise.
    async fn introduce(&mut self, files: &[OutgoingFile]) -> anyhow::Result<()> {
        let introduction = V1Frame {
            r#type: Some(FrameType::Introduction.into()),
            introduction: Some(IntroductionFrame {
                file_metadata: files
                    .iter()
                    .map(OutgoingFile::metadata)
                    .collect::<anyhow::Result<_>>()?,
                ..Default::default()
            }),
            ..Default::default()
        };
        self.send(introduction)
            .await
            .context("sending introduction")?;

        let response = self.receive(FrameType::Response).await?;
        let status = response
            .connection_response
            .and_then(|response| response.status)
            .map(connection_response_frame::Status::try_from);
        match status {
            Some(Ok(connection_response_frame::Status::Accept)) => Ok(()),
            Some(Ok(status)) => bail!("peer answered the introduction with {status:?}"),
            Some(Err(_)) | None => bail!("peer sent no valid answer to the introduction"),
        }
    }

    /// Sends the contents of `files`, which the peer accepted in
    /// [`introduce`](Self::introduce), calling `on_progress` with each chunk's
    /// file and length once it is sent.
    async fn send_contents(
        &mut self,
        files: &[OutgoingFile],
        mut on_progress: impl FnMut(&OutgoingFile, u64),
    ) -> anyhow::Result<()> {
        for file in files {
            let contents = tokio::fs::File::open(&file.path)
                .await
                .with_context(|| format!("opening {}", file.path.display()))?;
            let transfer = self
                .connection
                .send_file(file.payload_id, contents, file.size, |len| {
                    on_progress(file, len);
                })
                .await
                .with_context(|| format!("sending {}", file.name))?;
            if transfer == FileTransfer::Interrupted {
                let frame = self
                    .receive_frame()
                    .await
                    .with_context(|| format!("sending {}", file.name))?;
                bail!(
                    "peer sent {} while receiving {}",
                    describe_frame_type(frame.r#type),
                    file.name
                );
            }
            info!("Sent {}", file.name);
        }
        Ok(())
    }

    /// Ends the session, closing the connection.
    pub async fn close(self) -> anyhow::Result<()> {
        self.connection.close().await
    }

    async fn send(&mut self, frame: V1Frame) -> anyhow::Result<()> {
        let frame = Frame {
            version: Some(frame::Version::V1.into()),
            v1: Some(frame),
        };
        self.connection.send_bytes(&frame.encode_to_vec()).await
    }

    /// Receives the next sharing frame, failing unless it is of type `expected`.
    async fn receive(&mut self, expected: FrameType) -> anyhow::Result<V1Frame> {
        let frame = self
            .receive_frame()
            .await
            .with_context(|| format!("receiving {expected:?}"))?;
        if frame.r#type != Some(expected.into()) {
            bail!(
                "expected {expected:?}, peer sent {}",
                describe_frame_type(frame.r#type)
            );
        }
        Ok(frame)
    }

    /// Receives the next sharing frame, failing if the peer cancelled.
    async fn receive_frame(&mut self) -> anyhow::Result<V1Frame> {
        let bytes = self.connection.receive_bytes().await?;
        let frame = Frame::decode(bytes.as_slice())?
            .v1
            .context("sharing frame without v1 content")?;
        if frame.r#type == Some(FrameType::Cancel.into()) {
            bail!("peer cancelled the transfer");
        }
        Ok(frame)
    }
}

fn paired_key_encryption() -> V1Frame {
    V1Frame {
        r#type: Some(FrameType::PairedKeyEncryption.into()),
        paired_key_encryption: Some(PairedKeyEncryptionFrame {
            secret_id_hash: Some(rand::random::<[u8; 6]>().to_vec()),
            signed_data: Some(random_bytes(SIGNED_DATA_LEN)),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    rand::rng().fill(bytes.as_mut_slice());
    bytes
}

fn paired_key_result() -> V1Frame {
    V1Frame {
        r#type: Some(FrameType::PairedKeyResult.into()),
        paired_key_result: Some(PairedKeyResultFrame {
            status: Some(paired_key_result_frame::Status::Unable.into()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// A file offered to the peer.
#[derive(Debug, Clone, Getters)]
pub struct OutgoingFile {
    #[getters(skip)]
    path: PathBuf,
    name: String,
    size: u64,
    mime_type: Mime,
    /// Id of the payload that will carry the file's contents.
    #[getters(skip)]
    payload_id: i64,
}

impl OutgoingFile {
    /// Describes the file at `path`, guessing its MIME type from the extension.
    pub fn from_path(path: impl Into<PathBuf>) -> anyhow::Result<Self> {
        let path = path.into();
        let metadata =
            fs::metadata(&path).with_context(|| format!("reading {}", path.display()))?;
        if !metadata.is_file() {
            bail!("{} is not a regular file", path.display());
        }
        let name = path
            .file_name()
            .with_context(|| format!("{} has no file name", path.display()))?
            .to_string_lossy()
            .into_owned();
        Ok(Self {
            mime_type: mime_guess::from_path(&path).first_or_octet_stream(),
            name,
            size: metadata.len(),
            payload_id: rand::random(),
            path,
        })
    }

    fn metadata(&self) -> anyhow::Result<FileMetadata> {
        Ok(FileMetadata {
            name: Some(self.name.clone()),
            r#type: Some(file_type(&self.mime_type).into()),
            payload_id: Some(self.payload_id),
            size: Some(i64::try_from(self.size).context("file too large")?),
            mime_type: Some(self.mime_type.essence_str().to_owned()),
            id: Some(rand::random()),
            ..Default::default()
        })
    }
}

/// Maps a MIME type to the coarse file type receivers use for presentation.
fn file_type(mime_type: &Mime) -> file_metadata::Type {
    match mime_type.type_() {
        mime::IMAGE => file_metadata::Type::Image,
        mime::VIDEO => file_metadata::Type::Video,
        mime::AUDIO => file_metadata::Type::Audio,
        _ if mime_type.essence_str() == "application/vnd.android.package-archive" => {
            file_metadata::Type::AndroidApp
        }
        _ => file_metadata::Type::Unknown,
    }
}

/// Derives the 4-digit PIN from the handshake's auth string as Nearby Share's
/// `ToFourDigitString` does.
fn pin(auth_string: &[u8]) -> String {
    const MODULO: i32 = 9973;
    const BASE: i32 = 31;

    let mut hash = 0;
    let mut multiplier = 1;
    for &byte in auth_string {
        hash = (hash + i32::from(byte.cast_signed()) * multiplier) % MODULO;
        multiplier = multiplier * BASE % MODULO;
    }
    format!("{:04}", hash.abs())
}

/// Names a raw frame type for error messages.
fn describe_frame_type(frame_type: Option<i32>) -> String {
    match frame_type {
        None => "a frame without type".to_owned(),
        Some(value) => FrameType::try_from(value).map_or_else(
            |_| format!("unknown frame type {value}"),
            |t| format!("{t:?}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;
    use crate::connection::testing::{Peer, connect, spawn_accepting_responder};
    use crate::proto::sharing::ConnectionResponseFrame;

    async fn peer_send(peer: &mut Peer, frame: V1Frame) -> anyhow::Result<()> {
        peer.send_bytes(
            &Frame {
                version: Some(frame::Version::V1.into()),
                v1: Some(frame),
            }
            .encode_to_vec(),
        )
        .await
    }

    async fn peer_receive(peer: &mut Peer) -> anyhow::Result<V1Frame> {
        Ok(Frame::decode(peer.receive_bytes().await?.as_slice())?
            .v1
            .unwrap())
    }

    #[tokio::test(flavor = "local")]
    async fn paired_keys_are_exchanged() {
        let (addr, responder) = spawn_accepting_responder(async |peer| {
            let encryption = peer_receive(peer).await?.paired_key_encryption.unwrap();
            assert_eq!(encryption.secret_id_hash.unwrap().len(), 6);
            assert_eq!(encryption.signed_data.unwrap().len(), SIGNED_DATA_LEN);
            peer_send(peer, paired_key_encryption()).await?;

            let result = peer_receive(peer).await?.paired_key_result.unwrap();
            assert_eq!(
                result.status,
                Some(paired_key_result_frame::Status::Unable.into())
            );
            peer_send(peer, paired_key_result()).await
        })
        .await;
        let (_, connection) = connect(addr).await;

        Session::start(connection).await.unwrap();
        responder.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "local")]
    async fn start_gives_up_on_a_silent_peer() {
        let (addr, _responder) = spawn_accepting_responder(async |peer| {
            while peer.receive().await.is_ok() {}
            Ok(())
        })
        .await;
        let (_, connection) = connect(addr).await;

        let err = Session::start_within(connection, Duration::from_millis(200))
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "peer did not complete the paired key exchange within 200ms"
        );
    }

    #[test]
    fn pin_hashes_signed_bytes_in_base_31() {
        assert_eq!(pin(&[0; 32]), "0000");
        assert_eq!(pin(&[1, 1]), "0032");
        // 0xFF is -1 as a signed byte; the sign is dropped at the end.
        assert_eq!(pin(&[0xFF]), "0001");
        // The fourth multiplier wraps: 31³ = 29791 ≡ 9845 (mod 9973).
        assert_eq!(pin(&[0, 0, 0, 1]), "9845");
        // So does the hash: 2 × 9845 = 19690 ≡ 9717.
        assert_eq!(pin(&[0, 0, 0, 2]), "9717");
    }

    #[test]
    fn file_types_follow_mime_types() {
        let type_of = |mime: &str| file_type(&mime.parse().unwrap());
        assert_eq!(type_of("image/jpeg"), file_metadata::Type::Image);
        assert_eq!(type_of("video/mp4"), file_metadata::Type::Video);
        assert_eq!(type_of("audio/flac"), file_metadata::Type::Audio);
        assert_eq!(
            type_of("application/vnd.android.package-archive"),
            file_metadata::Type::AndroidApp
        );
        assert_eq!(type_of("application/pdf"), file_metadata::Type::Unknown);
    }

    #[test]
    fn outgoing_file_describes_path() {
        let path = std::env::temp_dir().join(format!("qsctl-test-{}.jpg", rand::random::<u32>()));
        fs::write(&path, b"not really a jpeg").unwrap();
        let file = OutgoingFile::from_path(&path);
        fs::remove_file(&path).unwrap();

        let metadata = file.unwrap().metadata().unwrap();
        assert_eq!(
            metadata.name,
            Some(path.file_name().unwrap().to_string_lossy().into_owned())
        );
        assert_eq!(metadata.size, Some(17));
        assert_eq!(metadata.mime_type.as_deref(), Some("image/jpeg"));
        assert_eq!(metadata.r#type, Some(file_metadata::Type::Image.into()));
    }

    #[test]
    fn outgoing_file_rejects_directories() {
        let err = OutgoingFile::from_path(std::env::temp_dir()).unwrap_err();
        assert!(err.to_string().ends_with("is not a regular file"));
    }

    /// A session with the responder at `addr`, past the paired key exchange.
    async fn session(addr: SocketAddr) -> Session {
        let (_, connection) = connect(addr).await;
        Session { connection }
    }

    fn answer(status: connection_response_frame::Status) -> V1Frame {
        V1Frame {
            r#type: Some(FrameType::Response.into()),
            connection_response: Some(ConnectionResponseFrame {
                status: Some(status.into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn test_file() -> OutgoingFile {
        OutgoingFile {
            path: PathBuf::from("/nonexistent/notes.txt"),
            name: "notes.txt".to_owned(),
            size: 5,
            mime_type: mime::TEXT_PLAIN,
            payload_id: 9,
        }
    }

    #[tokio::test(flavor = "local")]
    async fn introduction_is_accepted() {
        let (addr, responder) = spawn_accepting_responder(async |peer| {
            let introduction = peer_receive(peer).await?.introduction.unwrap();
            let [file] = introduction.file_metadata.as_slice() else {
                panic!("expected one file, got {:?}", introduction.file_metadata);
            };
            assert_eq!(file.name.as_deref(), Some("notes.txt"));
            assert_eq!(file.payload_id, Some(9));
            assert_eq!(file.size, Some(5));
            assert_eq!(file.mime_type.as_deref(), Some("text/plain"));
            peer_send(peer, answer(connection_response_frame::Status::Accept)).await
        })
        .await;
        let mut session = session(addr).await;

        session.introduce(&[test_file()]).await.unwrap();
        responder.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "local")]
    async fn introduction_reports_rejection() {
        let (addr, _responder) = spawn_accepting_responder(async |peer| {
            peer_receive(peer).await?;
            peer_send(
                peer,
                answer(connection_response_frame::Status::NotEnoughSpace),
            )
            .await
        })
        .await;
        let mut session = session(addr).await;

        let err = session.introduce(&[test_file()]).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "peer answered the introduction with NotEnoughSpace"
        );
    }

    #[tokio::test(flavor = "local")]
    async fn files_are_sent_under_their_payload_ids() {
        let path = std::env::temp_dir().join(format!("qsctl-test-{}.txt", rand::random::<u32>()));
        fs::write(&path, b"hello").unwrap();
        let file = OutgoingFile::from_path(&path).unwrap();
        let payload_id = file.payload_id;
        let (addr, responder) = spawn_accepting_responder(async move |peer| {
            assert_eq!(peer.receive_file().await?, (payload_id, b"hello".to_vec()));
            Ok(())
        })
        .await;
        let mut session = session(addr).await;

        let mut sent_bytes = 0;
        let sent = session
            .send_contents(&[file], |_, len| sent_bytes += len)
            .await;
        fs::remove_file(&path).unwrap();
        sent.unwrap();
        assert_eq!(sent_bytes, 5);
        responder.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "local")]
    async fn cancellation_stops_sending() {
        let path = std::env::temp_dir().join(format!("qsctl-test-{}.bin", rand::random::<u32>()));
        fs::write(&path, vec![0; 16 * 1024 * 1024]).unwrap();
        let file = OutgoingFile::from_path(&path).unwrap();
        let (addr, _responder) = spawn_accepting_responder(async |peer| {
            peer.receive().await?;
            peer_send(
                peer,
                V1Frame {
                    r#type: Some(FrameType::Cancel.into()),
                    ..Default::default()
                },
            )
            .await?;
            while peer.receive().await.is_ok() {}
            Ok(())
        })
        .await;
        let mut session = session(addr).await;

        let sent = session
            .send_contents(std::slice::from_ref(&file), |_, _| {})
            .await;
        fs::remove_file(&path).unwrap();
        let err = sent.unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            format!("sending {}: peer cancelled the transfer", file.name)
        );
    }

    #[test]
    fn frame_types_are_described() {
        assert_eq!(
            describe_frame_type(Some(FrameType::Introduction.into())),
            "Introduction"
        );
        assert_eq!(describe_frame_type(Some(42)), "unknown frame type 42");
        assert_eq!(describe_frame_type(None), "a frame without type");
    }

    #[tokio::test(flavor = "local")]
    async fn unexpected_frame_is_reported() {
        let (addr, _responder) = spawn_accepting_responder(async |peer| {
            peer_receive(peer).await?;
            peer_send(peer, paired_key_result()).await
        })
        .await;
        let (_, connection) = connect(addr).await;

        let err = Session::start(connection).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "expected PairedKeyEncryption, peer sent PairedKeyResult"
        );
    }
}
