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

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use getter_methods::Getters;
use mime_guess::{Mime, mime};
use prost::Message;
use rand::RngExt;
use tokio::io::AsyncWriteExt;
use tokio::time;
use tracing::{debug, info};

use crate::connection::{FileTransfer, SecureConnection};
use crate::payload::{FileChunk, Incoming};
use crate::proto::sharing::{
    ConnectionResponseFrame, FileMetadata, Frame, IntroductionFrame, PairedKeyEncryptionFrame,
    PairedKeyResultFrame, V1Frame, connection_response_frame, file_metadata, frame,
    paired_key_result_frame, v1_frame::FrameType,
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
    /// then treats us as an unknown device, which is enough to send to devices
    /// visible to everyone. When receiving, we're the device visible to
    /// everyone, so the same holds the other way round.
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

    /// Waits for the peer's introduction, returning what it offers.
    pub async fn receive_introduction(&mut self) -> anyhow::Result<Introduction> {
        let introduction = self
            .receive(FrameType::Introduction)
            .await?
            .introduction
            .context("introduction frame without content")?;
        let files = introduction
            .file_metadata
            .into_iter()
            .map(IncomingFile::from_metadata)
            .collect::<anyhow::Result<_>>()?;
        Ok(Introduction {
            files,
            unsupported: introduction.text_metadata.len()
                + introduction.wifi_credentials_metadata.len()
                + introduction.app_metadata.len()
                + introduction.stream_metadata.len(),
        })
    }

    /// Answers the peer's introduction with `status`.
    pub async fn respond(
        &mut self,
        status: connection_response_frame::Status,
    ) -> anyhow::Result<()> {
        self.send(V1Frame {
            r#type: Some(FrameType::Response.into()),
            connection_response: Some(ConnectionResponseFrame {
                status: Some(status.into()),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .context("answering the introduction")
    }

    /// Receives the contents of `files`, offered in the introduction and
    /// accepted, as new files in `dir`, returning their paths. A name already
    /// taken in `dir` gets a number added rather than being replaced.
    pub async fn receive_files(
        &mut self,
        files: &[IncomingFile],
        dir: &Path,
    ) -> anyhow::Result<Vec<PathBuf>> {
        let mut receivers: HashMap<i64, FileReceiver> = files
            .iter()
            .map(|file| (file.payload_id, FileReceiver::new(file)))
            .collect();
        if receivers.len() != files.len() {
            bail!("peer offered several files under the same payload id");
        }

        let mut saved = Vec::new();
        while saved.len() < files.len() {
            match self.connection.receive().await? {
                Incoming::Bytes(bytes) => {
                    let frame = decode_frame(&bytes)?;
                    debug!(
                        "ignoring {} while receiving files",
                        describe_frame_type(frame.r#type)
                    );
                }
                Incoming::FileChunk(chunk) => {
                    let receiver = receivers
                        .get_mut(&chunk.id)
                        .with_context(|| format!("peer sent unannounced payload {}", chunk.id))?;
                    if let Some(path) = receiver.write(chunk, dir).await? {
                        info!("Received {}", path.display());
                        saved.push(path);
                    }
                }
            }
        }
        Ok(saved)
    }

    /// Ends the session, closing the connection.
    pub async fn close(self) -> anyhow::Result<()> {
        self.connection.close().await
    }

    /// Ends the session at once, telling the peer we're disconnecting.
    pub async fn disconnect(self) -> anyhow::Result<()> {
        self.connection.disconnect().await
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
        decode_frame(&self.connection.receive_bytes().await?)
    }
}

/// Decodes a sharing frame from a bytes payload, failing if the peer cancelled.
fn decode_frame(bytes: &[u8]) -> anyhow::Result<V1Frame> {
    let frame = Frame::decode(bytes)?
        .v1
        .context("sharing frame without v1 content")?;
    if frame.r#type == Some(FrameType::Cancel.into()) {
        bail!("peer cancelled the transfer");
    }
    Ok(frame)
}

/// What the peer offers in its introduction.
#[derive(Debug)]
pub struct Introduction {
    pub files: Vec<IncomingFile>,
    /// How many texts, Wi-Fi networks, apps and streams were offered, which
    /// can't be received yet.
    pub unsupported: usize,
}

/// A file the peer offers.
#[derive(Debug, Clone, Getters)]
pub struct IncomingFile {
    /// Name to save the file under: the peer's, made safe by
    /// [`safe_file_name`].
    name: String,
    size: u64,
    /// Id of the payload that will carry the file's contents.
    #[getters(skip)]
    payload_id: i64,
}

impl IncomingFile {
    fn from_metadata(metadata: FileMetadata) -> anyhow::Result<Self> {
        let offered = metadata.name.unwrap_or_default();
        let name =
            safe_file_name(&offered).with_context(|| format!("unusable file name {offered:?}"))?;
        let size = metadata
            .size
            .with_context(|| format!("{name} offered without a size"))?;
        Ok(Self {
            size: u64::try_from(size).with_context(|| format!("{name} has size {size}"))?,
            payload_id: metadata
                .payload_id
                .with_context(|| format!("{name} offered without a payload id"))?,
            name,
        })
    }
}

/// Makes a file name from the peer safe to create in the receiving
/// directory. Keeps only its last path component, split on this platform's
/// separators, and refuses names that have none, such as `..` or `dir/..`.
///
/// Otherwise names follow this platform's own rules. On Unix only NUL can't be
/// part of a name, and is replaced with `_`. On Windows the
/// `sanitize-filename` crate replaces the characters it forbids, device names
/// such as `CON`, and trailing dots and spaces, and truncates names to 255
/// bytes. On Unix names aren't shortened: one too long for the file system
/// fails to be created.
fn safe_file_name(name: &str) -> Option<String> {
    let name = Path::new(name).file_name()?.to_str()?;
    #[cfg(windows)]
    let name = sanitize_filename::sanitize_with_options(
        name,
        sanitize_filename::Options {
            windows: true,
            truncate: true,
            replacement: "_",
        },
    );
    #[cfg(not(windows))]
    let name = name.replace('\0', "_");
    Some(name)
}

/// Most names tried for a file before giving up, `name` included.
const MAX_NAME_ATTEMPTS: usize = 1000;

/// Creates a new file in `dir` named `name`, or the first free one of
/// `stem (1).ext`, `stem (2).ext` and so on, never opening an existing file.
async fn create_unique(dir: &Path, name: &str) -> anyhow::Result<(tokio::fs::File, PathBuf)> {
    for candidate in candidate_names(name).take(MAX_NAME_ATTEMPTS) {
        let path = dir.join(candidate);
        let created = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await;
        match created {
            Ok(file) => return Ok((file, path)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err).with_context(|| format!("creating {}", path.display())),
        }
    }
    bail!("no free name for {name} in {}", dir.display())
}

/// `name`, then `stem (1).ext`, `stem (2).ext` and so on. A leading dot doesn't
/// start an extension: `.profile` becomes `.profile (1)`.
fn candidate_names(name: &str) -> impl Iterator<Item = String> + '_ {
    let (stem, extension) = match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => (stem, Some(extension)),
        _ => (name, None),
    };
    std::iter::once(name.to_owned()).chain((1..).map(move |n| match extension {
        Some(extension) => format!("{stem} ({n}).{extension}"),
        None => format!("{stem} ({n})"),
    }))
}

/// The receiving end of one file payload, which creates the file on the first
/// chunk.
#[derive(Debug)]
struct FileReceiver<'a> {
    file: &'a IncomingFile,
    output: Option<(tokio::fs::File, PathBuf)>,
    written: u64,
    done: bool,
}

impl<'a> FileReceiver<'a> {
    fn new(file: &'a IncomingFile) -> Self {
        Self {
            file,
            output: None,
            written: 0,
            done: false,
        }
    }

    /// Writes `chunk` to the file in `dir`, after checking it continues the
    /// file as announced. Returns the file's path once its last chunk arrives.
    async fn write(&mut self, chunk: FileChunk, dir: &Path) -> anyhow::Result<Option<PathBuf>> {
        let IncomingFile { name, size, .. } = self.file;
        if self.done {
            bail!("{name}: peer sent more after the last chunk");
        }
        if chunk.total_size != *size {
            bail!(
                "{name}: peer is sending {} bytes, announced {size}",
                chunk.total_size
            );
        }
        if chunk.offset != self.written {
            bail!(
                "{name}: chunk at offset {}, expected {}",
                chunk.offset,
                self.written
            );
        }
        let len = chunk.body.len() as u64;
        if self.written + len > *size {
            bail!("{name}: peer sent more than the {size} bytes announced");
        }

        let (file, path) = match &mut self.output {
            Some(output) => output,
            None => self.output.insert(create_unique(dir, name).await?),
        };
        file.write_all(&chunk.body)
            .await
            .with_context(|| format!("writing {}", path.display()))?;
        self.written += len;

        if !chunk.last {
            return Ok(None);
        }
        if self.written != *size {
            bail!(
                "{name}: peer ended the file after {} of {size} bytes",
                self.written
            );
        }
        file.flush()
            .await
            .with_context(|| format!("writing {}", path.display()))?;
        self.done = true;
        Ok(Some(path.clone()))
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

    use tempfile::TempDir;

    use super::*;
    use crate::connection::testing::{
        Peer, SecurePair, connect, secure_pair, spawn_accepting_responder,
    };
    use crate::proto::sharing::TextMetadata;

    /// Sessions on both ends of a fresh connection, sender first, as if past
    /// the paired key exchange.
    async fn session_pair() -> (Session, Session) {
        let SecurePair {
            initiator,
            responder,
            ..
        } = secure_pair().await;
        (
            Session {
                connection: initiator,
            },
            Session {
                connection: responder,
            },
        )
    }

    /// The file named `name` holding `contents`, in a new directory.
    fn outgoing_file(name: &str, contents: &[u8]) -> (TempDir, OutgoingFile) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(name);
        fs::write(&path, contents).unwrap();
        let file = OutgoingFile::from_path(path).unwrap();
        (dir, file)
    }

    /// How `file` looks to the receiving side once introduced.
    fn incoming(file: &OutgoingFile) -> IncomingFile {
        IncomingFile::from_metadata(file.metadata().unwrap()).unwrap()
    }

    /// Introduces `files` from `sender` while `receiver` answers with
    /// `status`, returning both sides' results.
    async fn introduce(
        sender: &mut Session,
        receiver: &mut Session,
        files: &[OutgoingFile],
        status: connection_response_frame::Status,
    ) -> (anyhow::Result<()>, anyhow::Result<Introduction>) {
        let introduction = async {
            let introduction = receiver.receive_introduction().await?;
            receiver.respond(status).await?;
            Ok(introduction)
        };
        tokio::join!(sender.introduce(files), introduction)
    }

    #[tokio::test(flavor = "local")]
    async fn introduction_is_received_and_accepted() {
        let (mut sender, mut receiver) = session_pair().await;
        let (_dir, file) = outgoing_file("notes.txt", b"hello");

        let (sent, introduction) = Box::pin(introduce(
            &mut sender,
            &mut receiver,
            std::slice::from_ref(&file),
            connection_response_frame::Status::Accept,
        ))
        .await;
        sent.unwrap();
        let introduction = introduction.unwrap();
        let [offered] = introduction.files.as_slice() else {
            panic!("expected one file, got {:?}", introduction.files);
        };
        assert_eq!(offered.name(), "notes.txt");
        assert_eq!(offered.size(), 5);
        assert_eq!(offered.payload_id, file.payload_id);
        assert_eq!(introduction.unsupported, 0);
    }

    #[tokio::test(flavor = "local")]
    async fn declined_introduction_is_reported_to_sender() {
        let (mut sender, mut receiver) = session_pair().await;
        let (_dir, file) = outgoing_file("notes.txt", b"hello");

        let (sent, introduction) = Box::pin(introduce(
            &mut sender,
            &mut receiver,
            &[file],
            connection_response_frame::Status::UnsupportedAttachmentType,
        ))
        .await;
        introduction.unwrap();
        sent.unwrap_err();
    }

    #[tokio::test(flavor = "local")]
    async fn texts_are_counted_as_unsupported() {
        let (mut sender, mut receiver) = session_pair().await;
        let introduction = V1Frame {
            r#type: Some(FrameType::Introduction.into()),
            introduction: Some(IntroductionFrame {
                text_metadata: vec![TextMetadata::default()],
                ..Default::default()
            }),
            ..Default::default()
        };
        sender.send(introduction).await.unwrap();

        let introduction = receiver.receive_introduction().await.unwrap();
        assert!(introduction.files.is_empty());
        assert_eq!(introduction.unsupported, 1);
    }

    #[tokio::test(flavor = "local")]
    async fn files_are_received_into_the_directory() {
        let (mut sender, mut receiver) = session_pair().await;
        let contents: Vec<u8> = (0..=u8::MAX).cycle().take(1_500_000).collect();
        let (_src, big) = outgoing_file("big.bin", &contents);
        let (_src2, empty) = outgoing_file("empty", b"");
        let files = [big, empty];
        let offered: Vec<_> = files.iter().map(incoming).collect();
        let dir = TempDir::new().unwrap();

        let (sent, saved) = tokio::join!(
            sender.send_contents(&files, |_, _| {}),
            receiver.receive_files(&offered, dir.path())
        );
        sent.unwrap();
        assert_eq!(
            saved.unwrap(),
            [dir.path().join("big.bin"), dir.path().join("empty")]
        );
        assert_eq!(fs::read(dir.path().join("big.bin")).unwrap(), contents);
        assert_eq!(fs::read(dir.path().join("empty")).unwrap(), b"");
    }

    #[tokio::test(flavor = "local")]
    async fn taken_names_are_numbered() {
        let (mut sender, mut receiver) = session_pair().await;
        let (_src, file) = outgoing_file("notes.txt", b"new");
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("notes.txt"), b"old").unwrap();
        fs::write(dir.path().join("notes (1).txt"), b"older").unwrap();
        let offered = [incoming(&file)];
        let files = [file];

        let (sent, saved) = tokio::join!(
            sender.send_contents(&files, |_, _| {}),
            receiver.receive_files(&offered, dir.path())
        );
        sent.unwrap();
        assert_eq!(saved.unwrap(), [dir.path().join("notes (2).txt")]);
        assert_eq!(fs::read(dir.path().join("notes.txt")).unwrap(), b"old");
        assert_eq!(
            fs::read(dir.path().join("notes (1).txt")).unwrap(),
            b"older"
        );
        assert_eq!(fs::read(dir.path().join("notes (2).txt")).unwrap(), b"new");
    }

    /// Has `sender` send `contents` as payload `id` claiming `size` bytes,
    /// while `receiver` expects `offered`, returning the receiver's error.
    async fn receive_error(id: i64, contents: &[u8], size: u64, offered: IncomingFile) -> String {
        let (mut sender, mut receiver) = session_pair().await;
        let dir = TempDir::new().unwrap();
        let sent = async {
            // The receiver may hang up before the end: only its side matters.
            let _ = sender
                .connection
                .send_file(id, contents, size, |_| {})
                .await;
        };
        let offered = [offered];
        let ((), saved) = tokio::join!(sent, receiver.receive_files(&offered, dir.path()));
        format!("{:#}", saved.unwrap_err())
    }

    fn offered(size: u64) -> IncomingFile {
        IncomingFile {
            name: "notes.txt".to_owned(),
            size,
            payload_id: 1,
        }
    }

    #[tokio::test(flavor = "local")]
    async fn size_differing_from_introduction_is_rejected() {
        assert_eq!(
            receive_error(1, b"hello", 5, offered(3)).await,
            "notes.txt: peer is sending 5 bytes, announced 3"
        );
    }

    #[tokio::test(flavor = "local")]
    async fn unannounced_payload_is_rejected() {
        assert_eq!(
            receive_error(2, b"hello", 5, offered(5)).await,
            "peer sent unannounced payload 2"
        );
    }

    #[tokio::test(flavor = "local")]
    async fn cancellation_stops_receiving() {
        let (mut sender, mut receiver) = session_pair().await;
        let dir = TempDir::new().unwrap();
        let cancel = V1Frame {
            r#type: Some(FrameType::Cancel.into()),
            ..Default::default()
        };
        sender.send(cancel).await.unwrap();

        let err = receiver
            .receive_files(&[offered(5)], dir.path())
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "peer cancelled the transfer");
    }

    #[test]
    fn file_names_are_made_safe() {
        assert_eq!(
            safe_file_name("../../etc/passwd").as_deref(),
            Some("passwd")
        );
        assert_eq!(safe_file_name("dir/").as_deref(), Some("dir"));
        for unusable in ["", ".", "..", "/", "dir/.."] {
            assert_eq!(safe_file_name(unusable), None, "{unusable:?}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn file_names_keep_what_unix_allows() {
        // A backslash is part of the name here, not a separator.
        for name in [r"C:\Users\x\a.txt", "a\nb\x1b[31mc", "  spaced  "] {
            assert_eq!(safe_file_name(name).as_deref(), Some(name));
        }
        assert_eq!(safe_file_name("a\0b").as_deref(), Some("a_b"));
        let long = "x".repeat(300);
        assert_eq!(safe_file_name(&long), Some(long));
    }

    #[cfg(windows)]
    #[test]
    fn file_names_follow_windows_rules() {
        assert_eq!(
            safe_file_name(r"C:\Users\x\a.txt").as_deref(),
            Some("a.txt")
        );
        assert_eq!(safe_file_name(r"..\..\a.txt").as_deref(), Some("a.txt"));
        // A drive-relative path: `C:` is a prefix, not part of the name.
        assert_eq!(safe_file_name("C:a.txt").as_deref(), Some("a.txt"));
        // Then the sanitize-filename crate applies Windows' rules.
        assert_eq!(safe_file_name("a?b.txt").as_deref(), Some("a_b.txt"));
    }

    #[test]
    fn unusable_file_name_is_refused() {
        let err = IncomingFile::from_metadata(FileMetadata {
            name: Some("..".to_owned()),
            size: Some(1),
            payload_id: Some(1),
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(err.to_string(), r#"unusable file name "..""#);
    }

    #[test]
    fn negative_file_size_is_refused() {
        let err = IncomingFile::from_metadata(FileMetadata {
            name: Some("a".to_owned()),
            size: Some(-1),
            payload_id: Some(1),
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "a has size -1");
    }

    #[test]
    fn candidate_names_are_numbered_before_the_extension() {
        let names = |name| candidate_names(name).take(3).collect::<Vec<_>>();
        assert_eq!(names("a.txt"), ["a.txt", "a (1).txt", "a (2).txt"]);
        assert_eq!(
            names("a.tar.gz"),
            ["a.tar.gz", "a.tar (1).gz", "a.tar (2).gz"]
        );
        assert_eq!(names("README"), ["README", "README (1)", "README (2)"]);
        assert_eq!(
            names(".profile"),
            [".profile", ".profile (1)", ".profile (2)"]
        );
    }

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
        let (_dir, file) = outgoing_file("photo.jpg", b"not really a jpeg");

        let metadata = file.metadata().unwrap();
        assert_eq!(metadata.name.as_deref(), Some("photo.jpg"));
        assert_eq!(metadata.size, Some(17));
        assert_eq!(metadata.mime_type.as_deref(), Some("image/jpeg"));
        assert_eq!(metadata.r#type, Some(file_metadata::Type::Image.into()));
    }

    #[test]
    fn outgoing_file_rejects_directories() {
        let dir = TempDir::new().unwrap();
        let err = OutgoingFile::from_path(dir.path()).unwrap_err();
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
        let (_dir, file) = outgoing_file("notes.txt", b"hello");
        let payload_id = file.payload_id;
        let (addr, responder) = spawn_accepting_responder(async move |peer| {
            assert_eq!(peer.receive_file().await?, (payload_id, b"hello".to_vec()));
            Ok(())
        })
        .await;
        let mut session = session(addr).await;

        let mut sent_bytes = 0;
        session
            .send_contents(&[file], |_, len| sent_bytes += len)
            .await
            .unwrap();
        assert_eq!(sent_bytes, 5);
        responder.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "local")]
    async fn cancellation_stops_sending() {
        let (_dir, file) = outgoing_file("big.bin", &vec![0; 16 * 1024 * 1024]);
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

        let err = session
            .send_contents(std::slice::from_ref(&file), |_, _| {})
            .await
            .unwrap_err();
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
