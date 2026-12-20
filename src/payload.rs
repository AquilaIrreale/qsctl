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

//! Payloads: data carried over a secure connection as a sequence of chunks.
//!
//! Each chunk is a [`PayloadTransferFrame`] naming the payload by id, with its
//! type, total size, and the chunk's offset. The last chunk is flagged as such
//! and carries no data. Quick Share frames travel as bytes payloads.

use std::collections::HashMap;

use anyhow::{Context, bail};

use crate::proto::connections::{
    OfflineFrame, PayloadTransferFrame, V1Frame, offline_frame,
    payload_transfer_frame::{
        PacketType, PayloadChunk, PayloadHeader, payload_chunk::Flags, payload_header::PayloadType,
    },
    v1_frame,
};

/// Largest bytes payload accepted from a peer.
const MAX_BYTES_PAYLOAD_LEN: usize = 5 * 1024 * 1024;

/// Frames sending `data` as a single bytes payload with the given `id`.
pub fn bytes_payload(id: i64, data: &[u8]) -> [OfflineFrame; 2] {
    let total_size = i64::try_from(data.len()).expect("payload fits in i64");
    let header = PayloadHeader {
        id: Some(id),
        r#type: Some(PayloadType::Bytes.into()),
        total_size: Some(total_size),
        ..Default::default()
    };
    [
        chunk_frame(header.clone(), 0, data.to_vec(), false),
        chunk_frame(header, total_size, Vec::new(), true),
    ]
}

/// Frame carrying the chunk of file payload `id` that starts at `offset`.
///
/// Sizes and offsets are `int64` on the wire; `total_size` must fit.
pub fn file_chunk(id: i64, total_size: u64, offset: u64, body: Vec<u8>) -> OfflineFrame {
    chunk_frame(file_header(id, total_size), wire_size(offset), body, false)
}

/// Frame ending file payload `id`, after all its chunks.
pub fn file_end(id: i64, total_size: u64) -> OfflineFrame {
    chunk_frame(
        file_header(id, total_size),
        wire_size(total_size),
        Vec::new(),
        true,
    )
}

fn file_header(id: i64, total_size: u64) -> PayloadHeader {
    PayloadHeader {
        id: Some(id),
        r#type: Some(PayloadType::File.into()),
        total_size: Some(wire_size(total_size)),
        ..Default::default()
    }
}

fn wire_size(size: u64) -> i64 {
    i64::try_from(size).expect("file sizes are checked to fit in int64")
}

fn chunk_frame(header: PayloadHeader, offset: i64, body: Vec<u8>, last: bool) -> OfflineFrame {
    OfflineFrame {
        version: Some(offline_frame::Version::V1.into()),
        v1: Some(V1Frame {
            r#type: Some(v1_frame::FrameType::PayloadTransfer.into()),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Data.into()),
                payload_header: Some(header),
                payload_chunk: Some(PayloadChunk {
                    flags: Some(if last { Flags::LastChunk.into() } else { 0 }),
                    offset: Some(offset),
                    body: Some(body),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

/// What a payload transfer frame delivers, once handled by a [`Reassembler`].
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    /// A complete bytes payload.
    Bytes(Vec<u8>),
    /// One chunk of a file payload, passed on as it arrives.
    FileChunk(FileChunk),
}

/// A chunk of a file payload, with sizes checked to be non-negative.
#[derive(Debug, PartialEq, Eq)]
pub struct FileChunk {
    pub id: i64,
    pub total_size: u64,
    pub offset: u64,
    pub body: Vec<u8>,
    /// Whether this is the last chunk, which carries no data.
    pub last: bool,
}

/// Reassembles incoming bytes payloads from their chunks, and passes file
/// chunks on.
#[derive(Debug, Default)]
pub struct Reassembler {
    partial: HashMap<i64, Vec<u8>>,
}

impl Reassembler {
    /// Takes in one payload transfer frame, returning a bytes payload once its
    /// last chunk arrives, or a file chunk at once. Control packets and other
    /// payload types are ignored.
    pub fn accept(&mut self, frame: PayloadTransferFrame) -> anyhow::Result<Option<Incoming>> {
        if frame.packet_type != Some(PacketType::Data.into()) {
            return Ok(None);
        }
        let header = frame
            .payload_header
            .context("payload chunk without header")?;
        let id = header.id.context("payload chunk without id")?;
        let chunk = frame.payload_chunk.context("payload frame without chunk")?;
        let last = chunk.flags.unwrap_or(0) & i32::from(Flags::LastChunk) != 0;

        match header.r#type.map(PayloadType::try_from) {
            Some(Ok(PayloadType::Bytes)) => {}
            Some(Ok(PayloadType::File)) => {
                let total_size = header.total_size.context("file chunk without size")?;
                let offset = chunk.offset.unwrap_or(0);
                return Ok(Some(Incoming::FileChunk(FileChunk {
                    id,
                    total_size: u64::try_from(total_size)
                        .with_context(|| format!("payload {id} has size {total_size}"))?,
                    offset: u64::try_from(offset)
                        .with_context(|| format!("payload {id} chunk at offset {offset}"))?,
                    body: chunk.body.unwrap_or_default(),
                    last,
                })));
            }
            _ => return Ok(None),
        }

        let data = self.partial.entry(id).or_default();
        let offset = chunk.offset.unwrap_or(0);
        if usize::try_from(offset).ok() != Some(data.len()) {
            bail!(
                "payload {id} chunk at offset {offset}, expected {}",
                data.len()
            );
        }
        data.extend(chunk.body.unwrap_or_default());
        if data.len() > MAX_BYTES_PAYLOAD_LEN {
            bail!("payload {id} exceeds {MAX_BYTES_PAYLOAD_LEN} bytes");
        }

        if last {
            Ok(self.partial.remove(&id).map(Incoming::Bytes))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transfer(frame: OfflineFrame) -> PayloadTransferFrame {
        frame.v1.unwrap().payload_transfer.unwrap()
    }

    #[test]
    fn bytes_payload_round_trip() {
        let mut reassembler = Reassembler::default();
        let [data, last] = bytes_payload(7, b"hello");
        assert_eq!(reassembler.accept(transfer(data)).unwrap(), None);
        assert_eq!(
            reassembler.accept(transfer(last)).unwrap(),
            Some(Incoming::Bytes(b"hello".to_vec()))
        );
    }

    #[test]
    fn file_chunks_are_passed_on() {
        let mut reassembler = Reassembler::default();
        assert_eq!(
            reassembler
                .accept(transfer(file_chunk(3, 10, 4, b"data".to_vec())))
                .unwrap(),
            Some(Incoming::FileChunk(FileChunk {
                id: 3,
                total_size: 10,
                offset: 4,
                body: b"data".to_vec(),
                last: false,
            }))
        );
        assert_eq!(
            reassembler.accept(transfer(file_end(3, 10))).unwrap(),
            Some(Incoming::FileChunk(FileChunk {
                id: 3,
                total_size: 10,
                offset: 10,
                body: Vec::new(),
                last: true,
            }))
        );
    }

    #[test]
    fn negative_file_offset_is_rejected() {
        let mut frame = transfer(file_chunk(3, 10, 0, Vec::new()));
        frame.payload_chunk.as_mut().unwrap().offset = Some(-1);
        let err = Reassembler::default().accept(frame).unwrap_err();
        assert_eq!(err.to_string(), "payload 3 chunk at offset -1");
    }

    #[test]
    fn interleaved_payloads_are_kept_apart() {
        let mut reassembler = Reassembler::default();
        let [a_data, a_last] = bytes_payload(1, b"a");
        let [b_data, b_last] = bytes_payload(2, b"b");
        reassembler.accept(transfer(a_data)).unwrap();
        reassembler.accept(transfer(b_data)).unwrap();
        assert_eq!(
            reassembler.accept(transfer(b_last)).unwrap(),
            Some(Incoming::Bytes(b"b".to_vec()))
        );
        assert_eq!(
            reassembler.accept(transfer(a_last)).unwrap(),
            Some(Incoming::Bytes(b"a".to_vec()))
        );
    }

    #[test]
    fn out_of_order_chunk_is_rejected() {
        let mut reassembler = Reassembler::default();
        let [_, last] = bytes_payload(1, b"hello");
        let err = reassembler.accept(transfer(last)).unwrap_err();
        assert_eq!(err.to_string(), "payload 1 chunk at offset 5, expected 0");
    }

    #[test]
    fn control_packets_are_ignored() {
        let frame = PayloadTransferFrame {
            packet_type: Some(PacketType::Control.into()),
            ..Default::default()
        };
        assert_eq!(Reassembler::default().accept(frame).unwrap(), None);
    }
}
