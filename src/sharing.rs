//! Quick Share protocol: sharing frames carried as bytes payloads over a
//! secure connection.

use anyhow::{Context, bail};
use prost::Message;
use rand::Rng;
use tracing::debug;

use crate::connection::SecureConnection;
use crate::proto::sharing::{
    Frame, PairedKeyEncryptionFrame, PairedKeyResultFrame, V1Frame, frame,
    paired_key_result_frame::Status, v1_frame::FrameType,
};

/// Length of a real `signed_data`, an ECDSA signature in DER form.
const SIGNED_DATA_LEN: usize = 72;

/// Exchanges paired key frames, which let devices signed in to related
/// accounts recognise each other.
///
/// Without account certificates there is nothing real to prove, so this sends
/// random data and reports being unable to verify the peer. The peer then treats
/// us as an unknown device, which is enough to share with anyone accepting from
/// everyone.
pub fn exchange_paired_keys(connection: &mut SecureConnection) -> anyhow::Result<()> {
    send(connection, paired_key_encryption()).context("sending paired key encryption")?;
    receive(connection, FrameType::PairedKeyEncryption)?;
    send(connection, paired_key_result()).context("sending paired key result")?;
    let result = receive(connection, FrameType::PairedKeyResult)?;
    let status = result
        .paired_key_result
        .and_then(|result| result.status)
        .map(Status::try_from);
    debug!(?status, "peer paired key result");
    Ok(())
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
    rand::thread_rng().fill(bytes.as_mut_slice());
    bytes
}

fn paired_key_result() -> V1Frame {
    V1Frame {
        r#type: Some(FrameType::PairedKeyResult.into()),
        paired_key_result: Some(PairedKeyResultFrame {
            status: Some(Status::Unable.into()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn send(connection: &mut SecureConnection, frame: V1Frame) -> anyhow::Result<()> {
    let frame = Frame {
        version: Some(frame::Version::V1.into()),
        v1: Some(frame),
    };
    connection.send_bytes(&frame.encode_to_vec())
}

/// Receives the next sharing frame, failing unless it is of type `expected`.
fn receive(connection: &mut SecureConnection, expected: FrameType) -> anyhow::Result<V1Frame> {
    let bytes = connection
        .receive_bytes()
        .with_context(|| format!("receiving {expected:?}"))?;
    let frame = Frame::decode(bytes.as_slice())?
        .v1
        .context("sharing frame without v1 content")?;
    if frame.r#type != Some(expected.into()) {
        bail!(
            "expected {expected:?}, peer sent {}",
            describe_frame_type(frame.r#type)
        );
    }
    Ok(frame)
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
    use super::*;
    use crate::connection::testing::{Peer, connect, spawn_accepting_responder};

    fn peer_send(peer: &mut Peer, frame: V1Frame) -> anyhow::Result<()> {
        peer.send_bytes(
            &Frame {
                version: Some(frame::Version::V1.into()),
                v1: Some(frame),
            }
            .encode_to_vec(),
        )
    }

    fn peer_receive(peer: &mut Peer) -> anyhow::Result<V1Frame> {
        Ok(Frame::decode(peer.receive_bytes()?.as_slice())?.v1.unwrap())
    }

    #[test]
    fn paired_keys_are_exchanged() {
        let (addr, responder) = spawn_accepting_responder(|peer| {
            let encryption = peer_receive(peer)?.paired_key_encryption.unwrap();
            assert_eq!(encryption.secret_id_hash.unwrap().len(), 6);
            assert_eq!(encryption.signed_data.unwrap().len(), SIGNED_DATA_LEN);
            peer_send(peer, paired_key_encryption())?;

            let result = peer_receive(peer)?.paired_key_result.unwrap();
            assert_eq!(result.status, Some(Status::Unable.into()));
            peer_send(peer, paired_key_result())
        });
        let (_, mut connection) = connect(addr);

        exchange_paired_keys(&mut connection).unwrap();
        responder.join().unwrap().unwrap();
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

    #[test]
    fn unexpected_frame_is_reported() {
        let (addr, _responder) = spawn_accepting_responder(|peer| {
            peer_receive(peer)?;
            peer_send(peer, paired_key_result())
        });
        let (_, mut connection) = connect(addr);

        let err = exchange_paired_keys(&mut connection).unwrap_err();
        assert_eq!(
            err.to_string(),
            "expected PairedKeyEncryption, peer sent PairedKeyResult"
        );
    }
}
