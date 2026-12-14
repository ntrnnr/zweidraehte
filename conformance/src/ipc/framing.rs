//! Length-prefixed postcard framing for the conformance IPC protocol.
//!
//! # Wire format
//!
//! ```text
//! [len: 2B LE][postcard bytes ...]
//! ```
//!
//! The 2-byte little-endian length prefix delimits one postcard-
//! serialized message. Postcard itself is a stream codec — it does not
//! know where one message ends and the next begins on a shared stream,
//! which is why we need the length prefix.
//!
//! `MAX_PAYLOAD` is generous (64 KiB − 2) so log forwarding with long
//! hex-dump messages fits. Real protocol messages are a few hundred
//! bytes at most.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;

use async_io::Async;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Header size on the wire (length prefix only; postcard has no magic).
const HEADER_SIZE: usize = 2;

/// Upper bound on the postcard payload in a single frame.
///
/// Chosen so `usize <= u16::MAX` is guaranteed to fit. No real
/// conformance message approaches this; log entries with large hex
/// dumps are the only realistic consumers.
pub const MAX_PAYLOAD: usize = u16::MAX as usize;

/// Encode `msg` into a fresh `Vec<u8>` via postcard.
///
/// Returned buffer does not include the wire-format length prefix —
/// that's added by the `write_frame_*` helpers.
pub fn encode<M: Serialize>(msg: &M) -> io::Result<Vec<u8>> {
    postcard::to_allocvec(msg).map_err(|e| io::Error::other(format!("postcard encode: {e}")))
}

/// Decode a postcard payload into `M`.
pub fn decode<M: DeserializeOwned>(bytes: &[u8]) -> io::Result<M> {
    postcard::from_bytes(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("postcard decode: {e}")))
}

// ============================================================================
// Blocking helpers (used by the IpcLogger in the DUT binaries, which can't
// depend on an async runtime since `log::log!` may fire from any context).
// ============================================================================

/// Encode `msg` and write it as a length-prefixed frame on a blocking
/// stream. Panics on oversized payload — logging callers should keep
/// messages under `MAX_PAYLOAD`.
pub fn write_msg_blocking<M: Serialize>(stream: &mut UnixStream, msg: &M) -> io::Result<()> {
    let payload = encode(msg)?;
    write_frame_blocking(stream, &payload)
}

/// Write a pre-encoded payload as a length-prefixed frame.
///
/// The header and payload are concatenated into a single buffer before
/// writing, so one kernel `write()` call covers the whole frame. On a
/// Unix socketpair, writes shorter than `PIPE_BUF` (4 KiB on Linux)
/// are atomic — this matters when the logger and the async link
/// layer share the same socket: interleaved partial writes would
/// corrupt postcard frames.
pub fn write_frame_blocking(stream: &mut UnixStream, payload: &[u8]) -> io::Result<()> {
    assert!(payload.len() <= MAX_PAYLOAD, "IPC payload too large: {}", payload.len());
    let len = payload.len() as u16;
    let mut buf = Vec::with_capacity(HEADER_SIZE + payload.len());
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(payload);
    stream.write_all(&buf)
}

/// Read one length-prefixed frame from a blocking stream and decode it
/// as `M`. The BCU2 DUT's main loop polls with a short `SO_RCVTIMEO`;
/// a timeout before the first header byte surfaces as
/// `WouldBlock`/`TimedOut` for the caller to treat as "no message
/// yet". Returns `Ok(None)` on clean EOF.
///
/// Once the first byte of a frame has arrived, the rest is read
/// through timeouts: protocol writes are single sub-PIPE_BUF kernel
/// writes, so the remainder is already buffered or imminently will be.
pub fn read_msg_blocking<M: DeserializeOwned>(stream: &mut UnixStream) -> io::Result<Option<M>> {
    let mut header = [0u8; HEADER_SIZE];
    if !read_exact_blocking(stream, &mut header, true)? {
        return Ok(None);
    }

    let len = u16::from_le_bytes(header) as usize;

    let mut payload = vec![0u8; len];
    if len > 0 && !read_exact_blocking(stream, &mut payload, false)? {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "partial frame"));
    }

    decode(&payload).map(Some)
}

/// Fill `buf` from a blocking stream. `bail_on_timeout` propagates the
/// first read's timeout to the caller (the polling case); after any
/// byte has been consumed, timeouts keep retrying so a frame is never
/// half-read and lost. Returns `Ok(false)` on EOF before the first
/// byte.
fn read_exact_blocking(stream: &mut UnixStream, buf: &mut [u8], bail_on_timeout: bool) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match stream.read(&mut buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "partial frame")),
            Ok(n) => filled += n,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                if bail_on_timeout && filled == 0 {
                    return Err(e);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

// ============================================================================
// Async helpers (used everywhere in the parent harness and the child's
// IPC endpoint main loop).
// ============================================================================

/// Encode `msg` and write it as a length-prefixed frame on an async
/// stream.
pub async fn write_msg_async<M: Serialize>(stream: &Async<UnixStream>, msg: &M) -> io::Result<()> {
    let payload = encode(msg)?;
    write_frame_async(stream, &payload).await
}

/// Write a pre-encoded payload as a length-prefixed frame on an async
/// stream.
///
/// Concatenates header + payload into a single buffer and writes it in
/// one `.await` cycle per kernel `write()`. On a Unix socketpair,
/// writes shorter than `PIPE_BUF` (4 KiB) are atomic at the kernel
/// level, so other fds duped from the same socketpair (e.g. the
/// blocking log forwarder) can't interleave partial bytes with our
/// frames.
///
/// Frames larger than `PIPE_BUF` would theoretically split; in
/// practice conformance payloads are far smaller than 4 KiB so we
/// don't handle that case specially — a warning is logged if
/// payload exceeds `PIPE_BUF`.
pub async fn write_frame_async(stream: &Async<UnixStream>, payload: &[u8]) -> io::Result<()> {
    assert!(payload.len() <= MAX_PAYLOAD, "IPC payload too large: {}", payload.len());
    let len = payload.len() as u16;
    let total = HEADER_SIZE + payload.len();
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(payload);

    // Writes above PIPE_BUF are not atomic — log a warning so we
    // notice if conformance frames ever grow that big.
    const PIPE_BUF: usize = 4096;
    if total > PIPE_BUF {
        log::warn!("IPC frame size {} exceeds PIPE_BUF ({}) — atomicity not guaranteed", total, PIPE_BUF);
    }

    let mut written = 0;
    while written < buf.len() {
        stream.writable().await?;
        match stream.get_ref().write(&buf[written..]) {
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Reads length-prefixed frames from an async stream, keeping the bytes of
/// an unfinished frame between calls.
///
/// [`FrameReader::read_msg`] is cancellation-safe, which a reader that
/// fills a header and then a payload buffer is not. Both sides race a
/// read against something else: the runner against a short deadline
/// while it waits for unsolicited frames, the DUT against its outbox.
/// A race lost between the header and the payload would drop the bytes
/// already read with the future, and with them the message: a log
/// record most often, sometimes the frame a client waits for. Here a
/// read moves whatever the socket holds into `pending` before the next
/// await, so a dropped future loses nothing.
///
/// One reader belongs to one stream for its whole life: the buffered
/// bytes are that stream's.
#[derive(Debug, Default)]
pub struct FrameReader {
    pending: Vec<u8>,
}

impl FrameReader {
    pub fn new() -> Self {
        Self::default()
    }

    /// Read one frame and decode it as `M`.
    ///
    /// Returns `Ok(None)` on clean EOF between frames; EOF inside a frame
    /// is `UnexpectedEof`.
    pub async fn read_msg<M: DeserializeOwned>(&mut self, stream: &Async<UnixStream>) -> io::Result<Option<M>> {
        loop {
            if let Some(payload) = self.take_frame() {
                return decode(&payload).map(Some);
            }

            // The only await point. Nothing has been taken from the
            // socket since the last time `pending` was brought up to date.
            stream.readable().await?;

            let mut chunk = [0u8; 4096];
            match stream.get_ref().read(&mut chunk) {
                Ok(0) if self.pending.is_empty() => return Ok(None),
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "partial frame")),
                Ok(n) => self.pending.extend_from_slice(&chunk[..n]),
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// The payload of the first complete frame in `pending`, removed from it.
    fn take_frame(&mut self) -> Option<Vec<u8>> {
        let header = self.pending.get(..HEADER_SIZE)?;
        let len = u16::from_le_bytes([header[0], header[1]]) as usize;
        let end = HEADER_SIZE + len;

        if self.pending.len() < end {
            return None;
        }

        let payload = self.pending[HEADER_SIZE..end].to_vec();
        self.pending.drain(..end);

        Some(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use core::time::Duration;

    use async_io::Timer;
    use futures_lite::future::{block_on, or};

    fn pair() -> (UnixStream, Async<UnixStream>) {
        let (writer, reader) = UnixStream::pair().expect("a socket pair is available");
        (writer, Async::new(reader).expect("a socket can be registered"))
    }

    /// The header alone, then the payload once the first read gave up.
    #[test]
    fn a_read_cancelled_inside_a_frame_loses_none_of_it() {
        let (mut writer, reader) = pair();
        let payload = encode(&"the frame a client waits for".to_string()).expect("a string encodes");
        let mut frame = (payload.len() as u16).to_le_bytes().to_vec();
        frame.extend_from_slice(&payload);

        let mut frames = FrameReader::new();
        writer.write_all(&frame[..HEADER_SIZE]).expect("the header is written");

        let first = block_on(or(async { Some(frames.read_msg::<String>(&reader).await) }, async {
            Timer::after(Duration::from_millis(20)).await;
            None
        }));
        assert!(first.is_none(), "a frame without its payload is not complete");

        writer.write_all(&frame[HEADER_SIZE..]).expect("the payload is written");
        let message = block_on(frames.read_msg::<String>(&reader)).expect("the frame reads");

        assert_eq!(message.as_deref(), Some("the frame a client waits for"));
    }

    #[test]
    fn frames_written_together_are_read_one_by_one() {
        let (mut writer, reader) = pair();
        write_msg_blocking(&mut writer, &1u32).expect("the first frame is written");
        write_msg_blocking(&mut writer, &2u32).expect("the second frame is written");
        drop(writer);

        let mut frames = FrameReader::new();

        assert_eq!(block_on(frames.read_msg::<u32>(&reader)).expect("a frame reads"), Some(1));
        assert_eq!(block_on(frames.read_msg::<u32>(&reader)).expect("a frame reads"), Some(2));
        assert_eq!(block_on(frames.read_msg::<u32>(&reader)).expect("EOF reads"), None);
    }

    #[test]
    fn eof_inside_a_frame_is_an_error() {
        let (mut writer, reader) = pair();
        writer.write_all(&[5, 0, 1]).expect("part of a frame is written");
        drop(writer);

        let error = block_on(FrameReader::new().read_msg::<u32>(&reader)).expect_err("a cut frame fails");

        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
