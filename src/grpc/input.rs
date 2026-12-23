use std::collections::VecDeque;

use slopio::http::HeaderMap;

use super::frame::{Accumulating, GrpcFrame};
use super::prefix::{PREFIX_LEN, Prefix, PrefixRead};
use super::request::{AnnouncedEncoding, GrpcFormat};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcError {
    MessageTooLarge {
        declared: u32,
    },
    InvalidCompressedFlag(u8),
    CompressedWithoutEncoding,
    UnsupportedEncoding,
    /// No longer returned: past [`GrpcInput::QUEUE_LIMIT`] the peer is held
    /// back by its window rather than refused.
    TooManyMessages,
    Truncated,
}

enum Reading {
    Prefix(Prefix),
    Frame(Accumulating),
}

/// Message boundaries owe nothing to DATA frames: a prefix may straddle two,
/// and one frame may hold several messages.
pub struct GrpcInput {
    reading: Reading,
    ready: VecDeque<GrpcFrame>,
    /// Bytes of the messages in `ready`, prefixes aside.
    ready_bytes: usize,
    /// What came once `ready` was full, not parsed yet: it is from `parsed`
    /// on. Never anything here while `ready` is empty, so `ready` alone says
    /// whether the handler is behind.
    waiting: Vec<u8>,
    parsed: usize,
    /// The body is over, though `waiting` may still hold some of it.
    ended: bool,
    /// Set once, by the first thing wrong with the body. Nothing after it is
    /// read: the framing is lost.
    failed: Option<GrpcError>,
    failure_taken: bool,
    announced: AnnouncedEncoding,
    format: GrpcFormat,
    message_limit: usize,
}

impl GrpcInput {
    /// Largest message held unless [`with_message_limit`] says otherwise, and
    /// gRPC's own default.
    ///
    /// Not tied to any window: DATA bytes are consumed and credited back the
    /// moment they land, so a message may be far larger than a stream's
    /// window. What bounds memory is this limit, checked at the prefix, times
    /// the streams open at once, or a server's
    /// [`max_buffered_bytes`](crate::server::Limits::max_buffered_bytes) if
    /// that is less.
    ///
    /// [`with_message_limit`]: Self::with_message_limit
    pub const MESSAGE_LIMIT: usize = 4 * 1024 * 1024;

    /// Most messages parsed ahead of the handler. The window bounds them in
    /// bytes and not in entries: a peer sending the smallest messages it can
    /// into a stream nobody is draining spends 64 KiB of window on some
    /// thirteen thousand of them.
    ///
    /// Not a limit on the peer: past it, bytes are kept as they came and
    /// parsed as messages are taken. They hold their credit meanwhile, so one
    /// stream window bounds them.
    pub const QUEUE_LIMIT: usize = 256;

    pub fn new(format: GrpcFormat, fields: &HeaderMap) -> Self {
        Self {
            reading: Reading::Prefix(Prefix::new()),
            ready: VecDeque::new(),
            ready_bytes: 0,
            waiting: Vec::new(),
            parsed: 0,
            ended: false,
            failed: None,
            failure_taken: false,
            announced: AnnouncedEncoding::of(fields),
            format,
            message_limit: Self::MESSAGE_LIMIT,
        }
    }

    pub fn with_message_limit(mut self, limit: usize) -> Self {
        self.message_limit = limit;
        self
    }

    /// Bytes received and not taken yet, of whole messages and of the one
    /// still arriving.
    pub fn buffered(&self) -> usize {
        let arriving = match &self.reading {
            Reading::Prefix(_) => 0,
            Reading::Frame(frame) => frame.received(),
        };
        self.ready_bytes + (self.waiting.len() - self.parsed) + arriving
    }

    /// Whether the peer has begun a message and not finished it. Between two
    /// it owes nothing, however long that lasts.
    pub fn is_inside_message(&self) -> bool {
        !matches!(&self.reading, Reading::Prefix(prefix) if prefix.is_untouched())
    }

    /// While a whole message is waiting, the bytes that arrive hold their
    /// credit: the window is what tells the peer the handler is behind.
    pub fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    /// Nothing here knows about flow control: whether the bytes keep their
    /// credit is decided by the caller, from [`has_ready`] after it.
    ///
    /// [`has_ready`]: Self::has_ready
    pub fn push(&mut self, payload: &[u8]) -> bool {
        // Behind what already waits, or the messages would change order.
        if !self.waiting.is_empty() {
            self.waiting.extend_from_slice(payload);
            return false;
        }
        let (parsed, wake) = self.parse(payload);
        if self.failed.is_none() {
            self.waiting.extend_from_slice(&payload[parsed..]);
        }
        wake || self.failed.is_some()
    }

    /// Until `ready` is full or the body fails. How much was parsed, and
    /// whether a message came of it.
    fn parse(&mut self, bytes: &[u8]) -> (usize, bool) {
        let mut at = 0;
        let mut wake = false;
        while at < bytes.len() && self.failed.is_none() && self.ready.len() < Self::QUEUE_LIMIT {
            // Cut at what the current piece is missing: it refuses more.
            let missing = match &self.reading {
                Reading::Prefix(prefix) => prefix.missing(),
                Reading::Frame(frame) => frame.missing(),
            };
            let mine = &bytes[at..bytes.len().min(at + missing)];
            at += mine.len();
            match &mut self.reading {
                Reading::Prefix(prefix) => prefix.push(mine).expect("cut at `missing`"),
                Reading::Frame(frame) => frame.push(mine).expect("cut at `missing`"),
            }
            wake |= self.advance();
        }
        (at, wake)
    }

    /// Parses what waits, once there is room for it. Leaves `ready` empty
    /// only if nothing waits any more.
    fn resume(&mut self) {
        if self.waiting.is_empty() {
            return;
        }
        let waiting = std::mem::take(&mut self.waiting);
        let (parsed, _) = self.parse(&waiting[self.parsed..]);
        self.parsed += parsed;
        // Let go of once parsed, or for good if the framing is lost.
        if self.parsed < waiting.len() && self.failed.is_none() {
            self.waiting = waiting;
        } else {
            self.parsed = 0;
            self.check_end();
        }
    }

    /// A loop because a prefix announcing zero bytes is a frame that is whole
    /// the moment it begins. At most one message comes of a call.
    fn advance(&mut self) -> bool {
        let mut became_ready = false;
        loop {
            match std::mem::replace(&mut self.reading, Reading::Prefix(Prefix::new())) {
                Reading::Prefix(prefix) => match prefix.finish() {
                    Ok(read) => match self.begin(read) {
                        Ok(frame) => self.reading = Reading::Frame(frame),
                        Err(error) => {
                            self.failed = Some(error);
                            return became_ready;
                        }
                    },
                    Err(prefix) => {
                        self.reading = Reading::Prefix(prefix);
                        return became_ready;
                    }
                },
                Reading::Frame(frame) => match frame.finish() {
                    Ok(frame) => {
                        self.ready_bytes += frame.wire_len() - PREFIX_LEN;
                        self.ready.push_back(frame);
                        became_ready = true;
                    }
                    Err(frame) => {
                        self.reading = Reading::Frame(frame);
                        return became_ready;
                    }
                },
            }
        }
    }

    /// Refuses a message at its prefix, before anything is reserved for a
    /// length the peer has only claimed.
    fn begin(&self, read: PrefixRead) -> Result<Accumulating, GrpcError> {
        let encoding = match (read.compressed_flag, self.announced) {
            (0, _) => None,
            (1, AnnouncedEncoding::Known(encoding)) => Some(encoding),
            (1, AnnouncedEncoding::None) => return Err(GrpcError::CompressedWithoutEncoding),
            (1, AnnouncedEncoding::Unknown) => return Err(GrpcError::UnsupportedEncoding),
            (flag, _) => return Err(GrpcError::InvalidCompressedFlag(flag)),
        };
        if read.length as usize > self.message_limit {
            return Err(GrpcError::MessageTooLarge {
                declared: read.length,
            });
        }
        Ok(Accumulating::new(
            read.length as usize,
            encoding,
            self.format,
        ))
    }

    pub fn end(&mut self) {
        self.ended = true;
        self.check_end();
    }

    /// Whether the body ended inside a message, which cannot be told while
    /// some of it still waits.
    fn check_end(&mut self) {
        if !self.ended || !self.waiting.is_empty() {
            return;
        }
        if self.is_inside_message() && self.failed.is_none() {
            self.failed = Some(GrpcError::Truncated);
        }
    }

    pub fn take(&mut self) -> Option<Result<GrpcFrame, GrpcError>> {
        if let Some(frame) = self.ready.pop_front() {
            self.ready_bytes -= frame.wire_len() - PREFIX_LEN;
            // Before returning: the caller asks `has_ready` next, to know
            // whether credit may go back.
            if self.ready.is_empty() {
                self.resume();
            }
            return Some(Ok(frame));
        }
        if self.failure_taken {
            return None;
        }
        let failure = self.failed?;
        self.failure_taken = true;
        Some(Err(failure))
    }
}

#[cfg(test)]
mod tests {
    use super::super::GrpcEncoding;
    use super::*;
    use slopio::http;

    fn input(encoding: Option<&'static str>) -> GrpcInput {
        let mut fields = HeaderMap::new();
        if let Some(encoding) = encoding {
            fields.insert("grpc-encoding", http::HeaderValue::from_static(encoding));
        }
        GrpcInput::new(GrpcFormat::Proto, &fields)
    }

    fn framed(flag: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![flag];
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn data(taken: Option<Result<GrpcFrame, GrpcError>>) -> Vec<u8> {
        match taken {
            Some(Ok(GrpcFrame::Uncompressed(frame))) => frame.into_data().into_vec(),
            other => panic!("not an uncompressed frame: {other:?}"),
        }
    }

    #[test]
    fn frames_come_out_whole_wherever_the_bytes_are_cut() {
        let bytes = [framed(0, b"first"), framed(0, b""), framed(0, b"third one")].concat();

        for cut in 0..=bytes.len() {
            let mut input = input(None);
            let wakes = [&bytes[..cut], &bytes[cut..]]
                .into_iter()
                .filter(|piece| input.push(piece))
                .count();
            input.end();

            assert!(wakes >= 1, "cut {cut}");
            assert_eq!(data(input.take()), b"first", "cut {cut}");
            assert_eq!(data(input.take()), b"", "cut {cut}: empty is a message");
            assert_eq!(data(input.take()), b"third one", "cut {cut}");
            assert_eq!(input.take(), None, "cut {cut}");
        }
    }

    #[test]
    fn an_end_inside_a_message_is_a_truncated_body() {
        for cut in 1..framed(0, b"whole").len() {
            let mut input = input(None);
            input.push(&framed(0, b"whole")[..cut]);
            input.end();
            assert_eq!(input.take(), Some(Err(GrpcError::Truncated)), "cut {cut}");
            assert_eq!(input.take(), None, "cut {cut}: told once");
        }
    }

    #[test]
    fn what_was_whole_before_a_failure_is_still_delivered() {
        let mut input = input(None);
        let bytes = [framed(0, b"fine"), framed(2, b"not")].concat();
        assert!(input.push(&bytes));

        assert_eq!(data(input.take()), b"fine");
        assert_eq!(input.take(), Some(Err(GrpcError::InvalidCompressedFlag(2))));
        assert_eq!(input.take(), None);
    }

    #[test]
    fn a_compressed_message_needs_an_encoding_with_a_name() {
        for (announced, expected) in [
            (None, GrpcError::CompressedWithoutEncoding),
            (Some("identity"), GrpcError::CompressedWithoutEncoding),
            (Some("snappy"), GrpcError::UnsupportedEncoding),
        ] {
            let mut input = input(announced);
            input.push(&framed(1, b"zz"));
            assert_eq!(input.take(), Some(Err(expected)), "{announced:?}");
        }

        let mut gzip = input(Some("gzip"));
        gzip.push(&framed(1, b"zz"));
        match gzip.take() {
            Some(Ok(GrpcFrame::Compressed(frame))) => {
                assert_eq!(frame.encoding(), GrpcEncoding::Gzip);
                assert_eq!(frame.compressed_bytes(), b"zz");
            }
            other => panic!("not a compressed frame: {other:?}"),
        }
    }

    #[test]
    fn messages_past_the_limit_wait_unparsed_and_all_arrive_in_order() {
        const COUNT: u32 = 5 * GrpcInput::QUEUE_LIMIT as u32 + 7;
        let bytes: Vec<u8> = (0..COUNT)
            .flat_map(|n| framed(0, &n.to_be_bytes()))
            .collect();

        // Whole, and cut where neither a message nor a prefix ends.
        for cut in [bytes.len(), 1000] {
            let mut input = input(None);
            for piece in bytes.chunks(cut) {
                input.push(piece);
                assert!(input.ready.len() <= GrpcInput::QUEUE_LIMIT, "cut {cut}");
            }
            input.end();

            for n in 0..COUNT {
                assert!(input.has_ready(), "cut {cut}, message {n}");
                assert_eq!(data(input.take()), n.to_be_bytes(), "cut {cut}");
                assert!(input.ready.len() <= GrpcInput::QUEUE_LIMIT, "cut {cut}");
            }
            assert!(!input.has_ready(), "cut {cut}");
            assert_eq!(input.take(), None, "cut {cut}: nothing went wrong");
            assert_eq!(input.waiting.capacity(), 0, "cut {cut}: let go of");
        }
    }

    /// The caller returns credit once nothing is ready, which is what lets
    /// the rest of a message begun behind the full queue arrive.
    #[test]
    fn a_message_begun_behind_a_full_queue_is_finished_later() {
        let mut input = input(None);
        let large = framed(0, &[7; 3000]);
        input.push(&framed(0, b"x").repeat(GrpcInput::QUEUE_LIMIT));
        input.push(&large[..1000]);
        for left in (0..GrpcInput::QUEUE_LIMIT).rev() {
            assert_eq!(data(input.take()), b"x");
            assert_eq!(input.has_ready(), left > 0);
        }
        assert_eq!(input.take(), None, "not whole yet");

        assert!(input.push(&large[1000..]), "whole now: the reader is woken");
        input.end();
        assert_eq!(data(input.take()), [7; 3000]);
        assert_eq!(input.take(), None);
    }

    #[test]
    fn what_is_wrong_behind_a_full_queue_is_told_after_the_messages() {
        for (tail, expected) in [
            (&framed(0, b"cut short")[..7], GrpcError::Truncated),
            (
                &framed(2, b"bad flag")[..],
                GrpcError::InvalidCompressedFlag(2),
            ),
        ] {
            let mut input = input(None);
            input.push(&framed(0, b"x").repeat(GrpcInput::QUEUE_LIMIT));
            input.push(tail);
            input.end();
            for _ in 0..GrpcInput::QUEUE_LIMIT {
                assert_eq!(data(input.take()), b"x");
            }
            assert_eq!(input.take(), Some(Err(expected)));
            assert_eq!(input.take(), None, "told once");
        }
    }

    #[test]
    fn a_drained_queue_takes_more_than_the_limit_in_all() {
        let mut input = input(None);
        for round in 0..4 {
            let batch = framed(0, b"x").repeat(GrpcInput::QUEUE_LIMIT);
            assert!(input.push(&batch), "round {round}");
            for _ in 0..GrpcInput::QUEUE_LIMIT {
                assert_eq!(data(input.take()), b"x", "round {round}");
            }
        }
        input.end();
        assert_eq!(input.take(), None, "nothing went wrong");
    }

    #[test]
    fn a_message_past_the_limit_is_refused_at_its_prefix() {
        let prefix = |declared: u32| [&[0][..], &declared.to_be_bytes()].concat();

        let mut over = input(None);
        let declared = GrpcInput::MESSAGE_LIMIT as u32 + 1;
        assert!(over.push(&prefix(declared)));
        assert_eq!(
            over.take(),
            Some(Err(GrpcError::MessageTooLarge { declared }))
        );

        let mut at_the_limit = input(None);
        at_the_limit.push(&prefix(GrpcInput::MESSAGE_LIMIT as u32));
        assert!(at_the_limit.failed.is_none());
    }
}
