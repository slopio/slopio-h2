//! `Limits` other than the defaults, which every other test runs on: what the
//! preface announces and what the connection enforces have to be the same
//! numbers.

use slopio::deterministic_testing::ReadEvent;

use super::{
    FLAG_END_HEADERS, FLAG_END_STREAM, Frame, GET_BLOCK, HEADERS, PREFACE, RST_STREAM, SETTINGS,
    echo, frame, run_connection_limited,
};
use crate::server::Limits;
use crate::shared::codec::types::REFUSED_STREAM;

const MAX_CONCURRENT_STREAMS: u16 = 0x3;
const INITIAL_WINDOW_SIZE: u16 = 0x4;
const MAX_HEADER_LIST_SIZE: u16 = 0x6;

fn opened(streams: &[(u32, u8, &[u8])]) -> Vec<super::Scripted> {
    let mut bytes = PREFACE.to_vec();
    bytes.extend_from_slice(&frame(SETTINGS, 0, 0, &[]));
    for &(id, flags, block) in streams {
        bytes.extend_from_slice(&frame(HEADERS, FLAG_END_HEADERS | flags, id, block));
    }
    vec![ReadEvent::Data(bytes).into(), ReadEvent::Eof.into()]
}

/// §6.5.1: six octets a setting, identifier then value.
fn announced(written: &[Frame], id: u16) -> Option<u32> {
    let preface = written
        .iter()
        .find(|f| f.kind == SETTINGS && f.flags == 0)?;
    preface.payload.as_chunks::<6>().0.iter().find_map(|entry| {
        (u16::from_be_bytes([entry[0], entry[1]]) == id)
            .then(|| u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]))
    })
}

fn refused(written: &[Frame], id: u32) -> bool {
    written.iter().any(|f| {
        f.kind == RST_STREAM
            && f.stream_id == id
            && u32::from_be_bytes(f.payload[..4].try_into().unwrap()) == REFUSED_STREAM
    })
}

#[test]
fn the_preface_announces_the_limits_it_was_given() {
    let limits = Limits {
        max_concurrent_streams: 7,
        stream_window: 100_000,
        max_header_list_size: 4096,
        ..Limits::default()
    };
    let written = run_connection_limited(opened(&[]), limits, echo);

    assert_eq!(announced(&written, MAX_CONCURRENT_STREAMS), Some(7));
    assert_eq!(announced(&written, INITIAL_WINDOW_SIZE), Some(100_000));
    assert_eq!(announced(&written, MAX_HEADER_LIST_SIZE), Some(4096));
}

/// Bodies still to come, so neither of the first two finishes and frees its
/// slot before the third arrives.
#[test]
fn a_stream_past_max_concurrent_streams_is_refused() {
    let limits = Limits {
        max_concurrent_streams: 2,
        ..Limits::default()
    };
    let written = run_connection_limited(
        opened(&[(1, 0, GET_BLOCK), (3, 0, GET_BLOCK), (5, 0, GET_BLOCK)]),
        limits,
        echo,
    );

    assert!(refused(&written, 5), "the third was refused: {written:?}");
    assert!(
        !refused(&written, 1) && !refused(&written, 3),
        "the two admitted were not: {written:?}"
    );
}

#[test]
fn a_header_list_past_max_header_list_size_is_refused() {
    // `x-big: <100 bytes>` as a literal without indexing: 5 + 100 + 32 octets
    // decoded, past a limit of 128 that GET_BLOCK alone is well under.
    let mut big = GET_BLOCK.to_vec();
    big.extend_from_slice(&[0x00, 5]);
    big.extend_from_slice(b"x-big");
    big.push(100);
    big.extend_from_slice(&[b'a'; 100]);

    let limits = Limits {
        max_header_list_size: 128,
        ..Limits::default()
    };
    let written = run_connection_limited(
        opened(&[(1, FLAG_END_STREAM, &big), (3, FLAG_END_STREAM, GET_BLOCK)]),
        limits,
        echo,
    );

    assert!(
        refused(&written, 1),
        "the large one was refused: {written:?}"
    );
    assert!(
        written
            .iter()
            .any(|f| f.kind == HEADERS && f.stream_id == 3),
        "the small one was served: {written:?}"
    );
}

/// A peer that sent its preface and then nothing for a minute, and whether
/// it was closed as idle. One run a test: the ring is per thread.
fn closed_as_idle(limits: Limits) -> bool {
    let mut bytes = PREFACE.to_vec();
    bytes.extend_from_slice(&frame(SETTINGS, 0, 0, &[]));
    let inbound = vec![
        ReadEvent::Data(bytes).into(),
        ReadEvent::Eof.after(std::time::Duration::from_secs(60)),
    ];
    run_connection_limited(inbound, limits, echo)
        .iter()
        .find(|f| f.kind == super::GOAWAY)
        .is_some_and(|f| &f.payload[8..] == b"idle too long")
}

#[test]
fn a_silent_connection_is_closed_at_its_idle_timeout() {
    assert!(closed_as_idle(Limits {
        idle_timeout: std::time::Duration::from_secs(20),
        ..Limits::default()
    }));
}

/// The control: two minutes outlast the minute of silence.
#[test]
fn the_default_idle_timeout_outlasts_a_minute() {
    assert!(!closed_as_idle(Limits::default()));
}

/// A gRPC call opened on `id`, and `sent` bytes of a message announced as
/// `declared` bytes.
#[cfg(feature = "grpc")]
fn message_begun(id: u32, declared: usize, sent: usize) -> Vec<u8> {
    let mut block = vec![0x83, 0x86, 0x84, 0x0f, 0x10, 16];
    block.extend_from_slice(b"application/grpc");
    let mut bytes = frame(HEADERS, FLAG_END_HEADERS, id, &block);
    let mut body = vec![0];
    body.extend_from_slice(&(declared as u32).to_be_bytes());
    body.resize(5 + sent, b'x');
    for piece in body.chunks(16_000) {
        bytes.extend_from_slice(&frame(super::DATA, 0, id, piece));
    }
    bytes
}

/// As the socket would hand it over, a buffer at a time.
#[cfg(feature = "grpc")]
fn reads(bytes: &[u8]) -> impl Iterator<Item = super::Scripted> {
    bytes
        .chunks(16_384)
        .map(|read| ReadEvent::Data(read.to_vec()).into())
}

#[cfg(feature = "grpc")]
fn reset_with(written: &[Frame], id: u32, code: u32) -> bool {
    written.iter().any(|f| {
        f.kind == RST_STREAM
            && f.stream_id == id
            && u32::from_be_bytes(f.payload[..4].try_into().unwrap()) == code
    })
}

/// Reads every message, and answers once the body has ended.
#[cfg(feature = "grpc")]
async fn drain(stream: crate::server::Stream) {
    while let Some(message) = stream.message().await {
        if message.is_err() {
            break;
        }
    }
    stream.write_headers_final(
        slopio::http::StatusCode::OK,
        &slopio::http::HeaderMap::new(),
    );
}

#[cfg(feature = "grpc")]
fn small() -> Limits {
    Limits {
        stream_window: 100_000,
        max_buffered_bytes: 100_000,
        max_message_size: 100_000,
        ..Limits::default()
    }
}

/// Three messages of 40 KB, none finished, against 100 KB for all: only the
/// one that went past it is reset. What it held goes with it, so the others
/// finish, and so does one that comes after.
#[cfg(feature = "grpc")]
#[test]
fn the_stream_past_max_buffered_bytes_is_reset_and_no_other() {
    use crate::shared::codec::types::ENHANCE_YOUR_CALM;

    let mut bytes = PREFACE.to_vec();
    bytes.extend_from_slice(&frame(SETTINGS, 0, 0, &[]));
    for id in [1, 3, 5] {
        bytes.extend_from_slice(&message_begun(id, 40_001, 40_000));
    }
    let mut rest = Vec::new();
    for id in [1, 3] {
        rest.extend_from_slice(&frame(super::DATA, FLAG_END_STREAM, id, b"x"));
    }
    rest.extend_from_slice(&message_begun(7, 90_000, 90_000));
    rest.extend_from_slice(&frame(super::DATA, FLAG_END_STREAM, 7, &[]));

    bytes.extend_from_slice(&rest);
    let written = run_connection_limited(
        reads(&bytes)
            .chain([ReadEvent::Eof.after(std::time::Duration::from_secs(1))])
            .collect(),
        small(),
        drain,
    );

    assert!(reset_with(&written, 5, ENHANCE_YOUR_CALM), "{written:?}");
    for id in [1, 3, 7] {
        assert!(
            written
                .iter()
                .any(|f| f.kind == HEADERS && f.stream_id == id),
            "{id} is answered: {written:?}"
        );
    }
}

/// What a handler takes stops counting: ten times the limit goes through,
/// a message at a time.
#[cfg(feature = "grpc")]
#[test]
fn messages_taken_no_longer_count_against_max_buffered_bytes() {
    let mut bytes = PREFACE.to_vec();
    bytes.extend_from_slice(&frame(SETTINGS, 0, 0, &[]));
    bytes.extend_from_slice(&message_begun(1, 50_000, 50_000));
    let mut message = vec![0];
    message.extend_from_slice(&50_000u32.to_be_bytes());
    message.resize(5 + 50_000, b'x');
    for _ in 0..20 {
        for piece in message.chunks(16_000) {
            bytes.extend_from_slice(&frame(super::DATA, 0, 1, piece));
        }
    }
    bytes.extend_from_slice(&frame(super::DATA, FLAG_END_STREAM, 1, &[]));
    let events = reads(&bytes)
        .chain([ReadEvent::Eof.after(std::time::Duration::from_secs(1))])
        .collect();

    let written = run_connection_limited(events, small(), drain);
    assert!(
        !written
            .iter()
            .any(|f| f.kind == RST_STREAM || f.kind == super::GOAWAY),
        "{written:?}"
    );
    assert!(written.iter().any(|f| f.kind == HEADERS), "{written:?}");
}

#[cfg(feature = "grpc")]
#[test]
fn a_message_past_max_message_size_fails_its_call() {
    use crate::grpc::GrpcError;

    let run = |declared: usize| {
        let mut bytes = PREFACE.to_vec();
        bytes.extend_from_slice(&frame(SETTINGS, 0, 0, &[]));
        bytes.extend_from_slice(&message_begun(1, declared, 1000));
        let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
        let seen_by_handler = std::rc::Rc::clone(&seen);
        run_connection_limited(
            vec![
                ReadEvent::Data(bytes).into(),
                ReadEvent::Eof.after(std::time::Duration::from_secs(1)),
            ],
            Limits {
                max_message_size: 1000,
                ..Limits::default()
            },
            move |stream: crate::server::Stream| {
                let seen = std::rc::Rc::clone(&seen_by_handler);
                async move {
                    let taken = stream.message().await.map(|m| m.map(|m| m.wire_len() - 5));
                    *seen.borrow_mut() = Some(taken);
                }
            },
        );
        seen.take().expect("the handler ran")
    };
    assert_eq!(run(1000), Some(Ok(1000)));
    assert_eq!(
        run(1001),
        Some(Err(GrpcError::MessageTooLarge { declared: 1001 }))
    );
}
