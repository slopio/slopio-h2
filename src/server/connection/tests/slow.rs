//! Peers on a slow link: what they are sent takes far longer than
//! `FLUSH_TIMEOUT`, and they take it all the same.

use super::*;
use crate::server::shutdown::Shutdown;
use crate::shared::connection::flush::{Taken, TakenAt};
use std::rc::Rc;

/// What the server wrote and for how long it served, its first write lasting
/// `lasts` seconds for a peer that takes `rate` bytes per second. With `stop`,
/// the server is told to stop that many seconds in, and to drain for one.
fn serve(inbound: Vec<Scripted>, lasts: u64, rate: u64, stop: Option<u64>) -> (Vec<Frame>, u64) {
    let (fake, handle) = FakeRing::builder().virtual_time().build();
    let socket = simulated_socket();
    let fd = socket.fd();
    handle.on_multishot_read(fd, inbound);
    handle.on_write(fd, WriteEvent::All.after(Duration::from_secs(lasts)));

    let took = RuntimeInner::simulated(fake).block_on::<TestRing, _>(
        async move {
            let transport = TakenAt {
                transport: PlainMessages::<TestRing, false>::new(socket),
                taken: Taken {
                    bytes: rate,
                    every: 1,
                },
            };
            let start = slopio::runtime::now();
            let shutdown = Rc::new(Shutdown::default());
            let connection = Connection::new(transport, None, Limits::default(), echo)
                .in_shutdown(shutdown.join());
            if let Some(after) = stop {
                slopio::runtime::spawn(async move {
                    slopio::runtime::time::Sleep::during(Duration::from_secs(after)).await;
                    shutdown.begin(Duration::from_secs(1));
                });
            }
            slopio::runtime::spawn(connection.run()).await;
            slopio::runtime::now()
                .duration_since(start)
                .unwrap_or_default()
                .as_secs()
        },
        |run| run(),
    );
    (frames(&handle.writes(fd).concat()), took)
}

/// The rest of the request arrived during the flush, behind a PING. Neither
/// the body nor the connection may be judged by a time nothing was read in.
#[test]
fn a_peer_slow_to_take_a_flush_is_served_in_full() {
    let mut post = PREFACE.to_vec();
    post.extend_from_slice(&frame(SETTINGS, 0, 0, &[]));
    post.extend_from_slice(&frame(HEADERS, FLAG_END_HEADERS, 1, GET_BLOCK));
    post.extend_from_slice(&frame(DATA, 0, 1, b"half"));
    let (written, took) = serve(
        vec![
            ReadEvent::Data(post).into(),
            ReadEvent::Data(frame(PING, 0, 0, b"are you?")).after(Duration::from_secs(1)),
            ReadEvent::Data(frame(DATA, FLAG_END_STREAM, 1, b"half")).after(Duration::from_secs(1)),
            ReadEvent::Eof.after(Duration::from_secs(100)),
        ],
        50,
        8192,
        None,
    );

    assert!(took >= 50, "cut after {took} s");
    let answer = written.iter().find(|f| f.kind == DATA);
    let answer = answer.unwrap_or_else(|| panic!("no answer: {written:?}"));
    assert_eq!(answer.payload, b"read 8 bytes\n");
}

#[test]
fn a_peer_taking_a_few_bytes_at_a_time_is_dropped() {
    let (written, took) = serve(vec![ReadEvent::Data(a_get()).into()], 600, 10, None);

    assert!(written.is_empty(), "the send was cancelled: {written:?}");
    assert!(took <= 26, "held for {took} s");
}

/// Told to stop while a flush lasts, the connection does not learn of it
/// before the next turn of its loop: the flush has to.
#[test]
fn a_slow_flush_does_not_outlast_a_shutdown() {
    let (_, took) = serve(
        vec![ReadEvent::Data(a_get()).into()],
        600,
        1 << 20,
        Some(12),
    );

    assert!((13..=24).contains(&took), "held for {took} s");
}
