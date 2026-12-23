//! A send held to the peer taking it, rather than to a deadline: a deadline
//! cannot tell a slow link from a peer that stopped reading.

use std::io;
use std::os::fd::RawFd;
use std::pin::pin;
use std::time::{Duration, SystemTime};

use slopio::net::IoBuf;
use slopio::runtime::time::timeout;

use crate::shared::transport::Transport;

/// Bytes per second a peer must take of a send that lasts. The loop reads
/// nothing meanwhile and holds what it had received, buffers of the ring
/// every connection on the worker shares among them: a floor against a peer
/// taking a few bytes at a time to keep it so. A full output lasts about a
/// minute at most.
const MIN_RATE: u64 = 4096;

/// How long a peer may take nothing, at most. Bytes taken buy time at
/// [`MIN_RATE`], up to this much ahead.
///
/// A slow link takes bytes steadily. An application that reads slowly does
/// not: its kernel closes the window and opens it again in lumps, measured at
/// 136 KB with Linux's default buffer. This is enough for one that reads
/// 8 KB/s, which takes nothing for 17 s at a time. Reaching `MIN_RATE` there
/// too would mean waiting twice as long on every peer that has stopped.
const PATIENCE: Duration = Duration::from_secs(20);

/// Where to see how much a peer has taken.
pub enum Progress {
    Socket(RawFd),
    /// A simulated peer, whose socket the kernel knows nothing of.
    #[cfg(test)]
    Simulated {
        taken: Taken,
        since: SystemTime,
    },
}

impl Progress {
    /// Bytes the peer has acknowledged since the connection opened, or `None`
    /// if it cannot be told.
    fn acked(&self) -> Option<u64> {
        match self {
            Self::Socket(fd) => bytes_acked(*fd),
            #[cfg(test)]
            Self::Simulated { taken, since } => {
                let elapsed = slopio::runtime::now().duration_since(*since).ok()?;
                Some(taken.bytes * (elapsed.as_secs() / taken.every))
            }
        }
    }
}

/// What a send that ended leaves.
pub struct Sent<B> {
    pub result: io::Result<()>,
    pub bufs: Vec<B>,
    /// How long the peer made it last, zero for one over before the first
    /// look at its progress. Nothing was read in the meantime, so none of it
    /// is the peer's silence.
    pub waited: Duration,
}

/// Looks at the peer's progress every `look`, and gives up, `Err`, once it
/// has fallen [`PATIENCE`] behind [`MIN_RATE`]. At the next look, if its
/// progress cannot be told, or once `is_ending`: the caller then no longer
/// waits on the peer. It is asked at each look, since a server may be told to
/// stop during a send.
///
/// Nearly every send is over before any of that, and costs its timer: `look`
/// must be the runtime's dedicated duration, as
/// [`DEADLINE_TICK`](super::DEADLINE_TICK) says.
///
/// On `Err` the buffers are gone: a dropped send hands them to the driver,
/// which keeps them until the kernel is done with them.
pub async fn send_while_taken<T: Transport, B: IoBuf>(
    transport: &mut T,
    bufs: Vec<B>,
    look: Duration,
    is_ending: impl Fn() -> bool,
) -> Result<Sent<B>, ()> {
    let progress = transport.progress();
    let mut send = pin!(transport.send(bufs, false));
    // Since the first look, which costs a send that is over before it nothing.
    let mut slow: Option<Slow> = None;
    loop {
        let sent = timeout(look, send.as_mut()).await;
        if let Ok((result, bufs)) = sent {
            let waited = slow.map_or(Duration::ZERO, |slow| {
                slopio::runtime::now()
                    .duration_since(slow.started)
                    .unwrap_or_default()
            });
            return Ok(Sent {
                result,
                bufs,
                waited,
            });
        }

        if is_ending() {
            return Err(());
        }
        let now = slopio::runtime::now();
        let acked = progress.acked().ok_or(())?;
        let slow = slow.get_or_insert(Slow {
            started: now - look,
            acked,
            due: now - look + PATIENCE,
        });
        let taken = acked.saturating_sub(slow.acked);
        slow.acked = acked;
        slow.due = (slow.due + Duration::from_millis(taken * 1000 / MIN_RATE)).min(now + PATIENCE);
        if now >= slow.due {
            return Err(());
        }
    }
}

/// A send that outlasted its first look.
#[derive(Clone, Copy)]
struct Slow {
    started: SystemTime,
    /// At the last look.
    acked: u64,
    /// When the peer is given up on, unless it takes more by then.
    due: SystemTime,
}

/// `tcpi_bytes_acked` of `struct tcp_info` (Linux 4.1), which `libc` does not
/// have: its offset is the kernel's ABI. The socket's own count, below TLS.
fn bytes_acked(fd: RawFd) -> Option<u64> {
    const OFFSET: usize = 120;
    const END: usize = OFFSET + size_of::<u64>();

    let mut info = [0u8; END];
    let mut len = END as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes, which is what `info`
    // holds, and `len` itself.
    let failed = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if failed != 0 || (len as usize) < END {
        return None;
    }
    let bytes = info[OFFSET..].try_into().expect("eight bytes");
    Some(u64::from_ne_bytes(bytes))
}

/// So many bytes, once every so many seconds.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct Taken {
    pub bytes: u64,
    pub every: u64,
}

/// A simulated transport, and how its peer takes what is sent.
#[cfg(test)]
pub(crate) struct TakenAt<T> {
    pub transport: T,
    pub taken: Taken,
}

#[cfg(test)]
impl<T: Transport> slopio::streams::Stream for TakenAt<T> {
    type Item = T::Item;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        std::pin::Pin::new(&mut self.transport).poll_next(cx)
    }
}

#[cfg(test)]
impl<T: Transport> Transport for TakenAt<T> {
    type Buf = T::Buf;
    type Security = T::Security;

    fn send<B: IoBuf>(
        &mut self,
        bufs: Vec<B>,
        may_hold: bool,
    ) -> impl Future<Output = (io::Result<()>, Vec<B>)> {
        self.transport.send(bufs, may_hold)
    }

    fn progress(&self) -> Progress {
        Progress::Simulated {
            taken: self.taken,
            since: slopio::runtime::now(),
        }
    }

    fn shutdown(&mut self) -> impl Future<Output = io::Result<()>> {
        self.transport.shutdown()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::transport::PlainMessages;
    use slopio::deterministic_testing::{FakeRing, WriteEvent, simulated_socket};
    use slopio::runtime::RuntimeInner;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    slopio::define_buf_ring!(TestRing, bgid = 2, buffer_size = 16384, ring_size = 4);

    const LOOK: Duration = Duration::from_secs(5);

    /// A send the kernel completes after `lasts`, to a peer that takes
    /// it as `taken` says, `None` if that cannot be told. What it ended as, and
    /// how many seconds later.
    fn send(
        lasts: u64,
        taken: Option<Taken>,
        is_ending: impl Fn(Duration) -> bool + 'static,
    ) -> (Result<Duration, ()>, u64) {
        let (fake, handle) = FakeRing::builder().virtual_time().build();
        let socket = simulated_socket();
        handle.on_write(
            socket.fd(),
            WriteEvent::All.after(Duration::from_secs(lasts)),
        );
        RuntimeInner::simulated(fake).block_on::<TestRing, _>(
            async move {
                let task = async move {
                    let mut plain = PlainMessages::<TestRing, false>::new(socket);
                    let start = slopio::runtime::now();
                    let elapsed = move || {
                        slopio::runtime::now()
                            .duration_since(start)
                            .unwrap_or_default()
                    };
                    let bufs = vec![vec![7u8; 1000]];
                    let ending = || is_ending(elapsed());
                    let sent = match taken {
                        Some(taken) => {
                            let mut peer = TakenAt {
                                transport: plain,
                                taken,
                            };
                            send_while_taken(&mut peer, bufs, LOOK, ending).await
                        }
                        // The kernel knows no simulated socket.
                        None => send_while_taken(&mut plain, bufs, LOOK, ending).await,
                    };
                    (sent.map(|sent| sent.waited), elapsed().as_secs())
                };
                slopio::runtime::spawn(task).await
            },
            |run| run(),
        )
    }

    fn per_second(bytes: u64) -> Option<Taken> {
        Some(Taken { bytes, every: 1 })
    }

    #[test]
    fn a_send_taken_steadily_lasts_as_long_as_it_needs() {
        let (sent, _) = send(60, per_second(MIN_RATE), |_| false);
        let waited = sent.expect("never given up on");
        assert!(waited >= Duration::from_secs(59), "{waited:?}");
    }

    #[test]
    fn a_send_over_before_the_first_look_made_nobody_wait() {
        let (sent, _) = send(3, per_second(0), |_| false);
        assert_eq!(sent, Ok(Duration::ZERO));
    }

    /// Stopped, or taking a few bytes at a time.
    #[test]
    fn a_peer_that_takes_too_little_is_given_up_on() {
        for (rate, by) in [(0, 21), (10, 26), (MIN_RATE / 2, 41)] {
            let (sent, after) = send(600, per_second(rate), |_| false);
            assert_eq!(sent, Err(()), "at {rate} bytes per second");
            assert!((20..=by).contains(&after), "at {rate}: after {after} s");
        }
    }

    /// As the window of an application reading 8 KB/s opens.
    #[test]
    fn a_peer_that_takes_in_lumps_is_judged_over_them() {
        let (sent, _) = send(
            60,
            Some(Taken {
                bytes: 136_000,
                every: 17,
            }),
            |_| false,
        );
        assert!(sent.is_ok());
    }

    #[test]
    fn a_peer_whose_progress_cannot_be_told_gets_one_look() {
        let (sent, after) = send(600, None, |_| false);
        assert_eq!(sent, Err(()));
        assert!((5..=6).contains(&after), "after {after} s");
    }

    /// Whether it was ending when the send began or only since.
    #[test]
    fn a_connection_that_is_ending_does_not_wait_for_a_slow_peer() {
        for (since, by) in [(0, 6), (12, 16)] {
            let ending = move |elapsed: Duration| elapsed >= Duration::from_secs(since);
            let (sent, after) = send(600, per_second(1 << 20), ending);
            assert_eq!(sent, Err(()));
            assert!(after >= since && after <= by, "after {after} s");
        }
    }

    /// Against the kernel this runs on, the offset being our own.
    #[test]
    fn the_kernel_counts_what_the_peer_acknowledged() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut theirs, _) = listener.accept().unwrap();
        let before = bytes_acked(ours.as_raw_fd()).expect("a TCP socket");

        ours.write_all(&[7; 10_000]).unwrap();
        theirs.read_exact(&mut [0; 10_000]).unwrap();
        // An ACK may trail the data it answers.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while bytes_acked(ours.as_raw_fd()) != Some(before + 10_000) {
            assert!(std::time::Instant::now() < deadline, "never acknowledged");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn what_is_not_a_tcp_socket_says_nothing() {
        assert_eq!(bytes_acked(-1), None);
    }
}
