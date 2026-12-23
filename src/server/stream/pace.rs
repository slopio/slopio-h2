use std::cell::Cell;
use std::time::{Duration, SystemTime};

/// How long a body is given to get started, and how late it may then run.
const GRACE: Duration = Duration::from_secs(5);

/// The most time a peer can buy by sending fast. Without it a burst pays for
/// a stall as long as itself: 4 MiB at 256 B/s, four and a half hours.
const AHEAD: Duration = Duration::from_secs(30);

/// Whether a body still arrives at a rate, as a deadline the bytes push back.
/// A rate and not a fixed deadline, which cannot tell a large upload from a
/// slow one.
///
/// The clock stops while the peer owes nothing. Fails open on a clock that
/// stepped backwards.
pub struct Pace {
    /// Bytes per second. Zero judges nothing.
    rate: u32,
    due: Cell<SystemTime>,
    stopped: Cell<Option<SystemTime>>,
}

impl Pace {
    pub fn new(rate: u32, now: SystemTime) -> Self {
        Self {
            rate,
            due: Cell::new(now + GRACE),
            stopped: Cell::new(None),
        }
    }

    pub fn received(&self, bytes: usize, now: SystemTime) {
        if self.rate == 0 {
            return;
        }
        // One DATA payload, below 2^24: far from a u64 of nanoseconds.
        let bought = Duration::from_nanos(bytes as u64 * 1_000_000_000 / u64::from(self.rate));
        self.due.set((self.due.get() + bought).min(now + AHEAD));
    }

    /// Time nothing was read in, whatever the peer sent.
    pub fn excuse(&self, unread: Duration) {
        // Stopped, it is not counted anyway.
        if self.stopped.get().is_none() {
            self.due.set(self.due.get() + unread);
        }
    }

    /// The peer owes nothing for now.
    pub fn stop(&self, now: SystemTime) {
        if self.stopped.get().is_none() {
            self.stopped.set(Some(now));
        }
    }

    /// Where it stopped, so a peer whose bytes keep a handler busy a moment
    /// at a time gains nothing by it.
    pub fn resume(&self, now: SystemTime) {
        if let Some(since) = self.stopped.take() {
            let stopped = now.duration_since(since).unwrap_or_default();
            self.due.set((self.due.get() + stopped).min(now + AHEAD));
        }
    }

    #[cfg(feature = "grpc")]
    pub fn is_stopped(&self) -> bool {
        self.stopped.get().is_some()
    }

    /// Something new is owed: nothing before it counts, late or early.
    #[cfg(feature = "grpc")]
    pub fn restart(&self, now: SystemTime) {
        self.stopped.set(None);
        self.due.set(now + GRACE);
    }

    pub fn is_late(&self, now: SystemTime) -> bool {
        self.rate != 0 && self.stopped.get().unwrap_or(now) > self.due.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RATE: u32 = 256;

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn a_body_that_never_starts_is_late_after_the_grace() {
        let pace = Pace::new(RATE, at(0));
        assert!(!pace.is_late(at(5)));
        assert!(pace.is_late(at(6)));
    }

    #[test]
    fn a_body_at_the_rate_is_never_late() {
        let pace = Pace::new(RATE, at(0));
        for second in 1..1000 {
            pace.received(RATE as usize, at(second));
            assert!(!pace.is_late(at(second)), "{second}");
        }
    }

    #[test]
    fn a_burst_buys_thirty_seconds_and_no_more() {
        let pace = Pace::new(RATE, at(0));
        for _ in 0..256 {
            pace.received(16_384, at(1));
        }
        assert!(!pace.is_late(at(31)));
        assert!(pace.is_late(at(32)));
    }

    #[test]
    fn time_stopped_counts_for_nothing_either_way() {
        let pace = Pace::new(RATE, at(0));
        pace.stop(at(3));
        pace.stop(at(50));
        assert!(!pace.is_late(at(100)));
        pace.resume(at(100));
        assert!(!pace.is_late(at(102)), "two seconds of grace were left");
        assert!(pace.is_late(at(103)));
        pace.stop(at(103));
        assert!(pace.is_late(at(200)), "stopping excuses nothing");
    }

    #[test]
    fn time_nothing_was_read_in_is_not_the_peers() {
        let pace = Pace::new(RATE, at(0));
        pace.excuse(Duration::from_secs(60));
        assert!(!pace.is_late(at(65)));
        assert!(pace.is_late(at(66)));
    }

    #[test]
    fn a_rate_of_zero_judges_nothing() {
        let pace = Pace::new(0, at(0));
        pace.received(1, at(1));
        assert!(!pace.is_late(at(1_000_000)));
    }
}
