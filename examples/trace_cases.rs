//! Spans at the edges of what tracing allows, for `tools/trace-audit` to check.
//!
//!     cargo build --example trace_cases --features otlp
//!     (cd tools/trace-audit && cargo run -- -- ../../target/debug/examples/trace_cases)
//!
//! Runs every case, or those named. `PER_CORE=1` runs them on every core.
//! Two run only when named: `unfinished`, whose span is lost, as it should, and
//! `at_end`, which changes what the whole process keeps.
//! `audit.*` attributes say what the auditor should find.

use std::cell::Cell;
use std::fmt::Write;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use slopio::runtime::time::{Sleep, timeout};
use slopio::spawn;
use slopio::tracing::{self, Context, Instrument, Level, Sampling, Span, SpanKind, event_with};
use slopio_h2::otlp::{OtlpCollector, OtlpService};

slopio::define_buf_ring!(OtlpRing, bgid = 1, buffer_size = 16384, ring_size = 16);

type Case = Pin<Box<dyn Future<Output = ()>>>;

const ONLY_NAMED: [&str; 2] = ["unfinished", "at_end"];

/// What a case runs, by its name.
type Named = (&'static str, fn() -> Case);

const CASES: [Named; 16] = [
    ("text", || Box::pin(text())),
    ("numbers", || Box::pin(numbers())),
    ("limits", || Box::pin(limits())),
    ("concurrent", || Box::pin(concurrent())),
    ("detached", || Box::pin(detached())),
    ("cancelled", || Box::pin(cancelled())),
    ("killed", || Box::pin(killed())),
    ("remote", || Box::pin(remote())),
    ("unsampled", || Box::pin(unsampled())),
    ("deep", || Box::pin(deep())),
    ("outside", || Box::pin(outside())),
    ("same_key", || Box::pin(same_key())),
    ("large", || Box::pin(large())),
    ("burst", || Box::pin(burst())),
    ("unfinished", || Box::pin(unfinished())),
    ("at_end", || Box::pin(at_end())),
];

fn main() {
    let endpoint: SocketAddr = std::env::var("OTLP_ENDPOINT")
        .map_or(([127, 0, 0, 1], 4317).into(), |v| v.parse().unwrap());
    let service = OtlpService {
        name: "trace-cases".into(),
        version: None,
        host_name: None,
    };
    let collector = move || OtlpCollector::<OtlpRing>::new(endpoint, &service);
    if std::env::var_os("PER_CORE").is_some() {
        slopio::thread_per_core_traced::<OtlpRing, _, _>(collector, |_| Box::pin(run()));
    } else {
        slopio::main_thread_traced::<OtlpRing, _, _>(collector, run());
    }
}

async fn run() {
    let named: Vec<String> = std::env::args().skip(1).collect();
    for (name, case) in CASES {
        if (named.is_empty() && !ONLY_NAMED.contains(&name)) || named.iter().any(|n| n == name) {
            case().await;
            // Room for the next one in the queue, and for the count below.
            Sleep::during(Duration::from_millis(300)).await;
        }
    }
    // Not waited for: the last span is exported as the runtime stops.
    drop(root("last"));
    made();
    let records = RECORDS.get().to_string();
    event_with(
        Level::Info,
        format_args!("done"),
        &[("audit.records", &records)],
    );
}

// ---- Counting --------------------------------------------------------------

thread_local!(static RECORDS: Cell<u64> = const { Cell::new(0) });

fn made() {
    RECORDS.set(RECORDS.get() + 1);
}

fn root(name: &'static str) -> Span {
    made();
    let span = Span::root(name, Level::Info);
    span.attr("audit.parent", "none");
    span
}

/// Under the current span, `parent` by name.
fn child(name: &'static str, parent: &'static str) -> Span {
    made();
    let span = Span::new(name, Level::Info);
    span.attr("audit.parent", parent);
    span
}

fn log(message: std::fmt::Arguments<'_>) {
    made();
    tracing::event(Level::Warn, message);
}

/// Poll all of them in this one task, each whenever any is woken.
async fn all(futures: impl IntoIterator<Item = impl Future<Output = ()> + 'static>) {
    let mut left: Vec<Case> = futures.into_iter().map(|f| Box::pin(f) as Case).collect();
    poll_fn(|cx| {
        left.retain_mut(|f| f.as_mut().poll(cx).is_pending());
        match left.is_empty() {
            true => Poll::Ready(()),
            false => Poll::Pending,
        }
    })
    .await
}

fn ms(n: u64) -> Sleep {
    Sleep::during(Duration::from_millis(n))
}

// ---- Cases -----------------------------------------------------------------

async fn text() {
    let long = "x".repeat(20_000);
    for text in [
        "",
        " ",
        "quote \" backslash \\",
        "line\nfeed\ttab\0nul\x1b[31mescape",
        "é 漢字 🦀 e\u{301} \u{202e}rtl \u{feff}",
        &long,
    ] {
        let span = root("text");
        span.attr_str("text", text);
        let mut hex = String::new();
        text.bytes().for_each(|b| write!(hex, "{b:02x}").unwrap());
        span.attr_str("audit.hex", &hex);
        span.event(Level::Info, format_args!("{text}"));
        span.set_error(format_args!("{}", "why\n漢"));
        span.attr("audit.status", "why\n漢");
        span.attr("audit.events", 1i64);
    }
    // Cut at 64 KiB, in the middle of a character unless care is taken.
    for pad in ["", "a", "ab", "abc"] {
        root("cut").attr_str("text", &(pad.to_owned() + &"🦀".repeat(20_000)));
    }
}

async fn numbers() {
    let span = root("numbers");
    span.attr("min", i64::MIN);
    span.attr("max", i64::MAX);
    span.attr("zero", 0i64);
    span.attr("nan", f64::NAN);
    span.attr("infinite", f64::NEG_INFINITY);
    span.attr("tiny", f64::MIN_POSITIVE);
    span.attr("false", false);
}

/// Ten past each limit of 128, which counts the expectations too.
async fn limits() {
    const KEYS: [&str; 134] = {
        let mut keys = [""; 134];
        // Slices of one text: distinct keys, without a list to write.
        const DIGITS: &str = match std::str::from_utf8(&[b'k'; 134]) {
            Ok(s) => s,
            Err(_) => unreachable!(),
        };
        let mut i = 0;
        while i < 134 {
            keys[i] = DIGITS.split_at(i + 1).0;
            i += 1;
        }
        keys
    };
    let span = root("limits");
    span.attr("audit.events", 128i64);
    span.attr("audit.dropped_events", 10i64);
    span.attr("audit.dropped_links", 10i64);
    span.attr("audit.dropped_attributes", 10i64);
    // Five so far: 133 more are 10 too many.
    KEYS.iter().take(133).for_each(|key| span.attr(key, 1i64));
    let link: Context = CALLER.parse().unwrap();
    for i in 0..138 {
        span.event(Level::Info, format_args!("event {i}"));
        span.link(link);
    }
}

/// Futures of one task that take turns keep to their own span.
async fn concurrent() {
    let parent = root("concurrent");
    parent.attr("audit.children", 50i64);
    parent.attr("audit.events", 0i64);
    let turns = (0..50u64).map(|i| {
        let span = parent.in_scope(|| child("turn", "concurrent"));
        span.attr("audit.events", 4i64);
        span.attr("audit.children", 1i64);
        async move {
            for step in 0..4 {
                ms(10 + (i * 7 + step * 13) % 40).await;
                tracing::event(Level::Info, format_args!("{i} at {step}"));
            }
            ms(10).instrument(child("inner", "turn")).await;
        }
        .instrument(span)
    });
    let turns: Vec<_> = turns.collect();
    all(turns).instrument(parent).await;
}

/// A task's spans hang under the one it was spawned in, over by then.
async fn detached() {
    let span = root("detached");
    span.attr("audit.children", 2i64);
    let (a, b) = span.in_scope(|| {
        (
            spawn(async {
                ms(30).await;
                spawn(async { drop(child("grandchild task", "detached")) }).await;
            }),
            spawn(async {
                ms(20).await;
                drop(child("child task", "detached"));
                // A log placed by where its task was spawned.
                log(format_args!("from a task"));
            }),
        )
    });
    drop(span);
    a.await;
    b.await;
}

/// Dropped halfway, a future still ends its span, and may record as it goes.
async fn cancelled() {
    struct Goodbye;
    impl Drop for Goodbye {
        fn drop(&mut self) {
            tracing::event(Level::Info, format_args!("dropped"));
            drop(child("while dropped", "cancelled"));
        }
    }
    let span = root("cancelled");
    span.attr("audit.events", 2i64);
    span.attr("audit.children", 1i64);
    let work = async {
        let _goodbye = Goodbye;
        tracing::event(Level::Info, format_args!("started"));
        ms(60_000).await;
    };
    assert!(
        timeout(Duration::from_millis(20), work.instrument(span))
            .await
            .is_err()
    );
}

async fn killed() {
    let parent = root("killed");
    let task = parent.in_scope(|| {
        spawn(async {
            let span = child("in a killed task", "killed");
            ms(60_000).instrument(span).await;
        })
    });
    ms(20).await;
    task.kill();
    ms(20).await;
}

const CALLER: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";

async fn remote() {
    let caller: Context = CALLER.parse().unwrap();
    made();
    let span = Span::under(caller, "remote", Level::Info);
    span.attr("audit.parent", "remote");
    span.attr("audit.links", 1i64);
    span.set_kind(SpanKind::Consumer);
    span.link(caller);
    // What a second service would get, sent across and read back.
    let sent = span.in_scope(|| Context::current().unwrap().to_string());
    made();
    let served = Span::under(sent.parse().unwrap(), "served", Level::Info);
    served.attr("audit.parent", "remote");
    drop(served);
    span.in_scope(|| drop(child("local", "remote")));
}

/// A caller that does not keep its trace: only the warning is sent.
async fn unsampled() {
    let header = CALLER.replace("-01", "-00");
    let span = Span::under(header.parse().unwrap(), "unsampled", Level::Info);
    async {
        tracing::event(Level::Info, format_args!("not sent"));
        spawn(async { log(format_args!("sent all the same")) }).await;
        assert_eq!(Context::current().unwrap().to_string(), header);
    }
    .instrument(span)
    .await;
}

/// Each under the one before.
async fn deep() {
    let mut spans = vec![root("deep")];
    for i in 1..2000 {
        let parent = if i == 1 { "deep" } else { "deeper" };
        let span = spans.last().unwrap().in_scope(|| child("deeper", parent));
        span.attr("audit.children", i64::from(i < 1999));
        spans.push(span);
    }
    // The outermost ends first.
    spans.drain(..).for_each(drop);
}

async fn outside() {
    log(format_args!("nowhere"));
    log(format_args!("formatted {}", "漢"));
    spawn(async { log(format_args!("in a task")) }).await;
    let holder = root("held, not current");
    holder.attr("audit.events", 0i64);
    log(format_args!("beside a span"));
}

/// Set twice, the last one counts; and the key the exporter uses for the level.
async fn same_key() {
    let span = root("same_key");
    span.attr("k", 1i64);
    span.attr("k", 2i64);
    span.attr("text", "first");
    span.attr_str("text", &String::from("last"));
    span.attr("audit.hex", "6c617374");
    span.attr("level", "mine");
    span.event_with(Level::Info, format_args!("e"), &[("level", "mine")]);
}

/// 6 MiB at once, past the 4 MiB a server takes in one message.
async fn large() {
    let text = "x".repeat(60 * 1024);
    for _ in 0..100 {
        root("large").attr_str("text", &text);
    }
}

/// Without ever letting the exporter run: most are lost, and said to be.
async fn burst() {
    for _ in 0..100_000 {
        drop(root("burst"));
    }
}

/// A span still open when the runtime stops has no end to export.
async fn unfinished() {
    drop(spawn(ms(60_000).instrument(child("unfinished", "none"))));
}

/// Of three traces only the slow one and the failed one are sent, whole.
async fn at_end() {
    tracing::set_sampling(Sampling::AtEnd {
        one_in: 0,
        slower_than: Duration::from_millis(100),
    });
    for (request, lasts, fails) in [
        ("fast", 1, false),
        ("slow", 150, false),
        ("failed", 1, true),
    ] {
        let before = RECORDS.get();
        let span = root(request);
        let work = async {
            let step = child("step", request);
            Sleep::during(Duration::from_millis(lasts)).await;
            if fails {
                step.set_error(format_args!("broken"));
            }
            drop(step);
            // Still open when the request is over.
            drop(spawn(ms(30).instrument(child("detached", request))));
        };
        work.instrument(span).await;
        Sleep::during(Duration::from_millis(60)).await;
        if request == "fast" {
            RECORDS.set(before);
        }
    }
    tracing::set_sampling(Sampling::All);
}
