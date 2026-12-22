//! Metrics counted in a known number, for `tools/trace-audit` to check.
//!
//!     cargo build --example metric_cases --features otlp
//!     (cd tools/trace-audit && cargo run -- -- ../../target/debug/examples/metric_cases)
//!
//! `audit.total` says what the last value received of each metric must add up
//! to, on each worker. `PER_CORE=1` runs it on every core.

use std::net::SocketAddr;
use std::time::Duration;

use slopio::runtime::time::Sleep;
use slopio_h2::otlp::{OtlpCollector, OtlpService};

slopio::define_buf_ring!(OtlpRing, bgid = 1, buffer_size = 16384, ring_size = 16);

slopio::label! {
    enum Route { Users = "/users/{id}", Orders = "/orders", Other = "é \"quoted\" \n" }
}

slopio::label! {
    enum Metric { Requests = "requests", Open = "open", Below = "below", Latency = "latency" }
}

slopio::metrics! {
    static CASES: Cases {
        requests: Counter["http.route": Route] = "requests",
        open: Gauge = "open",
        below: Gauge = "below",
        latency: Histogram["http.route": Route] = "latency",
        unused: Counter["http.route": Route] = "unused",
        total: Gauge[metric: Metric] = "audit.total",
    }
}

fn main() {
    let endpoint: SocketAddr = std::env::var("OTLP_ENDPOINT")
        .map_or(([127, 0, 0, 1], 4317).into(), |v| v.parse().unwrap());
    let service = OtlpService {
        name: "metric-cases".into(),
        version: None,
        host_name: None,
    };
    let collector = move || {
        OtlpCollector::<OtlpRing>::new(endpoint, &service)
            .send_metrics_every(Some(Duration::from_millis(200)))
    };
    if std::env::var_os("PER_CORE").is_some() {
        slopio::thread_per_core_traced::<OtlpRing, _, _>(collector, |_| Box::pin(run()));
    } else {
        slopio::main_thread_traced::<OtlpRing, _, _>(collector, run());
    }
}

async fn run() {
    const ROUTES: [Route; 3] = [Route::Users, Route::Orders, Route::Other];
    // From a nanosecond to 34 seconds, every bucket in between but few.
    let durations = (0..36).map(|power| Duration::from_nanos(1 << power));
    for (i, took) in durations.enumerate() {
        let route = ROUTES[i % 3];
        CASES.requests.add(i as u64, route);
        CASES.total.add(i as i64, Metric::Requests);
        CASES.latency.record(took, route);
        CASES.total.add(1, Metric::Latency);
        CASES.open.add(if i < 18 { 1 } else { -1 });
        CASES.below.add(-1);
        CASES.total.set(-(i as i64) - 1, Metric::Below);
        Sleep::during(Duration::from_millis(25)).await;
    }
    // Back to 0, which must be told.
    CASES.total.set(0, Metric::Open);
}
