//! Export of spans and metrics to an OTLP backend (Tempo, Jaeger, an OpenTelemetry collector)
//! over OTLP/gRPC, as a collector for the runtime's tracing. Events recorded
//! outside any span go to its logs service, which a traces-only backend such as
//! Jaeger does not have: it refuses them, and they are lost. So does it the
//! metrics. The runtime says so on stderr, as of any other failure.
//!
//! ```ignore
//! let endpoint = "127.0.0.1:4317".parse()?;
//! let service = OtlpService { name: "api".into(), version: None, host_name: None };
//! slopio::thread_per_core_traced::<Ring, _, _>(
//!     move || OtlpCollector::<Ring>::new(endpoint, &service),
//!     worker,
//! );
//! ```

mod encode;
pub mod proto;

use std::marker::PhantomData;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use slopio::metrics::Label;
use slopio::net::BufRingSpec;
use slopio::runtime::time::timeout;
use slopio::tracing::collector::{Failure, Signal, export_lost, export_sent};
use slopio::tracing::{Batch, Collector, thread_id};

use crate::client::{PlainText, PlainTextClient};
use crate::grpc::{Code, GrpcClient};

fn path(signal: Signal) -> &'static str {
    match signal {
        Signal::Traces => "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        Signal::Logs => "/opentelemetry.proto.collector.logs.v1.LogsService/Export",
        Signal::Metrics => "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export",
    }
}

/// A request still unanswered after this is given up, what it held lost.
const EXPORT_TIMEOUT: Duration = Duration::from_secs(10);

const METRICS_EVERY: Duration = Duration::from_secs(10);

/// What the encoding buffer keeps between batches. A burst may grow it past
/// this; it is given back once the burst is sent.
const BUFFER_KEPT: usize = 256 * 1024;

/// What the backend files the spans under: OTLP's `service.*` and
/// `host.name` resource attributes.
#[derive(Clone, Debug)]
pub struct OtlpService {
    pub name: String,
    pub version: Option<String>,
    pub host_name: Option<String>,
}

/// One per worker. Responses are received into `U`'s buffers, so `U` must be
/// in the rings the runtime was started with.
pub struct OtlpCollector<U> {
    client: GrpcClient<PlainText>,
    endpoint: SocketAddr,
    /// What the backend has no service for, no longer sent.
    unsupported: [bool; Signal::VALUES.len()],
    /// Encoded once: the same for every batch this worker sends.
    resource: Vec<u8>,
    /// Each batch is encoded here, gRPC prefix and all.
    buffer: Vec<u8>,
    metrics_every: Option<Duration>,
    /// What the metrics are counted from.
    started: SystemTime,
    _ring: PhantomData<fn() -> U>,
}

impl<U: BufRingSpec + 'static> OtlpCollector<U> {
    /// `endpoint` is the backend's OTLP/gRPC port, typically 4317, not its
    /// OTLP/HTTP one (4318). Build it on the worker it exports for: the
    /// worker's index becomes `service.instance.id`.
    pub fn new(endpoint: SocketAddr, service: &OtlpService) -> Self {
        let client = GrpcClient::new(
            PlainTextClient::plaintext::<U>(),
            &format!("http://{endpoint}"),
        )
        .expect("a socket address makes a valid origin");
        Self {
            client,
            endpoint,
            unsupported: Default::default(),
            resource: resource(service),
            buffer: Vec::new(),
            metrics_every: Some(METRICS_EVERY),
            started: SystemTime::now(),
            _ring: PhantomData,
        }
    }

    /// Send what [`slopio::metrics`] counted at this interval, instead of every
    /// ten seconds; `None` for never, to a backend that takes traces only.
    ///
    /// # Panics
    /// If it is zero.
    pub fn send_metrics_every(mut self, every: Option<Duration>) -> Self {
        assert!(
            every != Some(Duration::ZERO),
            "metrics sent without a pause"
        );
        self.metrics_every = every;
        self
    }
}

impl<U: BufRingSpec + 'static> Collector for OtlpCollector<U> {
    async fn export(&mut self, batch: &Batch) {
        let mut spans = batch.spans().peekable();
        while spans.peek().is_some() {
            let count = encode::trace_request(&mut self.buffer, &self.resource, &mut spans);
            self.send(Signal::Traces, count).await;
        }
        let mut events = batch.events().peekable();
        while events.peek().is_some() {
            let count = encode::logs_request(&mut self.buffer, &self.resource, &mut events);
            self.send(Signal::Logs, count).await;
        }
        if batch.dropped() > 0 {
            encode::lost_request(&mut self.buffer, &self.resource, batch.dropped());
            self.send(Signal::Logs, 0).await;
        }
        self.trim();
    }

    fn metrics_every(&self) -> Option<Duration> {
        self.metrics_every
    }

    async fn export_metrics(&mut self) {
        let mut from = 0;
        while encode::metrics_request(&mut self.buffer, &self.resource, &mut from, self.started) {
            self.send(Signal::Metrics, 0).await;
        }
        self.trim();
    }
}

impl<U: BufRingSpec + 'static> OtlpCollector<U> {
    fn trim(&mut self) {
        self.buffer.clear();
        self.buffer.shrink_to(BUFFER_KEPT);
    }

    /// Send the request in `buffer`, of `count` records. A failed one is lost;
    /// the client reconnects for the next.
    async fn send(&mut self, signal: Signal, count: u64) {
        let answer = if self.unsupported[signal.index()] {
            Err((Failure::Unsupported, String::new()))
        } else {
            timeout(EXPORT_TIMEOUT, self.call(path(signal)))
                .await
                .unwrap_or_else(|_| {
                    let why = format!("no answer in {EXPORT_TIMEOUT:?}");
                    Err((Failure::Timeout, why))
                })
        };
        match answer {
            Ok(()) => export_sent(signal),
            Err((failure, why)) => {
                self.unsupported[signal.index()] |= failure == Failure::Unsupported;
                let endpoint = self.endpoint;
                export_lost(signal, count, failure, format_args!("{endpoint}: {why}"));
            }
        }
    }

    /// The response is waited for, the call cancelled otherwise, but not read:
    /// a partial success is nothing this exporter could act on.
    async fn call(&self, path: &str) -> Result<(), (Failure, String)> {
        let call = self.client.call(path).await;
        let call = call.map_err(|e| (Failure::Unreachable, e.to_string()))?;
        // If it fails, the status tells why, and better.
        let _ = call.write_framed_final(&self.buffer).await;
        let status = call.status().await;
        let failure = match status.code {
            Code::Ok => return Ok(()),
            Code::Unimplemented => Failure::Unsupported,
            Code::Unavailable => Failure::Unreachable,
            Code::DeadlineExceeded => Failure::Timeout,
            _ => Failure::Refused,
        };
        Err((failure, format!("{:?} {:?}", status.code, status.message)))
    }
}

fn resource(service: &OtlpService) -> Vec<u8> {
    let mut out = Vec::new();
    encode::resource_attribute(&mut out, "service.name", &service.name);
    if let Some(version) = &service.version {
        encode::resource_attribute(&mut out, "service.version", version);
    }
    if let Some(host) = &service.host_name {
        encode::resource_attribute(&mut out, "host.name", host);
    }
    if let Some(worker) = thread_id() {
        encode::resource_attribute(&mut out, "service.instance.id", &worker.to_string());
    }
    out
}
