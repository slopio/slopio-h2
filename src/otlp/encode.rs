//! The runtime's spans written straight to the OTLP wire format, into one
//! buffer the collector keeps: nothing is built per span, no name, key or
//! value copied into a `String`, no id into a `Vec`. [`super::proto`] reads
//! it back, in the tests.
//!
//! Field numbers are opentelemetry-proto v1's; a field at its default is left
//! out, as protobuf's own encoders do.

use std::iter::Peekable;
use std::time::{SystemTime, UNIX_EPOCH};

use slopio::metrics::{self, Distribution, Metric, Point};
use slopio::tracing::{self, Context, Event, Level, LooseEvent, SpanData, SpanId, Str, Value};

use super::proto::{SpanFlags, SpanKind, StatusCode};
use crate::grpc::PREFIX_LEN;

const SCOPE_NAME: &str = "slopio";

/// A request takes no more records once past this: a backend refuses a
/// message over 4 MiB by default, and the largest span is far below the rest.
const FULL: usize = 2 * 1024 * 1024;

const VARINT: u32 = 0;
const FIXED64: u32 = 1;
const LEN: u32 = 2;
const FIXED32: u32 = 5;

/// `out` is cleared, then holds one gRPC message: its 5-byte prefix, then an
/// `ExportTraceServiceRequest` of the next spans, as many as fit. `resource`
/// is a `Resource`'s encoded body, from [`resource_attribute`].
/// Returns how many.
pub(super) fn trace_request<'a>(
    out: &mut Vec<u8>,
    resource: &[u8],
    spans: &mut Peekable<impl Iterator<Item = &'a SpanData>>,
) -> u64 {
    let mut count = 0;
    request(out, resource, |out| {
        while out.len() < FULL
            && let Some(data) = spans.next()
        {
            count += 1;
            // ScopeSpans.spans
            message(out, 2, |out| span(out, data));
        }
    });
    count
}

/// Like [`trace_request`], an `ExportLogsServiceRequest` of the next events.
pub(super) fn logs_request<'a>(
    out: &mut Vec<u8>,
    resource: &[u8],
    events: &mut Peekable<impl Iterator<Item = LooseEvent<'a>>>,
) -> u64 {
    let mut count = 0;
    request(out, resource, |out| {
        while out.len() < FULL
            && let Some(event) = events.next()
        {
            count += 1;
            // ScopeLogs.log_records
            message(out, 2, |out| log(out, &event));
        }
    });
    count
}

/// An `ExportLogsServiceRequest` of one record: `lost` spans or events never
/// reached the collector.
pub(super) fn lost_request(out: &mut Vec<u8>, resource: &[u8], lost: u64) {
    request(out, resource, |out| {
        message(out, 2, |out| {
            fixed64(out, 1, nanos(SystemTime::now()));
            severity(out, Level::Warn);
            let body = "spans or events lost, the collector being behind";
            message(out, 5, |out| any_string(out, body));
            message(out, 6, |out| {
                string(out, 1, "count");
                message(out, 2, |out| any_int(out, lost as i64));
            });
        });
    });
}

/// An `ExportMetricsServiceRequest` of this worker's metrics, as many as fit,
/// from the one numbered `from`, which becomes where to go on. `false` if there
/// was nothing left to send.
///
/// All is counted since `start`.
pub(super) fn metrics_request(
    out: &mut Vec<u8>,
    resource: &[u8],
    from: &mut usize,
    start: SystemTime,
) -> bool {
    let time = (nanos(start), nanos(SystemTime::now()));
    let (mut number, mut next, mut wrote) = (0, None, false);
    request(out, resource, |out| {
        metrics::read(|m| {
            let this = number;
            number += 1;
            if this < *from || next.is_some() {
                return;
            }
            let Some(point) = m.points().next() else {
                return;
            };
            if out.len() >= FULL {
                next = Some(this);
                return;
            }
            // ScopeMetrics.metrics
            message(out, 2, |out| metric(out, m, point.value, time));
            wrote = true;
        });
    });
    *from = next.unwrap_or(number);
    wrote
}

/// `like` is the value of any of its points: they are all of one kind.
fn metric(out: &mut Vec<u8>, m: Metric<'_>, like: metrics::Value<'_>, time: (u64, u64)) {
    /// `AGGREGATION_TEMPORALITY_CUMULATIVE`: since the start, not the last time.
    const CUMULATIVE: u64 = 2;

    string(out, 1, m.name());
    match like {
        metrics::Value::Counter(_) => message(out, 7, |out| {
            points(out, m, time);
            varint_field(out, 2, CUMULATIVE);
            // Sum.is_monotonic
            varint_field(out, 3, 1);
        }),
        metrics::Value::Gauge(_) => message(out, 5, |out| points(out, m, time)),
        metrics::Value::Histogram(_) => {
            string(out, 3, "s");
            message(out, 10, |out| {
                points(out, m, time);
                varint_field(out, 2, CUMULATIVE);
            });
        }
        _ => {}
    }
}

/// The `data_points` of a metric, field 1 whatever its kind.
fn points(out: &mut Vec<u8>, m: Metric<'_>, (start, now): (u64, u64)) {
    for p in m.points() {
        message(out, 1, |out| {
            fixed64(out, 2, start);
            fixed64(out, 3, now);
            match p.value {
                metrics::Value::Counter(n) => number_point(out, &p, n as i64),
                metrics::Value::Gauge(n) => number_point(out, &p, n),
                metrics::Value::Histogram(d) => {
                    labels(out, 1, &p);
                    distribution(out, d);
                }
                _ => {}
            }
        });
    }
}

/// The rest of a `NumberDataPoint`. A 0 is written: the oneof says which it is.
fn number_point(out: &mut Vec<u8>, p: &Point<'_>, value: i64) {
    tag(out, 6, FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
    labels(out, 7, p);
}

/// The rest of an `ExponentialHistogramDataPoint`.
fn distribution(out: &mut Vec<u8>, d: Distribution<'_>) {
    fixed64(out, 4, d.count());
    tag(out, 5, FIXED64);
    out.extend_from_slice(&d.sum().to_le_bytes());
    varint_field(out, 6, zigzag(Distribution::SCALE));
    // Buckets, of positive values: `offset`, then `bucket_counts`, packed.
    message(out, 8, |out| {
        let (first, counts) = d.buckets();
        varint_field(out, 1, zigzag(first));
        message(out, 2, |out| counts.for_each(|n| varint(out, n)));
    });
}

fn labels(out: &mut Vec<u8>, field: u32, p: &Point<'_>) {
    for (key, value) in p.labels() {
        message(out, field, |out| {
            string(out, 1, key);
            message(out, 2, |out| any_string(out, value));
        });
    }
}

/// A `sint32`: small either side of 0.
fn zigzag(n: i32) -> u64 {
    u64::from(((n << 1) ^ (n >> 31)) as u32)
}

/// What the requests share, down to the field numbers.
fn request(out: &mut Vec<u8>, resource: &[u8], records: impl FnOnce(&mut Vec<u8>)) {
    out.clear();
    out.extend_from_slice(&[0; PREFIX_LEN]);
    // ExportTraceServiceRequest.resource_spans
    message(out, 1, |out| {
        // ResourceSpans.resource
        bytes(out, 1, resource);
        // ResourceSpans.scope_spans
        message(out, 2, |out| {
            // ScopeSpans.scope, InstrumentationScope.name
            message(out, 1, |out| string(out, 1, SCOPE_NAME));
            records(out);
        });
    });
    // No compression: the flag stays 0.
    let len = (out.len() - PREFIX_LEN) as u32;
    out[1..PREFIX_LEN].copy_from_slice(&len.to_be_bytes());
}

/// A string attribute of the resource, appended to `out`: a `Resource`'s
/// body is its attributes and nothing else.
pub(super) fn resource_attribute(out: &mut Vec<u8>, key: &str, value: &str) {
    // Resource.attributes
    message(out, 1, |out| {
        string(out, 1, key);
        message(out, 2, |out| any_string(out, value));
    });
}

fn span(out: &mut Vec<u8>, s: &SpanData) {
    bytes(out, 1, &s.trace_id.to_bytes());
    bytes(out, 2, &s.id.to_bytes());
    if s.parent != SpanId::INVALID {
        bytes(out, 4, &s.parent.to_bytes());
    }
    string(out, 5, s.name);
    varint_field(out, 6, kind(s.kind) as u64);
    fixed64(out, 7, nanos(s.start));
    fixed64(out, 8, nanos(s.end));
    level(out, 9, s.level, &s.attributes);
    attributes(out, 9, s, &s.attributes);
    varint_field(out, 10, s.dropped_attributes.into());
    for e in &s.events {
        message(out, 11, |out| event(out, s, e));
    }
    varint_field(out, 12, s.dropped_events.into());
    for l in &s.links {
        message(out, 13, |out| link(out, l));
    }
    varint_field(out, 14, s.dropped_links.into());
    message(out, 15, |out| status(out, s));

    let mut flags = SpanFlags::SAMPLED | SpanFlags::CONTEXT_HAS_IS_REMOTE;
    if s.parent_is_remote {
        flags |= SpanFlags::CONTEXT_IS_REMOTE;
    }
    fixed32(out, 16, flags);
}

fn kind(k: tracing::SpanKind) -> SpanKind {
    match k {
        tracing::SpanKind::Internal => SpanKind::Internal,
        tracing::SpanKind::Server => SpanKind::Server,
        tracing::SpanKind::Client => SpanKind::Client,
        tracing::SpanKind::Producer => SpanKind::Producer,
        tracing::SpanKind::Consumer => SpanKind::Consumer,
    }
}

fn status(out: &mut Vec<u8>, s: &SpanData) {
    let (code, message) = match s.status {
        tracing::Status::Unset => (StatusCode::Unset, Str::Static("")),
        tracing::Status::Ok => (StatusCode::Ok, Str::Static("")),
        tracing::Status::Error(message) => (StatusCode::Error, message),
    };
    string(out, 2, s.str(message));
    varint_field(out, 3, code as u64);
}

fn event(out: &mut Vec<u8>, s: &SpanData, e: &Event) {
    fixed64(out, 1, nanos(e.time));
    string(out, 2, s.str(e.message));
    level(out, 3, e.level, s.event_attributes(e));
    attributes(out, 3, s, s.event_attributes(e));
}

fn link(out: &mut Vec<u8>, l: &Context) {
    bytes(out, 1, &l.trace_id.to_bytes());
    bytes(out, 2, &l.span.to_bytes());
    let mut flags = sampled(l) | SpanFlags::CONTEXT_HAS_IS_REMOTE;
    if l.remote {
        flags |= SpanFlags::CONTEXT_IS_REMOTE;
    }
    fixed32(out, 6, flags);
}

fn sampled(context: &Context) -> u32 {
    if context.sampled {
        SpanFlags::SAMPLED
    } else {
        0
    }
}

fn log(out: &mut Vec<u8>, e: &LooseEvent<'_>) {
    fixed64(out, 1, nanos(e.event.time));
    severity(out, e.event.level);
    message(out, 5, |out| any_string(out, e.data.str(e.event.message)));
    attributes(out, 6, e.data, e.data.event_attributes(e.event));
    varint_field(out, 7, e.data.dropped_attributes.into());
    if let Some(context) = e.context {
        fixed32(out, 8, sampled(&context));
        bytes(out, 9, &context.trace_id.to_bytes());
        bytes(out, 10, &context.span.to_bytes());
    }
}

/// `LogRecord.severity_number` and `severity_text`.
fn severity(out: &mut Vec<u8>, level: Level) {
    let number = match level {
        Level::Off => 0,
        Level::Trace => 1,
        Level::Debug => 5,
        Level::Info => 9,
        Level::Warn => 13,
        Level::Error => 17,
    };
    varint_field(out, 2, number);
    string(out, 3, level.as_str());
}

/// Spans and their events have no field for it. A `level` of the caller's own
/// stands instead: keys must be unique.
fn level(out: &mut Vec<u8>, field: u32, level: Level, attributes: &[tracing::KeyValue]) {
    if attributes.iter().any(|kv| kv.key == "level") {
        return;
    }
    message(out, field, |out| {
        string(out, 1, "level");
        message(out, 2, |out| any_string(out, level.as_str()));
    });
}

/// `KeyValue`s of `s`, their values `AnyValue`s. A value at its default is
/// still written: the oneof says which it is.
fn attributes(out: &mut Vec<u8>, field: u32, s: &SpanData, attributes: &[tracing::KeyValue]) {
    for kv in attributes {
        message(out, field, |out| {
            string(out, 1, kv.key);
            message(out, 2, |out| match kv.value {
                Value::Str(text) => any_string(out, s.str(text)),
                Value::Bool(b) => {
                    tag(out, 2, VARINT);
                    varint(out, b.into());
                }
                Value::I64(i) => any_int(out, i),
                Value::F64(f) => {
                    tag(out, 4, FIXED64);
                    out.extend_from_slice(&f.to_le_bytes());
                }
            });
        });
    }
}

fn any_string(out: &mut Vec<u8>, s: &str) {
    tag(out, 1, LEN);
    varint(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

/// An int64: a negative one takes all ten bytes.
fn any_int(out: &mut Vec<u8>, i: i64) {
    tag(out, 3, VARINT);
    varint(out, i as u64);
}

/// A time before the epoch is 0, which OTLP reads as unknown.
fn nanos(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

// ---- Wire format -----------------------------------------------------------

/// A nested message, its length unknown until `body` has written it: one
/// byte is kept for the length, and the body moved up in the rare case it
/// needs more, rather than every message measured before it is written.
fn message(out: &mut Vec<u8>, field: u32, body: impl FnOnce(&mut Vec<u8>)) {
    tag(out, field, LEN);
    let at = out.len();
    out.push(0);
    body(out);

    let len = out.len() - at - 1;
    let mut prefix = [0; 10];
    let n = varint_into(&mut prefix, len as u64);
    if n > 1 {
        out.resize(out.len() + n - 1, 0);
        out.copy_within(at + 1..at + 1 + len, at + n);
    }
    out[at..at + n].copy_from_slice(&prefix[..n]);
}

fn bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    if value.is_empty() {
        return;
    }
    tag(out, field, LEN);
    varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn string(out: &mut Vec<u8>, field: u32, value: &str) {
    bytes(out, field, value.as_bytes());
}

fn varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
    if value == 0 {
        return;
    }
    tag(out, field, VARINT);
    varint(out, value);
}

fn fixed64(out: &mut Vec<u8>, field: u32, value: u64) {
    if value == 0 {
        return;
    }
    tag(out, field, FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

fn fixed32(out: &mut Vec<u8>, field: u32, value: u32) {
    if value == 0 {
        return;
    }
    tag(out, field, FIXED32);
    out.extend_from_slice(&value.to_le_bytes());
}

fn tag(out: &mut Vec<u8>, field: u32, wire_type: u32) {
    varint(out, u64::from((field << 3) | wire_type));
}

fn varint(out: &mut Vec<u8>, value: u64) {
    let mut encoded = [0; 10];
    let n = varint_into(&mut encoded, value);
    out.extend_from_slice(&encoded[..n]);
}

fn varint_into(out: &mut [u8; 10], mut value: u64) -> usize {
    let mut n = 0;
    while value >= 0x80 {
        out[n] = value as u8 | 0x80;
        value >>= 7;
        n += 1;
    }
    out[n] = value as u8;
    n + 1
}

#[cfg(test)]
mod tests {
    use prost::Message;
    use std::time::Duration;

    use slopio::tracing::{Batch, Exporter, Span, event_with};

    use super::super::proto::{
        ExportLogsServiceRequest, ExportMetricsServiceRequest, ExportTraceServiceRequest,
        any_value::Value, metric, number_data_point,
    };
    use super::*;

    const REMOTE: &str = "00-0102030405060708090a0b0c0d0e0f10-2122232425262728-01";

    /// What `record` leaves for the collector.
    fn batch(record: impl FnOnce()) -> Batch {
        let exporter = Exporter::install();
        record();
        exporter.try_next().expect("something recorded")
    }

    fn decode<M: Message + Default>(framed: &[u8]) -> M {
        assert_eq!(framed[0], 0, "not compressed");
        let len = u32::from_be_bytes(framed[1..PREFIX_LEN].try_into().unwrap()) as usize;
        assert_eq!(len, framed.len() - PREFIX_LEN, "the prefix says the length");
        M::decode(&framed[PREFIX_LEN..]).expect("valid protobuf")
    }

    fn spans(out: &mut Vec<u8>, batch: &Batch) -> Vec<super::super::proto::Span> {
        trace_request(out, &[], &mut batch.spans().peekable());
        let request: ExportTraceServiceRequest = decode(out);
        request.resource_spans[0].scope_spans[0].spans.clone()
    }

    fn string(s: &str) -> Option<Value> {
        Some(Value::StringValue(s.into()))
    }

    slopio::label! {
        enum Digit {
            D0 = "0", D1 = "1", D2 = "2", D3 = "3", D4 = "4", D5 = "5", D6 = "6", D7 = "7",
        }
    }

    slopio::metrics! {
        static SMALL: Small {
            requests: Counter[route: Digit, "http.outcome": Digit] = "requests",
            unused: Counter = "unused",
            open: Gauge = "open",
            free: Gauge = "free",
            latency: Histogram[route: Digit] = "latency",
        }
    }

    slopio::metrics! {
        static LARGE: Large {
            a: Counter[a: Digit, b: Digit, c: Digit, d: Digit] = "a",
            b: Histogram[a: Digit, b: Digit, c: Digit, d: Digit] = "b",
            c: Histogram[a: Digit, b: Digit, c: Digit, d: Digit] = "c",
            d: Histogram[a: Digit, b: Digit, c: Digit, d: Digit] = "d",
            e: Counter[a: Digit, b: Digit, c: Digit, d: Digit] = "e",
        }
    }

    const DIGITS: [Digit; 8] = [
        Digit::D0,
        Digit::D1,
        Digit::D2,
        Digit::D3,
        Digit::D4,
        Digit::D5,
        Digit::D6,
        Digit::D7,
    ];

    /// Each request's metrics, all of them sent.
    fn metrics_requests(start: SystemTime) -> Vec<Vec<super::super::proto::Metric>> {
        let (mut out, mut from) = (Vec::new(), 0);
        let mut requests = Vec::new();
        while metrics_request(&mut out, &[], &mut from, start) {
            // What a backend takes by default.
            assert!(out.len() < 4 * 1024 * 1024);
            let request: ExportMetricsServiceRequest = decode(&out);
            requests.push(request.resource_metrics[0].scope_metrics[0].metrics.clone());
        }
        requests
    }

    #[test]
    fn metrics_read_back_whole() {
        assert!(
            metrics_requests(UNIX_EPOCH).is_empty(),
            "nothing counted yet"
        );

        SMALL.requests.add(300, Digit::D1, Digit::D2);
        SMALL.open.add(0);
        SMALL.free.set(-7);
        for ms in [13, 13, 18, 1000] {
            SMALL.latency.record(Duration::from_millis(ms), Digit::D3);
        }
        let start = UNIX_EPOCH + Duration::from_nanos(5);
        let requests = metrics_requests(start);
        let [metrics] = &requests[..] else {
            panic!("{} requests", requests.len())
        };
        let names: Vec<_> = metrics.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["requests", "open", "free", "latency"]);

        let Some(metric::Data::Sum(sum)) = &metrics[0].data else {
            panic!("{:?}", metrics[0])
        };
        assert!(sum.is_monotonic && sum.aggregation_temporality == 2);
        let point = &sum.data_points[0];
        assert_eq!(point.start_time_unix_nano, 5);
        assert!(point.time_unix_nano > 5);
        assert_eq!(point.value, Some(number_data_point::Value::AsInt(300)));
        let labels: Vec<_> = point.attributes.iter().map(|kv| kv.key.as_str()).collect();
        assert_eq!(labels, ["route", "http.outcome"]);
        assert_eq!(
            point.attributes[1].value.as_ref().unwrap().value,
            string("2")
        );

        for (m, expected) in [(&metrics[1], 0), (&metrics[2], -7)] {
            let Some(metric::Data::Gauge(gauge)) = &m.data else {
                panic!("{m:?}")
            };
            let value = gauge.data_points[0].value;
            assert_eq!(value, Some(number_data_point::Value::AsInt(expected)));
        }

        assert_eq!(metrics[3].unit, "s");
        let Some(metric::Data::ExponentialHistogram(histogram)) = &metrics[3].data else {
            panic!("{:?}", metrics[3])
        };
        assert_eq!(histogram.aggregation_temporality, 2);
        let point = &histogram.data_points[0];
        assert_eq!((point.count, point.scale), (4, 2));
        assert!((point.sum.unwrap() - 1.044).abs() < 1e-9);
        let buckets = point.positive.as_ref().unwrap();
        // 1 s is where bucket 0 starts.
        assert_eq!((buckets.offset, buckets.bucket_counts.len()), (-26, 27));
        assert_eq!(buckets.bucket_counts[..3], [2, 0, 1]);
        assert_eq!(buckets.bucket_counts[26], 1);
    }

    #[test]
    fn many_metrics_take_several_requests_and_each_goes_once() {
        for (i, a) in DIGITS.into_iter().enumerate() {
            for b in DIGITS {
                for c in DIGITS {
                    for d in DIGITS {
                        LARGE.a.add(1, a, b, c, d);
                        LARGE.e.add(1, a, b, c, d);
                        // Every bucket in between is sent.
                        for us in [1, 40_000_000] {
                            let took = Duration::from_micros(us + i as u64);
                            LARGE.b.record(took, a, b, c, d);
                            LARGE.c.record(took, a, b, c, d);
                            LARGE.d.record(took, a, b, c, d);
                        }
                    }
                }
            }
        }
        let requests = metrics_requests(UNIX_EPOCH);
        assert!(requests.len() > 1);
        let names: Vec<_> = requests.iter().flatten().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c", "d", "e"]);
    }

    /// Every field the exporter writes, as prost reads it back.
    #[test]
    fn a_span_reads_back_whole() {
        let remote: Context = REMOTE.parse().unwrap();
        let batch = batch(|| {
            let s = Span::under(remote, "GET", Level::Info);
            s.set_kind(tracing::SpanKind::Server);
            s.attr_str("url.path", &String::from("/hello"));
            s.attr("ok", true);
            s.attr("delta", -5i64);
            s.attr("ratio", 0.5f64);
            s.attr("empty", "");
            let n = 7;
            s.event_with(
                Level::Error,
                format_args!("failing {n}"),
                &[("disk", "sda")],
            );
            s.link(remote);
            s.set_error(format_args!("broken {n}"));
        });
        let data = batch.spans().next().unwrap();

        let mut resource = Vec::new();
        resource_attribute(&mut resource, "service.name", "api");
        let mut out = Vec::new();
        trace_request(&mut out, &resource, &mut batch.spans().peekable());
        let request: ExportTraceServiceRequest = decode(&out);

        let rs = &request.resource_spans[0];
        let service = &rs.resource.as_ref().unwrap().attributes[0];
        assert_eq!(service.key, "service.name");
        assert_eq!(service.value.as_ref().unwrap().value, string("api"));
        let ss = &rs.scope_spans[0];
        assert_eq!(ss.scope.as_ref().unwrap().name, SCOPE_NAME);

        let span = &ss.spans[0];
        assert_eq!(span.trace_id, (1..=16).collect::<Vec<u8>>());
        assert_eq!(span.span_id, data.id.to_bytes());
        assert_eq!(span.parent_span_id, (0x21..=0x28).collect::<Vec<u8>>());
        assert_eq!(span.name, "GET");
        assert_eq!(span.kind, SpanKind::Server as i32);
        assert_eq!(
            (span.start_time_unix_nano, span.end_time_unix_nano),
            (nanos(data.start), nanos(data.end))
        );
        let values: Vec<_> = span
            .attributes
            .iter()
            .map(|kv| (kv.key.as_str(), kv.value.as_ref().unwrap().value.clone()))
            .collect();
        assert_eq!(
            values,
            [
                ("level", string("INFO")),
                ("url.path", string("/hello")),
                ("ok", Some(Value::BoolValue(true))),
                ("delta", Some(Value::IntValue(-5))),
                ("ratio", Some(Value::DoubleValue(0.5))),
                ("empty", string("")),
            ]
        );
        let event = &span.events[0];
        assert_eq!(event.name, "failing 7");
        assert_eq!(event.time_unix_nano, nanos(data.events[0].time));
        let keys: Vec<_> = event.attributes.iter().map(|kv| kv.key.as_str()).collect();
        assert_eq!(keys, ["level", "disk"]);
        let remote =
            SpanFlags::SAMPLED | SpanFlags::CONTEXT_HAS_IS_REMOTE | SpanFlags::CONTEXT_IS_REMOTE;
        assert_eq!(span.links[0].span_id, span.parent_span_id);
        assert_eq!((span.links[0].flags, span.flags), (remote, remote));
        let status = span.status.as_ref().unwrap();
        assert_eq!(
            (status.code, status.message.as_str()),
            (StatusCode::Error as i32, "broken 7")
        );
    }

    /// `n` distinct keys, slices of one text.
    fn keys(n: usize) -> impl Iterator<Item = &'static str> {
        static TEXT: &str = match std::str::from_utf8(&[b'k'; 512]) {
            Ok(text) => text,
            Err(_) => unreachable!(),
        };
        (1..=n).map(|len| &TEXT[..len])
    }

    #[test]
    fn a_level_of_the_callers_own_is_the_only_one() {
        let batch = batch(|| {
            let s = Span::root("s", Level::Info);
            s.attr("level", "mine");
            s.event_with(Level::Info, format_args!("e"), &[("level", "mine")]);
        });
        let span = &spans(&mut Vec::new(), &batch)[0];
        for attributes in [&span.attributes, &span.events[0].attributes] {
            assert_eq!(attributes.len(), 1);
            assert_eq!(attributes[0].value.as_ref().unwrap().value, string("mine"));
        }
    }

    /// Lengths of one, two and three bytes, the ones past the first moving
    /// the message up: a full span, and a batch of 400 more.
    #[test]
    fn long_messages_take_longer_lengths() {
        let batch = batch(|| {
            let big = Span::root("big", Level::Info);
            keys(200).for_each(|key| {
                big.attr(key, "value");
                big.event(Level::Info, format_args!("event"));
            });
            drop(big);
            (0..400).for_each(|_| drop(Span::root("small", Level::Info)));
        });
        let mut out = Vec::new();
        let spans = spans(&mut out, &batch);

        assert_eq!(spans.len(), 401);
        assert_eq!(
            spans[0].attributes.len() as u32 + spans[0].dropped_attributes_count,
            201
        );
        assert_eq!(
            spans[0].events.len() as u32 + spans[0].dropped_events_count,
            200
        );
        assert!(spans[0].dropped_events_count > 0);
        assert!(spans[0].parent_span_id.is_empty(), "a root has no parent");
        assert_eq!(
            spans[0].flags,
            SpanFlags::SAMPLED | SpanFlags::CONTEXT_HAS_IS_REMOTE
        );
        assert!(spans[1..].iter().all(|s| s.name == "small"));
        assert!(out.len() > 16_384, "a three-byte length was needed");
    }

    /// What a backend would refuse in one message goes in several, each span
    /// in one of them. The buffer is the same: a request starts it afresh.
    #[test]
    fn a_large_batch_is_cut_into_requests() {
        let text = "x".repeat(60 * 1024);
        let batch = batch(|| {
            (0..100).for_each(|_| Span::root("s", Level::Info).attr_str("text", &text));
        });
        let mut left = batch.spans().peekable();
        let (mut out, mut sizes) = (Vec::new(), Vec::new());
        while left.peek().is_some() {
            trace_request(&mut out, &[], &mut left);
            assert!(out.len() < 4 * 1024 * 1024);
            let request: ExportTraceServiceRequest = decode(&out);
            sizes.push(request.resource_spans[0].scope_spans[0].spans.len());
        }
        assert!(sizes.len() > 1);
        assert_eq!(sizes.iter().sum::<usize>(), 100);
    }

    #[test]
    fn an_event_outside_a_span_and_a_loss_read_back_as_logs() {
        let batch = batch(|| {
            event_with(Level::Error, format_args!("disk {}", "full"), &[("k", "v")]);
        });
        let mut out = Vec::new();
        logs_request(&mut out, &[], &mut batch.events().peekable());
        let request: ExportLogsServiceRequest = decode(&out);
        let log = &request.resource_logs[0].scope_logs[0].log_records[0];
        assert_eq!(
            (log.severity_number, log.severity_text.as_str()),
            (17, "ERROR")
        );
        assert_eq!(log.body.as_ref().unwrap().value, string("disk full"));
        assert_eq!(log.attributes[0].key, "k");
        assert!(log.trace_id.is_empty() && log.time_unix_nano > 0);

        lost_request(&mut out, &[], 12);
        let request: ExportLogsServiceRequest = decode(&out);
        let log = &request.resource_logs[0].scope_logs[0].log_records[0];
        let count = log.attributes[0].value.as_ref().unwrap();
        assert_eq!(count.value, Some(Value::IntValue(12)));
    }
}
