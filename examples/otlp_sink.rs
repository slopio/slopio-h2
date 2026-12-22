//! Prints the spans, logs and metrics sent to it over OTLP/gRPC, to check an exporter
//! without a backend.
//!
//!     cargo run --example otlp_sink --features otlp
//!
//! It listens on 127.0.0.1:4317, or on the address given as its argument.

use std::fmt::Write;
use std::net::SocketAddr;

use slopio::http::{HeaderMap, StatusCode};
use slopio_h2::grpc::{GrpcCall, Status, service};
use slopio_h2::otlp::proto::{
    AnyValue, ExportLogsServiceRequest, ExportLogsServiceResponse, ExportMetricsServiceRequest,
    ExportMetricsServiceResponse, ExportTraceServiceRequest, ExportTraceServiceResponse, KeyValue,
    Metric, Resource, Span, SpanKind, any_value::Value, metric::Data, number_data_point,
};
use slopio_h2::server::{Server, ServerSettings, ServerTransport, Stream};

slopio::define_buf_ring!(Ring, bgid = 0, buffer_size = 65536, ring_size = 64);

const TRACES: &str = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";
const LOGS: &str = "/opentelemetry.proto.collector.logs.v1.LogsService/Export";
const METRICS: &str = "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export";

fn main() {
    let addr: SocketAddr = std::env::args().nth(1).map_or_else(
        || ([127, 0, 0, 1], 4317).into(),
        |arg| arg.parse().expect("an address and a port"),
    );
    println!("waiting for OTLP/gRPC on {addr}");
    slopio::main_thread_with::<Ring, _>(async move {
        let settings = ServerSettings::new(addr, ServerTransport::Plain);
        if let Err(e) = Server::new(settings)
            .run::<Ring, _>(service(route, not_grpc))
            .await
        {
            eprintln!("server error: {e}");
        }
    });
}

async fn route(call: &GrpcCall) -> Status {
    match call.path() {
        Some(TRACES) => match call.message().await {
            Ok(Some(request)) => {
                print!("{}", traces(&request));
                call.write_message(&ExportTraceServiceResponse::default())
                    .await;
            }
            Ok(None) => return Status::invalid_argument("no request message"),
            Err(status) => return status,
        },
        Some(LOGS) => match call.message().await {
            Ok(Some(request)) => {
                print!("{}", logs(&request));
                call.write_message(&ExportLogsServiceResponse::default())
                    .await;
            }
            Ok(None) => return Status::invalid_argument("no request message"),
            Err(status) => return status,
        },
        Some(METRICS) => match call.message().await {
            Ok(Some(request)) => {
                print!("{}", metrics(&request));
                call.write_message(&ExportMetricsServiceResponse::default())
                    .await;
            }
            Ok(None) => return Status::invalid_argument("no request message"),
            Err(status) => return status,
        },
        _ => return Status::unimplemented("no such method"),
    }
    Status::ok()
}

async fn not_grpc(stream: Stream) {
    stream.write_headers(StatusCode::NOT_FOUND, &HeaderMap::new());
    stream.write_data_final(b"").await;
}

fn traces(request: &ExportTraceServiceRequest) -> String {
    let mut out = String::new();
    for rs in &request.resource_spans {
        let spans = || rs.scope_spans.iter().flat_map(|s| &s.spans);
        header(&mut out, "spans", spans().count(), rs.resource.as_ref());
        spans().for_each(|s| span(&mut out, s));
    }
    out
}

fn span(out: &mut String, s: &Span) {
    let kind = SpanKind::try_from(s.kind).map_or("?".into(), |k| format!("{k:?}"));
    let took = s.end_time_unix_nano.saturating_sub(s.start_time_unix_nano) as f64 / 1e6;
    let _ = write!(out, "  {:?} {kind} {took:.3} ms", s.name);
    let _ = write!(out, "  trace={} id={}", hex(&s.trace_id), hex(&s.span_id));
    if !s.parent_span_id.is_empty() {
        // The bits of `flags`: the parent is known to be another process's.
        let remote = if s.flags & 0x300 == 0x300 {
            " (remote)"
        } else {
            ""
        };
        let _ = write!(out, " parent={}{remote}", hex(&s.parent_span_id));
    }
    out.push('\n');
    attributes(out, "      ", &s.attributes);
    for e in &s.events {
        let at = e.time_unix_nano.saturating_sub(s.start_time_unix_nano) as f64 / 1e6;
        let _ = writeln!(out, "      event +{at:.3} ms: {:?}", e.name);
        attributes(out, "          ", &e.attributes);
    }
    for l in &s.links {
        let _ = writeln!(out, "      link {} {}", hex(&l.trace_id), hex(&l.span_id));
    }
    if let Some(status) = s.status.as_ref().filter(|s| s.code != 0) {
        let _ = writeln!(out, "      status {:?} {:?}", status.code(), status.message);
    }
    for (what, n) in [
        ("attributes", s.dropped_attributes_count),
        ("events", s.dropped_events_count),
        ("links", s.dropped_links_count),
    ] {
        if n > 0 {
            let _ = writeln!(out, "      {n} {what} dropped");
        }
    }
}

fn logs(request: &ExportLogsServiceRequest) -> String {
    let mut out = String::new();
    for rl in &request.resource_logs {
        let records = || rl.scope_logs.iter().flat_map(|s| &s.log_records);
        header(&mut out, "logs", records().count(), rl.resource.as_ref());
        for r in records() {
            let _ = write!(out, "  {} {}", r.severity_text, value(r.body.as_ref()));
            if !r.trace_id.is_empty() {
                let _ = write!(out, "  trace={} span={}", hex(&r.trace_id), hex(&r.span_id));
            }
            out.push('\n');
            attributes(&mut out, "      ", &r.attributes);
        }
    }
    out
}

fn metrics(request: &ExportMetricsServiceRequest) -> String {
    let mut out = String::new();
    for rm in &request.resource_metrics {
        let all = || rm.scope_metrics.iter().flat_map(|s| &s.metrics);
        header(&mut out, "metrics", all().count(), rm.resource.as_ref());
        all().for_each(|m| metric(&mut out, m));
    }
    out
}

fn metric(out: &mut String, m: &Metric) {
    let mut line = |labels: &[KeyValue], value: String| {
        let _ = write!(out, "  {}", m.name);
        for kv in labels {
            let _ = write!(out, " {}={}", kv.key, self::value(kv.value.as_ref()));
        }
        let _ = writeln!(out, ": {value} {}", m.unit);
    };
    let points = match &m.data {
        Some(Data::Gauge(gauge)) => &gauge.data_points,
        Some(Data::Sum(sum)) => &sum.data_points,
        Some(Data::ExponentialHistogram(histogram)) => {
            for p in &histogram.data_points {
                let (n, sum) = (p.count, p.sum.unwrap_or(0.0));
                line(&p.attributes, format!("{n} in {sum:.6}"));
            }
            return;
        }
        None => return,
    };
    for p in points {
        let Some(number_data_point::Value::AsInt(n)) = p.value else {
            continue;
        };
        line(&p.attributes, n.to_string());
    }
}

fn header(out: &mut String, what: &str, count: usize, resource: Option<&Resource>) {
    let _ = write!(out, "--- {count} {what}");
    for kv in resource.iter().flat_map(|r| &r.attributes) {
        let _ = write!(out, " {}={}", kv.key, value(kv.value.as_ref()));
    }
    out.push('\n');
}

fn attributes(out: &mut String, indent: &str, attributes: &[KeyValue]) {
    for kv in attributes {
        let _ = writeln!(out, "{indent}{} = {}", kv.key, value(kv.value.as_ref()));
    }
}

/// Text is quoted, and its control characters escaped: it is the sender's.
fn value(v: Option<&AnyValue>) -> String {
    match v.and_then(|v| v.value.as_ref()) {
        Some(Value::StringValue(v)) => format!("{v:?}"),
        Some(Value::BoolValue(v)) => v.to_string(),
        Some(Value::IntValue(v)) => v.to_string(),
        Some(Value::DoubleValue(v)) => v.to_string(),
        None => "(none, or a type not decoded here)".into(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
