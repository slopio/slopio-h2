//! What must hold of any trace, and of what a program says of its own.
//!
//! A span may carry expectations, as attributes:
//! - `audit.parent`: its parent's name, `none`, or `remote`
//! - `audit.children`, `audit.events`, `audit.links`: how many were received
//! - `audit.dropped_attributes`, `audit.dropped_events`, `audit.dropped_links`
//! - `audit.status`: the message of its error
//! - `audit.hex`: the bytes of its attribute `text`, in hexadecimal
//!
//! A log may carry `audit.records`: how many spans and logs its worker made,
//! itself included. Received, refused and reported lost must add up to it.
//!
//! For metrics, see [`Metrics`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::{self, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use opentelemetry_proto::tonic::collector::{
    logs::v1::ExportLogsServiceRequest, metrics::v1::ExportMetricsServiceRequest,
    trace::v1::ExportTraceServiceRequest,
};
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value::Value};
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{Span, span::SpanKind, status::StatusCode};
use tonic::codegen::http::HeaderMap;

use crate::metrics::Metrics;

/// `Span.flags`: whether the parent's origin is known, and if it is remote.
const REMOTE: u32 = 0x300;

#[derive(Default)]
pub struct Received {
    pub requests: u32,
    /// Records of the requests refused on purpose.
    pub refused: usize,
    /// Requests received and not answered: their sender left before.
    pub waiting: u32,
    /// Requests the server could not take.
    pub rejected: Vec<String>,
    problems: Vec<String>,
    services: BTreeMap<String, usize>,
    spans: Vec<Span>,
    logs: Vec<LogRecord>,
    metrics: Metrics,
    /// What the sender says it lost.
    lost: i64,
}

#[derive(Default)]
pub struct Report {
    pub errors: Vec<String>,
    summary: String,
}

impl fmt::Display for Report {
    /// The first of each kind: one bug may touch every span.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const SHOWN: usize = 5;
        let mut kinds: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for e in &self.errors {
            let (kind, detail) = e.split_once(": ").unwrap_or((e, ""));
            kinds.entry(kind).or_default().push(detail);
        }
        for (kind, details) in kinds {
            writeln!(f, "ERROR {kind} ({})", details.len())?;
            for detail in details.iter().take(SHOWN).filter(|d| !d.is_empty()) {
                writeln!(f, "    {detail}")?;
            }
        }
        write!(f, "{}", self.summary)?;
        writeln!(f, "{} errors", self.errors.len())
    }
}

impl Received {
    pub fn headers(&mut self, headers: &HeaderMap) {
        let is = |name, value: &str| {
            headers
                .get(name)
                .is_some_and(|v| v.as_bytes().starts_with(value.as_bytes()))
        };
        if !is("te", "trailers") {
            self.problems.push("request without `te: trailers`".into());
        }
        if !is("content-type", "application/grpc") {
            self.problems.push("request of another content-type".into());
        }
    }

    pub fn traces(&mut self, request: ExportTraceServiceRequest) {
        for rs in request.resource_spans {
            let n = rs.scope_spans.iter().map(|s| s.spans.len()).sum();
            self.resource(rs.resource.as_ref(), n);
            self.spans
                .extend(rs.scope_spans.into_iter().flat_map(|s| s.spans));
        }
    }

    pub fn logs(&mut self, request: ExportLogsServiceRequest) {
        for rl in request.resource_logs {
            let logs: Vec<_> = rl
                .scope_logs
                .into_iter()
                .flat_map(|s| s.log_records)
                .collect();
            self.resource(rl.resource.as_ref(), logs.len());
            for log in logs {
                let lost = string(log.body.as_ref())
                    .is_some_and(|b| b.starts_with("spans or events lost"));
                match (lost, get(&log.attributes, "count")) {
                    (true, Some(Value::IntValue(n))) => self.lost += n,
                    _ => self.logs.push(log),
                }
            }
        }
    }

    pub fn metrics(&mut self, request: ExportMetricsServiceRequest) {
        for rm in request.resource_metrics {
            let metrics: Vec<_> = rm
                .scope_metrics
                .into_iter()
                .flat_map(|s| s.metrics)
                .collect();
            let sender = self.resource(rm.resource.as_ref(), metrics.len());
            self.metrics.receive(&sender, &metrics);
        }
    }

    /// The name of the sender.
    fn resource(&mut self, resource: Option<&Resource>, records: usize) -> String {
        let attributes = resource.map_or(&[][..], |r| &r.attributes);
        let text = |key| get(attributes, key).map(|v| show(Some(v)));
        if records == 0 {
            self.problems.push("empty request".into());
        }
        let Some(mut name) = text("service.name") else {
            self.problems.push("no service.name".into());
            return String::new();
        };
        if let Some(instance) = text("service.instance.id") {
            let _ = write!(name, " instance {instance}");
        }
        *self.services.entry(name.clone()).or_default() += records;
        name
    }

    pub fn audit(&self) -> Report {
        let mut errors = self.problems.clone();
        errors.extend(self.metrics.audit());
        errors.extend(
            self.rejected
                .iter()
                .map(|r| format!("request rejected: {r}")),
        );

        if self.waiting > 0 {
            errors.push(format!(
                "requests given up by their sender: {}",
                self.waiting
            ));
        }

        let mut by_id: HashMap<&[u8], &Span> = HashMap::new();
        let mut children: HashMap<&[u8], usize> = HashMap::new();
        for s in &self.spans {
            if by_id.insert(&s.span_id, s).is_some() {
                errors.push(format!("span id used twice: {}", name(s)));
            }
            *children.entry(&s.parent_span_id).or_default() += 1;
        }
        // A parent may be among what was lost.
        let complete = self.lost == 0 && self.refused == 0 && self.waiting == 0;
        let now = SystemTime::now() + Duration::from_secs(60);
        let now = now.duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;

        for s in &self.spans {
            let mut wrong =
                |what: &str, detail: String| errors.push(format!("{what}: {} {detail}", name(s)));
            if !valid(&s.trace_id, 16) || !valid(&s.span_id, 8) {
                wrong(
                    "invalid id",
                    format!("{} {}", hex(&s.trace_id), hex(&s.span_id)),
                );
            }
            if s.flags & 1 == 0 {
                wrong("sent, but not sampled", String::new());
            }
            if s.name.is_empty() {
                wrong("no name", String::new());
            }
            if s.start_time_unix_nano == 0 || s.end_time_unix_nano > now {
                wrong(
                    "implausible time",
                    format!("{} to {}", s.start_time_unix_nano, s.end_time_unix_nano),
                );
            }
            if s.end_time_unix_nano < s.start_time_unix_nano {
                wrong("ends before it starts", String::new());
            }
            if s.kind == SpanKind::Unspecified as i32 || SpanKind::try_from(s.kind).is_err() {
                wrong("no valid kind", s.kind.to_string());
            }
            for e in &s.events {
                if e.time_unix_nano < s.start_time_unix_nano
                    || e.time_unix_nano > s.end_time_unix_nano
                {
                    wrong("event outside its span's time", format!("{:?}", e.name));
                }
                keys(&e.attributes, |k| {
                    wrong("attribute twice on an event", k.into())
                });
            }
            keys(&s.attributes, |k| {
                wrong("attribute twice on a span", k.into())
            });
            for l in &s.links {
                if !valid(&l.trace_id, 16) || !valid(&l.span_id, 8) {
                    wrong("invalid link", hex(&l.span_id));
                }
            }

            let remote = s.flags & REMOTE == REMOTE;
            let parent = by_id.get(&s.parent_span_id[..]);
            if s.parent_span_id.is_empty() {
                if remote {
                    wrong("remote parent, but no parent", String::new());
                }
            } else if !valid(&s.parent_span_id, 8) {
                wrong("invalid parent id", hex(&s.parent_span_id));
            } else if let Some(p) = parent {
                if p.trace_id != s.trace_id {
                    wrong("parent in another trace", name(p));
                }
                if p.start_time_unix_nano > s.start_time_unix_nano && !remote {
                    wrong("starts before its parent", name(p));
                }
            } else if !remote && complete {
                wrong("parent never received", hex(&s.parent_span_id));
            }
            if ancestors_loop(s, &by_id) {
                wrong("its own ancestor", String::new());
            }

            // What it says of itself.
            let parent_name = match parent {
                _ if s.parent_span_id.is_empty() => "none",
                _ if remote => "remote",
                Some(p) => &p.name,
                None => "missing",
            };
            let status = s.status.clone().unwrap_or_default();
            let status = if status.code == StatusCode::Error as i32 {
                status.message
            } else {
                "none".into()
            };
            let text = get(&s.attributes, "text").map_or(String::new(), |v| match v {
                Value::StringValue(v) => hex(v.as_bytes()),
                _ => "not a string".into(),
            });
            for (key, found, sure) in [
                ("audit.parent", parent_name.to_owned(), complete),
                (
                    "audit.children",
                    children
                        .get(&s.span_id[..])
                        .copied()
                        .unwrap_or(0)
                        .to_string(),
                    complete,
                ),
                ("audit.events", s.events.len().to_string(), true),
                ("audit.links", s.links.len().to_string(), true),
                (
                    "audit.dropped_attributes",
                    s.dropped_attributes_count.to_string(),
                    true,
                ),
                (
                    "audit.dropped_events",
                    s.dropped_events_count.to_string(),
                    true,
                ),
                (
                    "audit.dropped_links",
                    s.dropped_links_count.to_string(),
                    true,
                ),
                ("audit.status", status, true),
                ("audit.hex", text, true),
            ] {
                let Some(expected) = get(&s.attributes, key) else {
                    continue;
                };
                let expected = match expected {
                    Value::StringValue(v) => v.clone(),
                    other => show(Some(other)),
                };
                if sure && expected != found {
                    wrong(
                        &format!("{key} not met"),
                        format!("expected {expected:.80}, found {found:.80}"),
                    );
                }
            }
        }

        let mut declared = None;
        for l in &self.logs {
            let mut wrong = |what: &str| errors.push(format!("{what}: {}", show(body(l))));
            if l.time_unix_nano == 0 || l.time_unix_nano > now {
                wrong("log at an implausible time");
            }
            if !(1..=24).contains(&l.severity_number) {
                wrong("log without a severity");
            }
            if body(l).is_none() {
                wrong("log without a body");
            }
            keys(&l.attributes, |_| wrong("attribute twice on a log"));
            if l.trace_id.is_empty() != l.span_id.is_empty()
                || !l.trace_id.is_empty() && (!valid(&l.trace_id, 16) || !valid(&l.span_id, 8))
            {
                wrong("log with an invalid context");
            }
            if let Some(Value::StringValue(n)) = get(&l.attributes, "audit.records") {
                *declared.get_or_insert(0) += n.parse::<i64>().unwrap_or(0);
            }
        }
        let accounted = (self.spans.len() + self.logs.len() + self.refused) as i64 + self.lost;
        if let Some(declared) = declared.filter(|d| *d != accounted) {
            errors.push(format!("records unaccounted for: {declared} made, {accounted} received, refused or reported lost"));
        }

        let traces: HashSet<_> = self.spans.iter().map(|s| &s.trace_id).collect();
        let mut summary = String::new();
        for (service, n) in &self.services {
            let _ = writeln!(summary, "{service}: {n} records");
        }
        let _ = writeln!(
            summary,
            "{} requests, {} spans in {} traces, {} logs, {} reported lost, {} refused",
            self.requests,
            self.spans.len(),
            traces.len(),
            self.logs.len(),
            self.lost,
            self.refused
        );
        if let Some(declared) = declared {
            let _ = writeln!(summary, "{declared} records declared by the program");
        } else {
            let _ = writeln!(summary, "not checked: how many records the program made");
        }
        summary.push_str(&self.metrics.summary());
        Report { errors, summary }
    }

    pub fn show(&self) -> String {
        let mut out = String::new();
        let attributes = |out: &mut String, attributes: &[KeyValue]| {
            for kv in attributes {
                let value = show(kv.value.as_ref().and_then(|v| v.value.as_ref()));
                let _ = write!(out, " {}={value:.60}", kv.key);
            }
            out.push('\n');
        };
        for s in &self.spans {
            let ms = s.end_time_unix_nano.saturating_sub(s.start_time_unix_nano) as f64 / 1e6;
            let _ = write!(
                out,
                "{} {ms:.3} ms trace={} parent={}",
                name(s),
                hex(&s.trace_id),
                hex(&s.parent_span_id)
            );
            attributes(&mut out, &s.attributes);
            for e in &s.events {
                let _ = write!(out, "    {:?}", e.name);
                attributes(&mut out, &e.attributes);
            }
        }
        for l in &self.logs {
            let _ = write!(out, "log {} {}", l.severity_text, show(body(l)));
            attributes(&mut out, &l.attributes);
        }
        out.push_str(&self.metrics.show());
        out
    }
}

fn ancestors_loop(span: &Span, by_id: &HashMap<&[u8], &Span>) -> bool {
    // Two steps against one: they meet only on a loop.
    let up = |s: &Span| by_id.get(&s.parent_span_id[..]).copied();
    let (mut slow, mut fast) = (Some(span), up(span));
    while let (Some(s), Some(f)) = (slow, fast) {
        if s.span_id == f.span_id {
            return true;
        }
        (slow, fast) = (up(s), up(f).and_then(up));
    }
    false
}

fn valid(id: &[u8], len: usize) -> bool {
    id.len() == len && id.iter().any(|b| *b != 0)
}

pub fn keys(attributes: &[KeyValue], mut twice: impl FnMut(&str)) {
    let mut seen = HashSet::new();
    for kv in attributes {
        if !seen.insert(&kv.key) {
            twice(&kv.key);
        }
    }
}

fn get<'a>(attributes: &'a [KeyValue], key: &str) -> Option<&'a Value> {
    let kv = attributes.iter().find(|kv| kv.key == key)?;
    kv.value.as_ref()?.value.as_ref()
}

fn body(log: &LogRecord) -> Option<&Value> {
    log.body.as_ref()?.value.as_ref()
}

fn string(v: Option<&AnyValue>) -> Option<&str> {
    match v?.value.as_ref()? {
        Value::StringValue(s) => Some(s),
        _ => None,
    }
}

/// Text is escaped: it is the sender's.
pub fn show(v: Option<&Value>) -> String {
    match v {
        Some(Value::StringValue(v)) => format!("{v:?}"),
        Some(Value::BoolValue(v)) => v.to_string(),
        Some(Value::IntValue(v)) => v.to_string(),
        Some(Value::DoubleValue(v)) => v.to_string(),
        other => format!("{other:?}"),
    }
}

fn name(s: &Span) -> String {
    format!("{:?} {}", s.name, hex(&s.span_id))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The auditor is worth what it catches.
#[cfg(test)]
mod tests {
    use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, span::Event};

    use super::*;

    fn attribute(key: &str, value: &str) -> KeyValue {
        KeyValue {
            key: key.into(),
            value: Some(AnyValue {
                value: Some(Value::StringValue(value.into())),
            }),
            ..Default::default()
        }
    }

    fn span(id: u8, parent: u8) -> Span {
        Span {
            trace_id: vec![1; 16],
            span_id: vec![id; 8],
            parent_span_id: if parent == 0 { vec![] } else { vec![parent; 8] },
            name: "s".into(),
            kind: SpanKind::Internal as i32,
            start_time_unix_nano: 10,
            flags: 1,
            end_time_unix_nano: 20,
            ..Default::default()
        }
    }

    fn errors(spans: Vec<Span>) -> Vec<String> {
        let mut received = Received::default();
        received.traces(ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![attribute("service.name", "t")],
                    ..Default::default()
                }),
                scope_spans: vec![ScopeSpans {
                    spans,
                    ..Default::default()
                }],
                ..Default::default()
            }],
        });
        received.audit().errors
    }

    #[test]
    fn a_sound_trace_passes() {
        assert_eq!(errors(vec![span(2, 1), span(1, 0)]), [""; 0]);
    }

    #[test]
    fn each_fault_is_caught() {
        let faults: [(&str, fn(&mut Span)); 15] = [
            ("sent, but not sampled", |s| s.flags = 0),
            ("span id used twice", |s| s.span_id = vec![1; 8]),
            ("invalid id", |s| s.trace_id = vec![0; 16]),
            ("no name", |s| s.name.clear()),
            ("implausible time", |s| s.end_time_unix_nano = u64::MAX),
            ("ends before it starts", |s| s.end_time_unix_nano = 0),
            ("no valid kind", |s| s.kind = 0),
            ("event outside its span's time", |s| {
                s.events.push(Event::default())
            }),
            ("attribute twice on a span", |s| {
                s.attributes = vec![attribute("k", "a"), attribute("k", "b")]
            }),
            ("parent in another trace", |s| s.trace_id = vec![2; 16]),
            ("starts before its parent", |s| s.start_time_unix_nano = 5),
            ("parent never received", |s| s.parent_span_id = vec![9; 8]),
            ("its own ancestor", |s| s.parent_span_id = s.span_id.clone()),
            ("audit.parent not met", |s| {
                s.attributes.push(attribute("audit.parent", "none"))
            }),
            ("audit.hex not met", |s| {
                s.attributes = vec![attribute("text", "a"), attribute("audit.hex", "62")]
            }),
        ];
        for (expected, fault) in faults {
            let mut faulty = span(2, 1);
            fault(&mut faulty);
            let errors = errors(vec![span(1, 0), faulty]);
            assert!(
                errors.iter().any(|e| e.starts_with(expected)),
                "{expected}: {errors:?}"
            );
        }
    }
}
