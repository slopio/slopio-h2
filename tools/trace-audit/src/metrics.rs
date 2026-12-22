//! What must hold of metrics, from one export to the next.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use opentelemetry_proto::tonic::common::v1::KeyValue;
use opentelemetry_proto::tonic::metrics::v1::{
    AggregationTemporality, ExponentialHistogramDataPoint, Metric, NumberDataPoint, metric::Data,
    number_data_point::Value,
};

use crate::audit::{keys, show};

/// The metric a program states totals in: `audit.total{metric="m"}` is what the
/// last values of `m` add up to, for this sender. Of a histogram, its counts.
const TOTAL: &str = "audit.total";

/// Sender, metric, labels.
type Series = (String, String, String);

#[derive(Default)]
pub struct Metrics {
    problems: Vec<String>,
    last: BTreeMap<Series, Point>,
    received: usize,
}

struct Point {
    start: u64,
    time: u64,
    value: i64,
    /// Never goes down.
    monotonic: bool,
    /// By number, of a histogram.
    buckets: BTreeMap<i32, u64>,
}

impl Metrics {
    pub fn receive(&mut self, sender: &str, metrics: &[Metric]) {
        let mut names = BTreeSet::new();
        for m in metrics {
            if m.name.is_empty() {
                self.wrong("metric without a name", "");
            }
            if !names.insert(&m.name) {
                self.wrong("metric twice in a request", &m.name);
            }
            let cumulative = AggregationTemporality::Cumulative as i32;
            let mut seen = BTreeSet::new();
            let mut points = Vec::new();
            match &m.data {
                Some(Data::Gauge(g)) => {
                    points.extend(g.data_points.iter().map(|p| self.number(m, p, false)));
                }
                Some(Data::Sum(s)) => {
                    if s.aggregation_temporality != cumulative {
                        self.wrong("sum that is not cumulative", &m.name);
                    }
                    let monotonic = s.is_monotonic;
                    points.extend(s.data_points.iter().map(|p| self.number(m, p, monotonic)));
                }
                Some(Data::ExponentialHistogram(h)) => {
                    if h.aggregation_temporality != cumulative {
                        self.wrong("histogram that is not cumulative", &m.name);
                    }
                    points.extend(h.data_points.iter().map(|p| self.histogram(m, p)));
                }
                _ => self.wrong("metric of no known kind", &m.name),
            }
            if points.is_empty() {
                self.wrong("metric without a point", &m.name);
            }
            for (labels, point) in points {
                if !seen.insert(labels.clone()) {
                    self.wrong("series twice in a request", &format!("{}{labels}", m.name));
                }
                self.follows((sender.to_owned(), m.name.clone(), labels), point);
            }
        }
    }

    fn wrong(&mut self, what: &str, detail: &str) {
        self.problems.push(format!("{what}: {detail}"));
    }

    fn labels(&mut self, m: &Metric, attributes: &[KeyValue]) -> String {
        keys(attributes, |k| {
            self.problems
                .push(format!("label twice on a point: {} {k}", m.name));
        });
        let mut labels: Vec<_> = attributes
            .iter()
            .map(|kv| {
                let value = kv.value.as_ref().and_then(|v| v.value.as_ref());
                format!("{}={}", kv.key, show(value))
            })
            .collect();
        labels.sort();
        format!("{{{}}}", labels.join(","))
    }

    fn number(&mut self, m: &Metric, p: &NumberDataPoint, monotonic: bool) -> (String, Point) {
        let labels = self.labels(m, &p.attributes);
        let value = match p.value {
            Some(Value::AsInt(n)) => n,
            Some(Value::AsDouble(n)) => n as i64,
            None => {
                self.wrong("point without a value", &format!("{}{labels}", m.name));
                0
            }
        };
        let point = Point {
            start: p.start_time_unix_nano,
            time: p.time_unix_nano,
            value,
            monotonic,
            buckets: BTreeMap::new(),
        };
        (labels, point)
    }

    fn histogram(&mut self, m: &Metric, p: &ExponentialHistogramDataPoint) -> (String, Point) {
        let labels = self.labels(m, &p.attributes);
        let name = format!("{}{labels}", m.name);
        let positive = p.positive.clone().unwrap_or_default();
        let buckets: BTreeMap<_, _> = (positive.offset..).zip(positive.bucket_counts).collect();
        let counted = buckets.values().sum::<u64>() + p.zero_count;
        if counted != p.count {
            let detail = format!("{name} {counted}, for a count of {}", p.count);
            self.wrong("buckets do not add up", &detail);
        }
        // Between what the buckets allow at least and at most. A microsecond
        // each for what is too short for the first.
        let start = |i: i32| (f64::from(i) * f64::from(-p.scale).exp2()).exp2();
        let total = |end: i32| -> f64 {
            let each = buckets.iter().map(|(i, n)| start(i + end) * *n as f64);
            each.sum()
        };
        let sum = p.sum.unwrap_or(f64::NAN);
        let slack = p.count as f64 * 1e-6;
        if !(total(0) - slack..=total(1) + slack).contains(&sum) {
            let detail = format!("{name} {sum}, from {} to {}", total(0), total(1));
            self.wrong("sum not in its buckets", &detail);
        }
        let point = Point {
            start: p.start_time_unix_nano,
            time: p.time_unix_nano,
            value: p.count as i64,
            monotonic: true,
            buckets,
        };
        (labels, point)
    }

    /// `point` comes after the last of its series.
    fn follows(&mut self, series: Series, point: Point) {
        self.received += 1;
        let name = format!("{} {}{}", series.0, series.1, series.2);
        let now = SystemTime::now() + Duration::from_secs(60);
        let now = now.duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
        if point.start == 0 || point.start > point.time || point.time > now {
            let detail = format!("{name} {} to {}", point.start, point.time);
            self.wrong("point at an implausible time", &detail);
        }
        if let Some(last) = self.last.get(&series) {
            let fewer = |(i, n): (&i32, &u64)| point.buckets.get(i).unwrap_or(&0) < n;
            let down = point.value < last.value || last.buckets.iter().any(fewer);
            let detail = format!("{name} {} then {}", last.value, point.value);
            let (restarted, earlier) = (point.start != last.start, point.time <= last.time);
            if point.monotonic && down {
                self.wrong("goes down", &detail);
            }
            if restarted {
                self.wrong("starts again", &name);
            }
            if earlier {
                self.wrong("no later than the one before", &name);
            }
        }
        self.last.insert(series, point);
    }

    pub fn audit(&self) -> Vec<String> {
        let mut errors = self.problems.clone();
        let mut sums: BTreeMap<(&str, String), i64> = BTreeMap::new();
        for ((sender, metric, _), point) in &self.last {
            let label = format!("{{metric={metric:?}}}");
            *sums.entry((sender, label)).or_default() += point.value;
        }
        for ((sender, metric, label), stated) in &self.last {
            if metric != TOTAL {
                continue;
            }
            let found = sums.get(&(sender, label.clone()));
            if found != Some(&stated.value) {
                errors.push(format!(
                    "audit.total not met: {sender} {label} {} stated, {found:?} found",
                    stated.value
                ));
            }
        }
        errors
    }

    pub fn summary(&self) -> String {
        if self.last.is_empty() {
            return String::new();
        }
        let totals = self.last.keys().filter(|(_, m, _)| m == TOTAL).count();
        format!(
            "{} metric points in {} series, {totals} totals stated by the program\n",
            self.received,
            self.last.len()
        )
    }

    pub fn show(&self) -> String {
        let mut out = String::new();
        for ((sender, metric, labels), p) in &self.last {
            let _ = writeln!(out, "{sender} {metric}{labels} {}", p.value);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use opentelemetry_proto::tonic::common::v1::{AnyValue, any_value};
    use opentelemetry_proto::tonic::metrics::v1::{
        ExponentialHistogram, Gauge, Sum, exponential_histogram_data_point::Buckets,
    };

    use super::*;

    fn sum(value: i64, time: u64) -> Metric {
        Metric {
            name: "m".into(),
            data: Some(Data::Sum(Sum {
                data_points: vec![NumberDataPoint {
                    start_time_unix_nano: 1,
                    time_unix_nano: time,
                    value: Some(Value::AsInt(value)),
                    ..Default::default()
                }],
                aggregation_temporality: AggregationTemporality::Cumulative as i32,
                is_monotonic: true,
            })),
            ..Default::default()
        }
    }

    /// Two of 13 ms, one of 18.
    fn histogram() -> ExponentialHistogramDataPoint {
        ExponentialHistogramDataPoint {
            start_time_unix_nano: 1,
            time_unix_nano: 2,
            count: 3,
            sum: Some(0.044),
            scale: 2,
            positive: Some(Buckets {
                offset: -26,
                bucket_counts: vec![2, 0, 1],
            }),
            ..Default::default()
        }
    }

    fn total(value: i64) -> Metric {
        let Some(Data::Sum(sum)) = sum(value, 3).data else {
            unreachable!()
        };
        let mut data_points = sum.data_points;
        data_points[0].attributes = vec![KeyValue {
            key: "metric".into(),
            value: Some(AnyValue {
                value: Some(any_value::Value::StringValue("m".into())),
            }),
            ..Default::default()
        }];
        Metric {
            name: TOTAL.into(),
            data: Some(Data::Gauge(Gauge { data_points })),
            ..Default::default()
        }
    }

    fn errors(requests: &[&[Metric]]) -> Vec<String> {
        let mut metrics = Metrics::default();
        requests.iter().for_each(|r| metrics.receive("s", r));
        metrics.audit()
    }

    fn assert_caught(expected: &str, errors: Vec<String>) {
        assert!(
            errors.iter().any(|e| e.starts_with(expected)),
            "{expected}: {errors:?}"
        );
    }

    #[test]
    fn sound_metrics_pass() {
        let requests: [&[Metric]; 2] = [&[sum(1, 2)], &[sum(4, 3), total(4)]];
        assert_eq!(errors(&requests), [""; 0]);
    }

    #[test]
    fn each_fault_of_a_sequence_is_caught() {
        assert_caught("goes down", errors(&[&[sum(2, 2)], &[sum(1, 3)]]));
        assert_caught("no later than", errors(&[&[sum(2, 2)], &[sum(2, 2)]]));
        assert_caught("metric twice", errors(&[&[sum(2, 2), sum(2, 3)]]));
        assert_caught("audit.total not met", errors(&[&[sum(2, 2), total(3)]]));
        assert_caught("audit.total not met", errors(&[&[total(3)]]));
    }

    #[test]
    fn each_fault_of_a_histogram_is_caught() {
        let faults: [(&str, fn(&mut ExponentialHistogramDataPoint)); 5] = [
            ("", |_| {}),
            ("buckets do not add up", |p| p.count = 4),
            ("sum not in its buckets", |p| p.sum = Some(44.0)),
            ("sum not in its buckets", |p| p.scale = 1),
            ("point at an implausible time", |p| p.time_unix_nano = 0),
        ];
        for (expected, fault) in faults {
            let mut point = histogram();
            fault(&mut point);
            let errors = errors(&[&[Metric {
                name: "h".into(),
                data: Some(Data::ExponentialHistogram(ExponentialHistogram {
                    data_points: vec![point],
                    aggregation_temporality: AggregationTemporality::Cumulative as i32,
                })),
                ..Default::default()
            }]]);
            if expected.is_empty() {
                assert_eq!(errors, [""; 0]);
            } else {
                assert_caught(expected, errors);
            }
        }
    }
}
