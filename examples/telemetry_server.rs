//! A server with telemetry on: a span for each request, and how long each route
//! takes, exported over OTLP/gRPC to an OpenTelemetry collector, or to Jaeger or
//! Tempo, which only take the spans.
//!
//!     podman run --rm -p 16686:16686 -p 4317:4317 docker.io/jaegertracing/jaeger
//!     # or, to print what is sent: cargo run --example otlp_sink --features otlp
//!     cargo run --example telemetry_server --features otlp
//!     curl --http2-prior-knowledge http://localhost:8080/hello
//!     curl --http2-prior-knowledge http://localhost:8080/hello -d 'a body'
//!     curl --http2-prior-knowledge http://localhost:8080/slow        # 100 ms
//!     curl --http2-prior-knowledge http://localhost:8080/fail -v     # 500
//!     curl --http2-prior-knowledge http://localhost:8080/users/42
//!     curl --http2-prior-knowledge http://localhost:8080/hello \
//!         -H 'traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'
//!
//! The traces are at http://localhost:16686, under `telemetry-server`, one
//! operation per route: `/users/42` and `/users/43` are both `/users/{id}`.
//! The last request joins the caller's trace, `4bf92f35…`, rather than
//! starting one. A request no route has is answered by the router, and
//! traced by nothing. `OTLP_ENDPOINT` sends the spans elsewhere than 127.0.0.1:4317; it is
//! an address, not a name. With nothing listening there, each batch fails and
//! is dropped, and the server carries on.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use slopio::http::{HeaderMap, Method, StatusCode};
use slopio::runtime::time::Sleep;
use slopio::tracing::{self, Context, Instrument, Level, Span, SpanKind};
use slopio_h2::otlp::{OtlpCollector, OtlpService};
use slopio_h2::server::{Params, Router, Server, ServerSettings, ServerTransport, Stream};

slopio::define_buf_ring!(
    ServerRing,
    bgid = 1,
    buffer_size = 65536,
    ring_size = 128,
    pool_size = 512
);

// The exporter receives its responses into a ring of its own. One
// connection per worker, and small answers, so a small ring.
slopio::define_buf_ring!(OtlpRing, bgid = 2, buffer_size = 16384, ring_size = 16);

slopio::label! {
    enum Route {
        Hello = "/hello",
        Slow = "/slow",
        Fail = "/fail",
        User = "/users/{id}",
    }
}

slopio::label! {
    enum Answer {
        Ok = "200",
        Failed = "500",
        /// The client left first.
        None = "none",
    }
}

slopio::metrics! {
    static HTTP: HttpMetrics {
        /// It counts the requests too.
        duration: Histogram["http.route": Route, "http.response.status_code": Answer]
            = "http.server.request.duration",
        active: Gauge["http.route": Route] = "http.server.active_requests",
    }
}

fn main() {
    let endpoint: SocketAddr = match std::env::var("OTLP_ENDPOINT") {
        Ok(value) => value
            .parse()
            .expect("OTLP_ENDPOINT is an address and a port, such as 127.0.0.1:4317"),
        Err(_) => ([127, 0, 0, 1], 4317).into(),
    };
    let service = OtlpService {
        name: "telemetry-server".into(),
        version: Some(env!("CARGO_PKG_VERSION").into()),
        host_name: None,
    };
    println!("listening on http://localhost:8080, exporting to {endpoint}");

    // Built on each worker, which exports its own spans with its index as
    // `service.instance.id`.
    let collector = move || OtlpCollector::<OtlpRing>::new(endpoint, &service);

    if std::env::var_os("PER_CORE").is_some() {
        slopio::thread_per_core_traced::<(ServerRing, OtlpRing), _, _>(collector, |_| {
            Box::pin(serve())
        });
    } else {
        slopio::main_thread_traced::<(ServerRing, OtlpRing), _, _>(collector, serve());
    }
}

async fn serve() {
    let routes = Router::new()
        .route(Method::GET, "/hello", hello)
        .route(Method::POST, "/hello", hello)
        .route(Method::GET, "/slow", slow)
        .route(Method::GET, "/fail", fail)
        .route(Method::GET, "/users/{id}", user);

    let settings = ServerSettings::new(([0, 0, 0, 0], 8080), ServerTransport::Plain);
    // Outside any span: exported as a log, which Jaeger does not take.
    slopio::info!("serving on port {}", 8080);
    if let Err(e) = Server::new(settings).run::<ServerRing, _>(routes).await {
        eprintln!("server error: {e}");
    }
}

// ---- Routes ----------------------------------------------------------------
//
// Each runs in its request's span, which ends with it, the answer included.
// What a route records goes to the span it runs in, and the spans it opens
// hang under it.

async fn hello(stream: Stream, params: Params) {
    let request = Request::start(Route::Hello);
    let span = request_span(&stream, params);
    async {
        let received = read(&stream).await;
        let answer = format!("{received} bytes of body read\n");
        respond(request, stream, StatusCode::OK, &answer).await;
    }
    .instrument(span)
    .await;
}

async fn slow(stream: Stream, params: Params) {
    let request = Request::start(Route::Slow);
    let span = request_span(&stream, params);
    async {
        read(&stream).await;
        // Spans are timed by the runtime's clock, read once per turn of the
        // event loop: one that ends in the turn it began lasts 0 µs, as
        // `read body` does for a small body. This one spans a sleep.
        Sleep::during(Duration::from_millis(100))
            .instrument(Span::new("wait", Level::Info))
            .await;
        respond(request, stream, StatusCode::OK, "slept 100 ms\n").await;
    }
    .instrument(span)
    .await;
}

async fn fail(stream: Stream, params: Params) {
    let request = Request::start(Route::Fail);
    let span = request_span(&stream, params);
    async {
        read(&stream).await;
        slopio::error!("failing on purpose");
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        respond(request, stream, status, "failed on purpose\n").await;
    }
    .instrument(span)
    .await;
}

async fn user(stream: Stream, params: Params) {
    let request = Request::start(Route::User);
    let id = params.get(&stream, 0).unwrap_or("").to_owned();
    let span = request_span(&stream, params);
    // The id is the request's, not the route's: an attribute, never the name.
    span.attr_str("app.user.id", &id);
    async {
        read(&stream).await;
        respond(request, stream, StatusCode::OK, &format!("user {id}\n")).await;
    }
    .instrument(span)
    .await;
}

// ---- Telemetry -------------------------------------------------------------

/// Counts a request from its start to its drop, which comes to those whose
/// client left too.
struct Request {
    route: Route,
    started: Instant,
    answer: Answer,
}

impl Request {
    fn start(route: Route) -> Self {
        HTTP.active.add(1, route);
        Self {
            route,
            started: Instant::now(),
            answer: Answer::None,
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        HTTP.active.add(-1, self.route);
        HTTP.duration
            .record(self.started.elapsed(), self.route, self.answer);
    }
}

/// OpenTelemetry's HTTP server span, a child of the caller's span when the
/// request carries a W3C `traceparent`. Named after the route that matched,
/// `/users/{id}` rather than `/users/42`, so a backend groups requests by
/// route: the conventions would have `GET /users/{id}`, but a span's name is
/// a `&'static str`, so the method is an attribute only.
fn request_span(stream: &Stream, params: Params) -> Span {
    let field = |name: &str| stream.fields().get(name).and_then(|v| v.to_str().ok());
    let caller: Option<Context> = field("traceparent").and_then(|value| value.parse().ok());
    let span = match caller {
        Some(caller) => Span::under(caller, params.route(), Level::Info),
        None => Span::root(params.route(), Level::Info),
    };

    span.set_kind(SpanKind::Server);
    let method = stream.method().map_or("_OTHER", Method::as_str);
    span.attr_str("http.request.method", method);
    span.attr("http.route", params.route());
    span.attr_str("url.path", stream.path().unwrap_or(""));
    span.attr("network.protocol.version", "2");
    if let Some(agent) = field("user-agent") {
        span.attr_str("user_agent.original", agent);
    }
    if let Some(peer) = stream.peer_addr() {
        span.attr_str("client.address", &peer.ip().to_string());
    }
    span
}

/// The body, read under a span of its own.
async fn read(stream: &Stream) -> usize {
    let received = read_body(stream)
        .instrument(Span::new("read body", Level::Info))
        .await;
    tracing::attr("http.request.body.size", received as i64);
    received
}

async fn respond(mut request: Request, stream: Stream, status: StatusCode, body: &str) {
    tracing::attr("http.response.status_code", i64::from(status.as_u16()));
    // A server span fails on a 5xx only: a 4xx is the client's error.
    request.answer = Answer::Ok;
    if status.is_server_error() {
        tracing::set_error(format_args!("answered {status}"));
        request.answer = Answer::Failed;
    }
    stream.write_headers(status, &HeaderMap::new());
    stream.write_data_final(body.as_bytes()).await;
}

/// Counted as it comes, never held whole.
async fn read_body(stream: &Stream) -> usize {
    let mut total = 0;
    while stream.readable().await {
        let taken = stream.peek(|bytes| bytes.len());
        stream.consume(taken);
        total += taken;
    }
    total
}
