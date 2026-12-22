//! Receives OTLP/gRPC and checks that what arrived holds together.
//!
//! It shares no code with slopio or slopio-h2: gRPC is `tonic`'s and the
//! messages are OpenTelemetry's own, so a mistake our two ends agree on shows.
//!
//!     trace-audit [options] [-- command args...]
//!
//! With a command, runs it with `OTLP_ENDPOINT` set and reports once it exits;
//! without one, reports on Ctrl-C. Exits with 1 if anything is wrong.
//!
//!     --listen ADDR    default 127.0.0.1:4317, port 0 for any
//!     --show           print every span and log, and the last of each metric
//!     --delay MS       answer each request that late
//!     --refuse N       refuse the first N requests
//!     --traces-only    have no logs nor metrics service, as Jaeger

mod audit;
mod metrics;

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use opentelemetry_proto::tonic::collector::{
    logs::v1::{
        ExportLogsServiceRequest, ExportLogsServiceResponse,
        logs_service_server::{LogsService, LogsServiceServer},
    },
    metrics::v1::{
        ExportMetricsServiceRequest, ExportMetricsServiceResponse,
        metrics_service_server::{MetricsService, MetricsServiceServer},
    },
    trace::v1::{
        ExportTraceServiceRequest, ExportTraceServiceResponse,
        trace_service_server::{TraceService, TraceServiceServer},
    },
};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status, codegen::http, transport::Server};
use tower::util::{MapRequestLayer, MapResponseLayer};

use audit::Received;

/// Marks the refusals asked for, which are not the sender's fault.
const ON_PURPOSE: &str = "trace-audit, on purpose";

#[derive(Default)]
struct Options {
    listen: Option<SocketAddr>,
    show: bool,
    delay: Duration,
    refuse: u32,
    traces_only: bool,
    command: Vec<String>,
}

fn options() -> Result<Options, String> {
    fn number(value: Option<String>) -> Result<u32, String> {
        value
            .and_then(|v| v.parse().ok())
            .ok_or("a number is missing".into())
    }
    let mut o = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                let addr = args.next().and_then(|v| v.parse().ok());
                o.listen = Some(addr.ok_or("--listen takes an address and a port")?);
            }
            "--show" => o.show = true,
            "--delay" => o.delay = Duration::from_millis(number(args.next())?.into()),
            "--refuse" => o.refuse = number(args.next())?,
            "--traces-only" => o.traces_only = true,
            "--" => o.command = args.by_ref().collect(),
            _ => return Err(format!("unknown option {arg}")),
        }
    }
    Ok(o)
}

#[derive(Clone)]
struct Sink {
    received: Arc<Mutex<Received>>,
    options: Arc<Options>,
}

impl Sink {
    /// `records` are counted as refused, not as missing, when they are.
    async fn admit(&self, records: usize) -> Result<(), Status> {
        self.received.lock().unwrap().waiting += 1;
        // Goes no further if the sender gives up.
        tokio::time::sleep(self.options.delay).await;
        let mut r = self.received.lock().unwrap();
        r.waiting -= 1;
        r.requests += 1;
        if r.requests <= self.options.refuse {
            r.refused += records;
            return Err(Status::unavailable(ON_PURPOSE));
        }
        Ok(())
    }
}

#[tonic::async_trait]
impl TraceService for Sink {
    async fn export(
        &self,
        request: Request<ExportTraceServiceRequest>,
    ) -> Result<Response<ExportTraceServiceResponse>, Status> {
        let request = request.into_inner();
        let scopes = request.resource_spans.iter().flat_map(|r| &r.scope_spans);
        self.admit(scopes.map(|s| s.spans.len()).sum()).await?;
        self.received.lock().unwrap().traces(request);
        Ok(Response::new(Default::default()))
    }
}

#[tonic::async_trait]
impl LogsService for Sink {
    async fn export(
        &self,
        request: Request<ExportLogsServiceRequest>,
    ) -> Result<Response<ExportLogsServiceResponse>, Status> {
        let request = request.into_inner();
        let scopes = request.resource_logs.iter().flat_map(|r| &r.scope_logs);
        let records = scopes.map(|s| s.log_records.len()).sum();
        if self.options.traces_only {
            self.received.lock().unwrap().refused += records;
            return Err(Status::unimplemented(ON_PURPOSE));
        }
        self.admit(records).await?;
        self.received.lock().unwrap().logs(request);
        Ok(Response::new(Default::default()))
    }
}

#[tonic::async_trait]
impl MetricsService for Sink {
    async fn export(
        &self,
        request: Request<ExportMetricsServiceRequest>,
    ) -> Result<Response<ExportMetricsServiceResponse>, Status> {
        if self.options.traces_only {
            return Err(Status::unimplemented(ON_PURPOSE));
        }
        // Refused, they lose nothing: the next ones say as much, and more.
        self.admit(0).await?;
        self.received.lock().unwrap().metrics(request.into_inner());
        Ok(Response::new(Default::default()))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let options = match options() {
        Ok(options) => Arc::new(options),
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let listen = options.listen.unwrap_or(([127, 0, 0, 1], 4317).into());
    let listener = TcpListener::bind(listen).await.expect("cannot listen");
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Received::default()));
    let sink = Sink {
        received: received.clone(),
        options: options.clone(),
    };

    let requests = received.clone();
    let responses = received.clone();
    let server = Server::builder()
        .layer(MapRequestLayer::new(move |request: http::Request<_>| {
            requests.lock().unwrap().headers(request.headers());
            request
        }))
        // Where a message tonic itself cannot decode, or finds too long, shows.
        .layer(MapResponseLayer::new(move |response: http::Response<_>| {
            if let Some(status) = Status::from_header_map(response.headers())
                && status.code() != tonic::Code::Ok
                && status.message() != ON_PURPOSE
            {
                responses.lock().unwrap().rejected.push(status.to_string());
            }
            response
        }))
        .add_service(TraceServiceServer::new(sink.clone()))
        .add_service(LogsServiceServer::new(sink.clone()))
        .add_service(MetricsServiceServer::new(sink))
        .serve_with_incoming(TcpListenerStream::new(listener));
    tokio::spawn(async { server.await.expect("server failed") });

    let mut ok = true;
    if let Some((program, args)) = options.command.split_first() {
        let status = tokio::process::Command::new(program)
            .args(args)
            .env("OTLP_ENDPOINT", addr.to_string())
            .status()
            .await
            .expect("cannot run the command");
        if !status.success() {
            println!("ERROR the command ended with {status}");
            ok = false;
        }
        // For a request whose sender is gone but which is still held here.
        tokio::time::sleep(options.delay + Duration::from_millis(100)).await;
    } else {
        println!("listening on {addr}, Ctrl-C for the report");
        tokio::signal::ctrl_c().await.unwrap();
    }

    let received = received.lock().unwrap();
    if options.show {
        print!("{}", received.show());
    }
    let report = received.audit();
    print!("{report}");
    if ok && report.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
