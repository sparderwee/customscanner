use std::net::SocketAddr;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use customscanner::ip_range::{DEFAULT_IP_RANGES, DEFAULT_PORTS};
use customscanner::probe::{DEFAULT_USER_AGENT, TARGET_URL};
use customscanner::scanner::{
    DEFAULT_CONCURRENCY, DEFAULT_MAX_TARGETS, DEFAULT_TIMEOUT_MS, ScanManager, ScanRequest,
    ScanStatus, format_results_csv, format_results_txt,
};
use customscanner::web::build_router;

#[derive(Parser, Debug)]
#[command(
    name = "customscanner",
    version,
    about = "Batch Cloudflare trace scanner with custom IPv4/IPv6 ranges, custom ports, custom UA, and embedded Web UI"
)]
struct Cli {
    /// Address to bind the embedded Web UI server when no subcommand is given
    #[arg(long, env = "CUSTOMSCANNER_LISTEN", default_value = "127.0.0.1:8080")]
    listen: SocketAddr,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the embedded Web UI and HTTP/SSE API server
    Serve {
        /// Address to bind (e.g. 127.0.0.1:8080 or 0.0.0.0:8080)
        #[arg(long, env = "CUSTOMSCANNER_LISTEN", default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
    },
    /// Execute a headless batch scan directly from the CLI
    Scan {
        /// IPv4/IPv6 addresses, CIDRs, or ranges (e.g. 103.117.100.0/24–103.117.103.0/24)
        #[arg(long, default_value = DEFAULT_IP_RANGES)]
        ips: String,

        /// Comma-separated ports or port ranges (e.g. 443,8443,8080-8085)
        #[arg(long, default_value = DEFAULT_PORTS)]
        ports: String,

        /// Concurrent worker count (1..=5000)
        #[arg(short = 'c', long, default_value_t = DEFAULT_CONCURRENCY)]
        concurrency: usize,

        /// Per-request timeout in milliseconds
        #[arg(short = 't', long, default_value_t = DEFAULT_TIMEOUT_MS)]
        timeout_ms: u64,

        /// Custom User-Agent header
        #[arg(long = "ua", default_value = DEFAULT_USER_AGENT)]
        user_agent: String,

        /// Skip TLS certificate validation
        #[arg(long, default_value_t = false)]
        insecure_tls: bool,

        /// Maximum target (ip, port) pairs permitted
        #[arg(long, default_value_t = DEFAULT_MAX_TARGETS)]
        max_targets: u64,

        /// Output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum OutputFormat {
    Json,
    Ndjson,
    Csv,
    Txt,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("customscanner=info,warn")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();

    match cli.command {
        None => run_server(cli.listen).await?,
        Some(Commands::Serve { listen }) => run_server(listen).await?,
        Some(Commands::Scan {
            ips,
            ports,
            concurrency,
            timeout_ms,
            user_agent,
            insecure_tls,
            max_targets,
            format,
        }) => {
            run_cli_scan(
                ScanRequest {
                    ip_ranges: ips,
                    ports,
                    concurrency,
                    timeout_ms,
                    user_agent,
                    insecure_tls,
                    max_targets,
                    record_failures: false,
                },
                format,
            )
            .await?;
        }
    }

    Ok(())
}

async fn run_server(listen: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
    let manager = ScanManager::new();
    let app = build_router(manager);
    let listener = TcpListener::bind(listen).await?;
    let bound = listener.local_addr()?;

    tracing::info!("CustomScanner Web UI listening on http://{bound}");
    tracing::info!("Fixed target endpoint: {TARGET_URL}");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn run_cli_scan(
    req: ScanRequest,
    format: OutputFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    let manager = ScanManager::new();
    let job = manager
        .start_scan(req)
        .await
        .map_err(std::io::Error::other)?;
    let cancel_job = job.clone();

    tokio::spawn(async move {
        shutdown_signal().await;
        cancel_job.cancel();
    });

    loop {
        let p = job.progress().await;
        eprint!(
            "\rProgress: {}/{} ({:.1}%) | hits={} | failed={} | {:.1} req/s   ",
            p.completed, p.total, p.percent, p.succeeded, p.failed, p.rate_per_sec
        );
        if p.status != ScanStatus::Running {
            eprintln!();
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let results = job.results().await;
    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&results)?);
        }
        OutputFormat::Ndjson => {
            for r in &results {
                println!("{}", serde_json::to_string(r)?);
            }
        }
        OutputFormat::Csv => {
            print!("{}", format_results_csv(&results));
        }
        OutputFormat::Txt => {
            print!("{}", format_results_txt(&results));
        }
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
