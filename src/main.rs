use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use customscanner::scanner::{
    ScanManager, ScanRequest, ScanStatus, format_results_csv, format_results_txt,
};
use customscanner::storage::{DEFAULT_DATA_DIR, Storage};
use customscanner::web::build_router;

#[derive(Parser, Debug)]
#[command(
    name = "customscanner",
    version,
    about = "Batch Cloudflare trace scanner with custom IPv4/IPv6 ranges, custom ports, custom UA, persistent config, interruption recovery, and embedded Web UI"
)]
struct Cli {
    /// Address to bind the embedded Web UI server when no subcommand is given
    #[arg(long, env = "CUSTOMSCANNER_LISTEN", default_value = "127.0.0.1:8080")]
    listen: SocketAddr,

    /// Directory for persisted config and scan recovery checkpoints
    #[arg(
        long,
        global = true,
        env = "CUSTOMSCANNER_DATA_DIR",
        default_value = DEFAULT_DATA_DIR
    )]
    data_dir: PathBuf,

    /// Custom config JSON file path (defaults to <data-dir>/config.json)
    #[arg(long, global = true, env = "CUSTOMSCANNER_CONFIG")]
    config: Option<PathBuf>,

    /// Automatically resume interrupted scans on server startup
    #[arg(long, env = "CUSTOMSCANNER_AUTO_RESUME", default_value_t = false)]
    auto_resume: bool,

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

        /// Automatically resume interrupted scans on startup
        #[arg(long, env = "CUSTOMSCANNER_AUTO_RESUME", default_value_t = false)]
        auto_resume: bool,
    },
    /// Execute or resume a headless batch scan directly from the CLI
    Scan {
        /// Resume an interrupted or cancelled scan by ID
        #[arg(long)]
        resume: Option<String>,

        /// Target HTTPS URL (must start with https://; defaults to persisted config)
        #[arg(long = "url")]
        target_url: Option<String>,

        /// IPv4/IPv6 addresses, CIDRs, or ranges (defaults to persisted config)
        #[arg(long)]
        ips: Option<String>,

        /// Comma-separated ports or port ranges (defaults to persisted config)
        #[arg(long)]
        ports: Option<String>,

        /// Concurrent worker count (1..=5000; defaults to persisted config)
        #[arg(short = 'c', long)]
        concurrency: Option<usize>,

        /// Per-request timeout in milliseconds (defaults to persisted config)
        #[arg(short = 't', long)]
        timeout_ms: Option<u64>,

        /// Custom User-Agent header (defaults to persisted config)
        #[arg(long = "ua")]
        user_agent: Option<String>,

        /// Skip TLS certificate validation
        #[arg(long)]
        insecure_tls: Option<bool>,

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
    let storage = Storage::new(cli.data_dir, cli.config).map_err(std::io::Error::other)?;
    let manager = ScanManager::with_storage(storage).map_err(std::io::Error::other)?;

    match cli.command {
        None => run_server(manager, cli.listen, cli.auto_resume).await?,
        Some(Commands::Serve {
            listen,
            auto_resume,
        }) => run_server(manager, listen, auto_resume).await?,
        Some(Commands::Scan {
            resume,
            target_url,
            ips,
            ports,
            concurrency,
            timeout_ms,
            user_agent,
            insecure_tls,
            format,
        }) => {
            if let Some(scan_id) = resume {
                run_cli_resume(manager, &scan_id, format).await?;
            } else {
                let cfg = manager.config().await;
                let req = ScanRequest {
                    target_url: target_url.unwrap_or(cfg.target_url),
                    ip_ranges: ips.unwrap_or(cfg.ip_ranges),
                    ports: ports.unwrap_or(cfg.ports),
                    concurrency: concurrency.unwrap_or(cfg.concurrency),
                    timeout_ms: timeout_ms.unwrap_or(cfg.timeout_ms),
                    user_agent: user_agent.unwrap_or(cfg.user_agent),
                    insecure_tls: insecure_tls.unwrap_or(cfg.insecure_tls),
                    record_failures: false,
                };
                run_cli_scan(manager, req, format).await?;
            }
        }
    }

    Ok(())
}

async fn run_server(
    manager: ScanManager,
    listen: SocketAddr,
    auto_resume: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some((cfg_path, data_dir)) = manager.storage_paths() {
        tracing::info!("Config file: {cfg_path}");
        tracing::info!("Checkpoint storage: {data_dir}");
    }

    let persisted = manager.list_progress().await;
    let interrupted_count = persisted
        .iter()
        .filter(|p| p.status == ScanStatus::Interrupted)
        .count();
    if interrupted_count > 0 {
        if auto_resume {
            let resumed = manager.auto_resume_interrupted().await;
            tracing::info!(
                "Auto-resumed {} interrupted scan(s): {:?}",
                resumed.len(),
                resumed
            );
        } else {
            tracing::info!(
                "Recovered {interrupted_count} interrupted scan(s) from disk (resume via Web UI or POST /api/scans/{{id}}/resume)"
            );
        }
    }

    let app = build_router(manager.clone());
    let listener = TcpListener::bind(listen).await?;
    let bound = listener.local_addr()?;

    tracing::info!("CustomScanner Web UI listening on http://{bound}");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    tracing::info!("Shutting down and checkpointing active scans...");
    manager.shutdown_and_checkpoint().await;
    Ok(())
}

async fn run_cli_scan(
    manager: ScanManager,
    req: ScanRequest,
    format: OutputFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    let job = manager
        .start_scan(req)
        .await
        .map_err(std::io::Error::other)?;
    eprintln!(
        "Scan #{} started ({} targets). Press Ctrl+C to interrupt and save checkpoint.",
        job.id, job.total
    );
    wait_and_output_cli(job, format).await
}

async fn run_cli_resume(
    manager: ScanManager,
    scan_id: &str,
    format: OutputFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    let job = manager
        .resume_scan(scan_id)
        .await
        .map_err(std::io::Error::other)?;
    let p = job.progress().await;
    eprintln!(
        "Resuming scan #{} from {}/{} ({} hits already saved).",
        job.id, p.completed, p.total, p.succeeded
    );
    wait_and_output_cli(job, format).await
}

async fn wait_and_output_cli(
    job: std::sync::Arc<customscanner::scanner::ScanJob>,
    format: OutputFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    let interrupt_job = job.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        interrupt_job.interrupt();
    });

    loop {
        let p = job.progress().await;
        eprint!(
            "\rProgress: {}/{} ({:.1}%) | hits={} | failed={} | {:.1} req/s   ",
            p.completed, p.total, p.percent, p.succeeded, p.failed, p.rate_per_sec
        );
        if p.status != ScanStatus::Running {
            eprintln!();
            if p.resumable {
                eprintln!(
                    "Checkpoint saved ({}/{}). Resume with: customscanner scan --resume {}",
                    p.completed, p.total, p.id
                );
            }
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
