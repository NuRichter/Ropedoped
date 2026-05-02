use anyhow::Result;
use clap::Parser;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

mod analyze;
mod capture;
mod gadget;
mod stream;

use capture::CaptureConfig;
use gadget::GadgetEngine;
use stream::TcpReassembler;

#[derive(Parser, Debug)]
#[command(
    name = "ropedoped",
    about = "ROP chain detection engine over live network traffic",
    long_about = None,
    version
)]
struct Cli {
    #[arg(short, long, default_value = "eth0")]
    interface: String,

    #[arg(short, long, default_value = "ropedoped.db")]
    database: String,

    #[arg(short, long, default_value_t = 65536)]
    snaplen: i32,

    #[arg(short, long, default_value = "tcp")]
    bpf_filter: String,

    #[arg(long, default_value_t = 4)]
    workers: usize,

    #[arg(long, default_value_t = false)]
    verbose: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand, Debug)]
enum Command {
    Watch {
        #[arg(short, long)]
        alert_threshold: Option<f64>,
    },
    Replay {
        pcap: String,
    },
    GadgetScan {
        binary: String,
        #[arg(long, default_value = "x86_64")]
        arch: String,
    },
    Stats,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let filter = if cli.verbose {
        EnvFilter::new("ropedoped=debug,warn")
    } else {
        EnvFilter::new("ropedoped=info,warn")
    };

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();

    info!("RopeDoped v{} — network ROP chain detector", env!("CARGO_PKG_VERSION"));

    #[cfg(not(target_os = "linux"))]
    {
        anyhow::bail!("RopeDoped only runs on Arch Linux or Kali Linux. Boot correctly.");
    }

    check_privileges()?;

    let engine = GadgetEngine::new(&cli.database).await?;
    info!("gadget engine initialized, db: {}", cli.database);

    match cli.command.unwrap_or(Command::Watch { alert_threshold: None }) {
        Command::Watch { alert_threshold } => {
            run_watch(cli.interface, cli.snaplen, cli.bpf_filter, cli.workers, engine, alert_threshold).await?;
        }
        Command::Replay { pcap } => {
            run_replay(&pcap, engine).await?;
        }
        Command::GadgetScan { binary, arch } => {
            gadget_scan(&binary, &arch, &engine).await?;
        }
        Command::Stats => {
            engine.print_stats().await;
        }
    }

    Ok(())
}

async fn run_watch(
    iface: String,
    snaplen: i32,
    bpf_filter: String,
    workers: usize,
    engine: GadgetEngine,
    alert_threshold: Option<f64>,
) -> Result<()> {
    use crossbeam_channel::bounded;
    use std::sync::Arc;
    use tokio::task;

    let (tx, rx) = bounded::<capture::RawPacket>(16384);
    let engine = Arc::new(engine);
    let threshold = alert_threshold.unwrap_or(0.85);

    info!("watching {} | filter: {:?} | workers: {} | alert_threshold: {:.2}",
        iface, bpf_filter, workers, threshold);

    let config = CaptureConfig {
        interface: iface.clone(),
        snaplen,
        bpf_filter: bpf_filter.clone(),
        promisc: true,
        timeout_ms: 100,
    };

    let tx_clone = tx.clone();
    let capture_handle = task::spawn_blocking(move || {
        capture::run_capture(config, tx_clone)
    });

    let mut worker_handles = Vec::with_capacity(workers);
    for id in 0..workers {
        let rx = rx.clone();
        let engine = Arc::clone(&engine);
        let handle = task::spawn(async move {
            let mut reassembler = TcpReassembler::new(512);
            let mut count = 0u64;
            loop {
                match rx.recv() {
                    Ok(pkt) => {
                        if let Some(stream_data) = reassembler.process(&pkt) {
                            let hits = engine.scan_buffer(&stream_data).await;
                            if !hits.is_empty() {
                                let score = analyze::score_hits(&hits, &stream_data);
                                if score >= threshold {
                                    warn!(
                                        worker = id,
                                        score = format!("{:.3}", score),
                                        gadgets = hits.len(),
                                        src = pkt.src_str(),
                                        dst = pkt.dst_str(),
                                        "ROP chain candidate detected"
                                    );
                                }
                            }
                            count += 1;
                        }
                    }
                    Err(_) => break,
                }
            }
            info!(worker = id, streams = count, "worker exiting");
        });
        worker_handles.push(handle);
    }

    capture_handle.await??;
    for h in worker_handles {
        h.await?;
    }

    Ok(())
}

async fn run_replay(pcap: &str, engine: GadgetEngine) -> Result<()> {
    use std::sync::Arc;

    info!("replaying pcap: {}", pcap);

    let mut cap = pcap::Capture::from_file(pcap)?;
    let engine = Arc::new(engine);
    let mut reassembler = TcpReassembler::new(512);
    let mut total = 0u64;
    let mut alerts = 0u64;

    while let Ok(pkt) = cap.next_packet() {
        let raw = capture::RawPacket::from_pcap_packet(&pkt);
        if let Some(data) = reassembler.process(&raw) {
            let hits = engine.scan_buffer(&data).await;
            if !hits.is_empty() {
                let score = analyze::score_hits(&hits, &data);
                if score >= 0.7 {
                    alerts += 1;
                    warn!(
                        score = format!("{:.3}", score),
                        gadgets = hits.len(),
                        "replay alert"
                    );
                }
            }
        }
        total += 1;
    }

    info!("replay done: {} packets, {} alerts", total, alerts);
    Ok(())
}

async fn gadget_scan(binary: &str, arch: &str, engine: &GadgetEngine) -> Result<()> {
    info!("scanning binary: {} ({})", binary, arch);
    let data = std::fs::read(binary)?;
    let count = engine.ingest_binary(&data, arch).await?;
    info!("found and indexed {} ROP gadgets", count);
    Ok(())
}

fn check_privileges() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let uid = unsafe { libc::getuid() };
        if uid != 0 {
            anyhow::bail!("ropedoped needs root (or CAP_NET_RAW). run with sudo.");
        }
    }
    Ok(())
}
