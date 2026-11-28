mod limiter;
mod ports;
mod scanner;
mod target;

use std::io::IsTerminal;
use std::net::IpAddr;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::{Parser, Subcommand};
use futures::StreamExt;

use limiter::RateLimiter;
use ports::PortSpec;
use scanner::{PortResult, PortState, ScanConfig};
use target::Target;

#[derive(Parser)]
#[command(
    name = "net-scanner",
    version,
    about = "Net Scanner: network reconnaissance toolkit (authorized use only)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    #[command(about = "Check which TCP ports are open on one or more targets")]
    Scan {
        #[arg(help = "IP, hostname, CIDR (192.168.1.0/24) or range (192.168.1.10-50)")]
        target: Target,

        #[arg(
            short,
            long,
            alias = "port",
            default_value = "80",
            help = "Ports: 80 | 22,80,443 | 1-1024 | top100 | all"
        )]
        ports: PortSpec,

        #[arg(
            short,
            long,
            default_value_t = 3000,
            help = "Connection timeout in milliseconds"
        )]
        timeout: u64,

        #[arg(
            short,
            long,
            default_value_t = 1,
            help = "Extra attempts for ports that time out"
        )]
        retries: u32,

        #[arg(
            short = 'c',
            long,
            alias = "threads",
            short_alias = 'j',
            default_value_t = 1,
            value_parser = clap::value_parser!(u16).range(1..=5000),
            help = "Concurrent connections across all hosts (1-5000)"
        )]
        concurrency: u16,

        #[arg(
            long,
            value_parser = clap::value_parser!(u32).range(1..=100_000),
            help = "Max connection attempts per second (default: unlimited)"
        )]
        rate: Option<u32>,

        #[arg(short, long, help = "Also list closed and filtered ports")]
        verbose: bool,
    },
}

struct Outcome {
    results: Vec<PortResult>,
    total: usize,
    interrupted: bool,
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            target,
            ports,
            timeout,
            retries,
            concurrency,
            rate,
            verbose,
        } => {
            let config = ScanConfig {
                timeout: Duration::from_millis(timeout),
                retries,
                concurrency: usize::from(concurrency),
            };
            let limiter = RateLimiter::new(rate);
            run_scan(&target, &ports, config, &limiter, verbose).await
        }
    }
}

async fn run_scan(
    target: &Target,
    ports: &PortSpec,
    config: ScanConfig,
    limiter: &RateLimiter,
    verbose: bool,
) -> Result<ExitCode> {
    let ips = target.addresses()?;

    let rate_note = match limiter.per_second() {
        Some(rate) => format!(", rate limit {rate}/s"),
        None => String::new(),
    };
    println!(
        "Scanning {target}: {} address(es), {} port(s), concurrency {}{rate_note}",
        ips.len(),
        ports.ports().len(),
        config.concurrency
    );

    let started = Instant::now();
    let live = std::io::stderr().is_terminal();
    let outcome = collect_results(&ips, ports.ports(), config, limiter, live).await;

    let done = outcome.results.len();
    let hosts = scanner::group_by_host(outcome.results);

    if outcome.interrupted {
        println!(
            "\nInterrupted: {done} of {} checks completed. Partial results:",
            outcome.total
        );
    }

    for (ip, results) in &hosts {
        print_report(*ip, results, verbose);
    }

    let status = if outcome.interrupted {
        "interrupted"
    } else {
        "finished"
    };
    println!("\nScan {status} in {:.2} s", started.elapsed().as_secs_f64());

    Ok(if outcome.interrupted {
        ExitCode::from(130)
    } else {
        ExitCode::SUCCESS
    })
}

async fn collect_results(
    ips: &[IpAddr],
    ports: &[u16],
    config: ScanConfig,
    limiter: &RateLimiter,
    live: bool,
) -> Outcome {
    let total = ips.len() * ports.len();
    let started = Instant::now();
    let mut results = Vec::new();
    let mut open = 0usize;
    let mut interrupted = false;

    let mut stream = std::pin::pin!(scanner::scan_stream(ips, ports, config, limiter));
    let mut ticker = tokio::time::interval(Duration::from_millis(200));
    let mut ctrl_c = std::pin::pin!(tokio::signal::ctrl_c());

    loop {
        tokio::select! {
            biased;

            _ = &mut ctrl_c => {
                interrupted = true;
                break;
            }
            _ = ticker.tick() => {
                if live {
                    draw_progress(results.len(), total, open, started.elapsed());
                }
            }
            next = stream.next() => {
                match next {
                    Some(result) => {
                        if result.state == PortState::Open {
                            open += 1;
                            if live {
                                announce(&result);
                            }
                        }
                        results.push(result);
                    }
                    None => break,
                }
            }
        }
    }

    if live {
        clear_progress();
    }

    Outcome {
        results,
        total,
        interrupted,
    }
}

fn draw_progress(done: usize, total: usize, open: usize, elapsed: Duration) {
    let percent = if total == 0 { 100 } else { done * 100 / total };
    eprint!(
        "\r[{done}/{total}] {percent:>3}%  open: {open}  elapsed: {:.1} s   ",
        elapsed.as_secs_f64()
    );
}

fn clear_progress() {
    eprint!("\r{:<60}\r", "");
}

fn announce(result: &PortResult) {
    clear_progress();
    eprintln!("Discovered open port {}", result.addr);
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn print_report(ip: IpAddr, results: &[PortResult], verbose: bool) {
    let count = |state: PortState| results.iter().filter(|r| r.state == state).count();
    let (open, closed, filtered) = (
        count(PortState::Open),
        count(PortState::Closed),
        count(PortState::Filtered),
    );

    if !verbose && open == 0 {
        println!("\nHost {ip}: no open ports ({closed} closed, {filtered} filtered)");
        return;
    }

    println!("\nHost {ip}");
    println!(
        "{:<7} {:<9} {:<24} {:>5} {:>10}",
        "PORT", "STATE", "REASON", "TRIES", "TIME"
    );

    for result in results
        .iter()
        .filter(|r| verbose || r.state == PortState::Open)
    {
        println!(
            "{:<7} {:<9} {:<24} {:>5} {:>7.1} ms",
            result.addr.port(),
            result.state,
            result.reason,
            result.attempts,
            ms(result.elapsed)
        );
    }

    println!("{open} open, {closed} closed, {filtered} filtered");

    if let Some(latency) = scanner::open_latency(results) {
        println!(
            "Open-port latency: min {:.1} ms, avg {:.1} ms, max {:.1} ms",
            ms(latency.min),
            ms(latency.avg),
            ms(latency.max)
        );
    }
}