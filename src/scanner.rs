use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use futures::stream::{self, Stream, StreamExt};
use tokio::net::TcpStream;

use crate::limiter::RateLimiter;

const BACKOFF_BASE: Duration = Duration::from_millis(100);
const BACKOFF_MAX: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy)]
pub struct ScanConfig {
    pub timeout: Duration,
    pub retries: u32,
    pub concurrency: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortState {
    Open,
    Closed,
    Filtered,
}

impl fmt::Display for PortState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            PortState::Open => "open",
            PortState::Closed => "closed",
            PortState::Filtered => "filtered",
        };
        f.pad(text)
    }
}

#[derive(Debug, Clone)]
pub struct PortResult {
    pub addr: SocketAddr,
    pub state: PortState,
    pub reason: &'static str,
    pub attempts: u32,
    pub elapsed: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Latency {
    pub min: Duration,
    pub avg: Duration,
    pub max: Duration,
}

pub fn scan_stream<'a>(
    ips: &'a [IpAddr],
    ports: &'a [u16],
    config: ScanConfig,
    limiter: &'a RateLimiter,
) -> impl Stream<Item = PortResult> + 'a {
    let jobs = ips
        .iter()
        .flat_map(move |&ip| ports.iter().map(move |&port| SocketAddr::new(ip, port)));

    stream::iter(jobs)
        .map(move |addr| scan_port(addr, config, limiter))
        .buffer_unordered(config.concurrency.max(1))
}

pub async fn scan_port(addr: SocketAddr, config: ScanConfig, limiter: &RateLimiter) -> PortResult {
    let mut attempts = 0;

    let (state, reason, elapsed) = loop {
        attempts += 1;
        limiter.acquire().await;

        let started = Instant::now();
        let (state, reason) = attempt(addr, config.timeout).await;
        let elapsed = started.elapsed();

        if state != PortState::Filtered || attempts > config.retries {
            break (state, reason, elapsed);
        }

        tokio::time::sleep(backoff_delay(attempts)).await;
    };

    PortResult {
        addr,
        state,
        reason,
        attempts,
        elapsed,
    }
}

pub fn open_latency(results: &[PortResult]) -> Option<Latency> {
    let times: Vec<Duration> = results
        .iter()
        .filter(|r| r.state == PortState::Open)
        .map(|r| r.elapsed)
        .collect();

    let count = u32::try_from(times.len()).ok().filter(|&n| n > 0)?;
    let total: Duration = times.iter().sum();

    Some(Latency {
        min: *times.iter().min()?,
        avg: total / count,
        max: *times.iter().max()?,
    })
}

pub fn group_by_host(results: Vec<PortResult>) -> Vec<(IpAddr, Vec<PortResult>)> {
    let mut by_host: BTreeMap<IpAddr, Vec<PortResult>> = BTreeMap::new();

    for result in results {
        by_host.entry(result.addr.ip()).or_default().push(result);
    }
    for list in by_host.values_mut() {
        list.sort_by_key(|r| r.addr.port());
    }

    by_host.into_iter().collect()
}

fn backoff_delay(failed_attempts: u32) -> Duration {
    let exponent = failed_attempts.saturating_sub(1).min(10);
    BACKOFF_BASE
        .saturating_mul(1u32 << exponent)
        .min(BACKOFF_MAX)
}

async fn attempt(addr: SocketAddr, limit: Duration) -> (PortState, &'static str) {
    match tokio::time::timeout(limit, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => (PortState::Open, "connected"),
        Ok(Err(error)) => classify(&error),
        Err(_elapsed) => (PortState::Filtered, "no response (timeout)"),
    }
}

fn classify(error: &io::Error) -> (PortState, &'static str) {
    match error.kind() {
        ErrorKind::ConnectionRefused => (PortState::Closed, "connection refused"),
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            (PortState::Filtered, "no response (timeout)")
        }
        ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => {
            (PortState::Filtered, "unreachable")
        }
        _ => (PortState::Filtered, "connection error"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn config(retries: u32) -> ScanConfig {
        ScanConfig {
            timeout: Duration::from_secs(2),
            retries,
            concurrency: 1,
        }
    }

    fn unlimited() -> RateLimiter {
        RateLimiter::new(None)
    }

    fn fake(addr: &str, state: PortState, millis: u64) -> PortResult {
        PortResult {
            addr: addr.parse().unwrap(),
            state,
            reason: "test",
            attempts: 1,
            elapsed: Duration::from_millis(millis),
        }
    }

    #[tokio::test]
    async fn open_port_is_detected() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let result = scan_port(addr, config(0), &unlimited()).await;

        assert_eq!(result.state, PortState::Open);
        assert_eq!(result.reason, "connected");
        assert_eq!(result.attempts, 1);
    }

    #[tokio::test]
    async fn open_port_is_not_retried() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let result = scan_port(addr, config(3), &unlimited()).await;

        assert_eq!(result.state, PortState::Open);
        assert_eq!(result.attempts, 1);
    }

    #[test]
    fn errors_are_classified() {
        let refused = io::Error::from(ErrorKind::ConnectionRefused);
        assert_eq!(classify(&refused).0, PortState::Closed);

        let timeout = io::Error::from(ErrorKind::TimedOut);
        assert_eq!(classify(&timeout).0, PortState::Filtered);

        let other = io::Error::from(ErrorKind::PermissionDenied);
        assert_eq!(classify(&other).0, PortState::Filtered);
    }

    #[tokio::test]
    async fn scan_stream_yields_one_result_per_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let limiter = unlimited();

        let results: Vec<PortResult> = scan_stream(&[ip], &[port], config(0), &limiter)
            .collect()
            .await;

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].addr, SocketAddr::new(ip, port));
    }

    #[tokio::test]
    async fn concurrent_scan_finds_every_port() {
        let listeners: Vec<TcpListener> = (0..4)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let mut ports: Vec<u16> = listeners
            .iter()
            .map(|l| l.local_addr().unwrap().port())
            .collect();
        ports.sort_unstable();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let concurrent = ScanConfig {
            concurrency: 4,
            ..config(0)
        };
        let limiter = unlimited();

        let results: Vec<PortResult> = scan_stream(&[ip], &ports, concurrent, &limiter)
            .collect()
            .await;
        let hosts = group_by_host(results);

        let scanned: Vec<u16> = hosts[0].1.iter().map(|r| r.addr.port()).collect();
        assert_eq!(scanned, ports);
        assert!(hosts[0].1.iter().all(|r| r.state == PortState::Open));
    }

    #[tokio::test]
    async fn more_concurrency_than_ports_and_empty_list() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let many = ScanConfig {
            concurrency: 64,
            ..config(0)
        };
        let limiter = unlimited();

        let empty: Vec<PortResult> = scan_stream(&[ip], &[], many, &limiter).collect().await;
        assert!(empty.is_empty());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let found: Vec<PortResult> = scan_stream(&[ip], &[port], many, &limiter)
            .collect()
            .await;
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn group_by_host_sorts_hosts_and_ports() {
        let results = vec![
            fake("10.0.0.2:80", PortState::Open, 1),
            fake("10.0.0.1:443", PortState::Open, 1),
            fake("10.0.0.1:22", PortState::Closed, 1),
            fake("10.0.0.2:21", PortState::Closed, 1),
        ];

        let hosts = group_by_host(results);

        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].0.to_string(), "10.0.0.1");
        assert_eq!(hosts[1].0.to_string(), "10.0.0.2");

        let first: Vec<u16> = hosts[0].1.iter().map(|r| r.addr.port()).collect();
        let second: Vec<u16> = hosts[1].1.iter().map(|r| r.addr.port()).collect();
        assert_eq!(first, [22, 443]);
        assert_eq!(second, [21, 80]);
    }

    #[test]
    fn backoff_doubles_and_is_capped() {
        assert_eq!(backoff_delay(1), Duration::from_millis(100));
        assert_eq!(backoff_delay(2), Duration::from_millis(200));
        assert_eq!(backoff_delay(3), Duration::from_millis(400));
        assert_eq!(backoff_delay(5), Duration::from_millis(1600));
        assert_eq!(backoff_delay(6), BACKOFF_MAX);
        assert_eq!(backoff_delay(100), BACKOFF_MAX);
    }

    #[test]
    fn latency_uses_only_open_ports() {
        let results = vec![
            fake("127.0.0.1:80", PortState::Open, 2),
            fake("127.0.0.1:81", PortState::Closed, 2000),
            fake("127.0.0.1:82", PortState::Open, 4),
        ];

        let latency = open_latency(&results).unwrap();

        assert_eq!(latency.min, Duration::from_millis(2));
        assert_eq!(latency.avg, Duration::from_millis(3));
        assert_eq!(latency.max, Duration::from_millis(4));
    }

    #[test]
    fn latency_is_none_without_open_ports() {
        let closed = fake("127.0.0.1:80", PortState::Closed, 5);
        assert_eq!(open_latency(&[closed]), None);
        assert_eq!(open_latency(&[]), None);
    }
}