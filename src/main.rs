use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::Parser;
use reqwest::Client;
use serde::Deserialize;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    time::{Instant, sleep, sleep_until, timeout, timeout_at},
};
use tokio_socks::tcp::Socks5Stream;

mod review;
use review::{Policy, Snapshot, Store};

#[cfg(windows)]
mod app_guard;
#[cfg(windows)]
mod desktop;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod windows_network;
#[cfg(windows)]
mod wsl;

const RESOLVER: &str = "https://1.1.1.1/dns-query";
const TRACE: &str = "https://1.1.1.1/cdn-cgi/trace";
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const PROBE_INTERVAL: Duration = Duration::from_secs(2);
const LEASE: Duration = Duration::from_secs(6);
const HEADER_LIMIT: usize = 8192;

#[derive(Parser)]
#[command(
    version,
    about = "Fail-closed HTTPS CONNECT proxy with DNS and exit checks"
)]
struct Args {
    #[arg(long, default_value_t = 18793, value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,
    /// Trusted local SOCKS5 listener, using the same VPN exit for all connections.
    #[arg(long, required_unless_present_any = ["direct", "network_status", "wsl_status"], conflicts_with = "direct")]
    socks5: Option<SocketAddr>,
    /// Explicitly use Windows system routing, including a system-wide VPN/TUN.
    #[arg(long)]
    direct: bool,
    /// Require this exact public IPv4 in addition to the country check.
    #[arg(long)]
    expect_ip: Option<Ipv4Addr>,
    /// Run one preflight and exit. No proxy is started.
    #[arg(long)]
    check: bool,
    /// Read Windows route and application discovery without installing any rules.
    #[arg(long, conflicts_with_all = ["socks5", "direct", "check"])]
    network_status: bool,
    /// Read the network-lock status of currently running WSL distributions.
    #[arg(long, conflicts_with_all = ["socks5", "direct", "check", "network_status"])]
    wsl_status: bool,
}

#[derive(Clone, Copy)]
enum Route {
    Direct,
    Socks5(SocketAddr),
}

impl Route {
    fn client(self) -> Result<Client> {
        Ok(self.client_builder(true)?.build()?)
    }

    fn client_builder(self, numeric_only: bool) -> Result<reqwest::ClientBuilder> {
        let mut client = Client::builder()
            .no_proxy()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(PROBE_TIMEOUT)
            .pool_max_idle_per_host(0);
        if let Self::Socks5(endpoint) = self {
            let scheme = if numeric_only { "socks5h" } else { "socks5" };
            client = client.proxy(reqwest::Proxy::all(format!("{scheme}://{endpoint}"))?);
        }
        Ok(client)
    }

    async fn connect(self, ip: Ipv4Addr) -> Result<TcpStream> {
        let target = SocketAddr::from((ip, 443));
        match self {
            Self::Direct => Ok(TcpStream::connect(target).await?),
            Self::Socks5(endpoint) => {
                Ok(Socks5Stream::connect(endpoint, target).await?.into_inner())
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, Deserialize)]
struct Exit {
    ip: Ipv4Addr,
    country: [u8; 2],
}

#[derive(Clone, Copy)]
struct Permit {
    exit: Exit,
    generation: u64,
    expires: Instant,
}

#[derive(Clone)]
enum State {
    Closed(String),
    Open(Permit),
}

impl State {
    fn active(&self) -> Option<Permit> {
        match self {
            Self::Open(permit) if permit.expires > Instant::now() => Some(*permit),
            _ => None,
        }
    }

    fn status(&self) -> String {
        if let Some(permit) = self.active() {
            return format!(
                "open exit={} country={}",
                permit.exit.ip,
                country(permit.exit)
            );
        }
        match self {
            Self::Closed(reason) => format!("closed {reason}"),
            Self::Open(_) => "closed preflight expired".into(),
        }
    }
}

fn country(exit: Exit) -> String {
    String::from_utf8_lossy(&exit.country).into_owned()
}

fn public_ipv4(ip: Ipv4Addr) -> bool {
    // Exclude non-public and special-use ranges the proxy must never connect to.
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}

fn read_exit(trace: &str) -> Result<Exit> {
    let field = |name| {
        let mut values = trace.lines().filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key == name).then_some(value)
        });
        let value = values.next().context("missing exit diagnostic field")?;
        ensure!(values.next().is_none(), "ambiguous exit diagnostic");
        Ok::<_, anyhow::Error>(value)
    };
    let ip: Ipv4Addr = field("ip")?.parse().context("exit is not IPv4")?;
    ensure!(public_ipv4(ip), "exit is not public");
    let country: [u8; 2] = field("loc")?
        .as_bytes()
        .try_into()
        .context("unknown exit country")?;
    ensure!(
        country.iter().all(u8::is_ascii_uppercase)
            && !matches!(&country, b"XX" | b"ZZ" | b"EU" | b"AP" | b"T1"),
        "unknown exit country"
    );
    Ok(Exit { ip, country })
}

fn allow_exit(exit: Exit, expected: Option<Ipv4Addr>) -> Result<Exit> {
    ensure!(
        !matches!(&exit.country, b"CN" | b"HK" | b"MO"),
        "exit is in a blocked region"
    );
    ensure!(
        expected.is_none_or(|expected| exit.ip == expected),
        "unexpected exit IP"
    );
    Ok(exit)
}

#[cfg(test)]
fn parse_exit(trace: &str, expected: Option<Ipv4Addr>) -> Result<Exit> {
    allow_exit(read_exit(trace)?, expected)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DnsResponse {
    status: u16,
    #[serde(rename = "TC")]
    truncated: bool,
    question: Vec<DnsRecord>,
    #[serde(default)]
    answer: Vec<DnsRecord>,
}

#[derive(Deserialize)]
struct DnsRecord {
    name: String,
    #[serde(rename = "type")]
    record_type: u16,
    #[serde(default)]
    data: String,
}

fn parse_dns(response: DnsResponse, host: &str) -> Result<Vec<Ipv4Addr>> {
    ensure!(
        !response.truncated
            && response.question.len() == 1
            && response.question[0].record_type == 1
            && dns_name_eq(&response.question[0].name, host),
        "unexpected DoH response"
    );
    ensure!(response.status == 0, "DoH status {}", response.status);

    let mut owner = host;
    for _ in 0..8 {
        let mut addresses = Vec::new();
        let mut alias = None;
        for record in response
            .answer
            .iter()
            .filter(|record| dns_name_eq(&record.name, owner))
        {
            match record.record_type {
                1 => {
                    let ip = record.data.parse().context("invalid DoH address")?;
                    ensure!(public_ipv4(ip), "DoH returned a non-public address");
                    addresses.push(ip);
                }
                5 => {
                    ensure!(alias.is_none(), "ambiguous DNS alias");
                    alias = Some(record.data.as_str());
                }
                _ => {}
            }
        }
        if !addresses.is_empty() {
            ensure!(alias.is_none(), "ambiguous DNS answer");
            return Ok(addresses);
        }
        owner = alias.context("DoH returned no public IPv4")?;
    }
    bail!("DoH alias chain exceeds limit");
}

fn dns_name_eq(left: &str, right: &str) -> bool {
    left.trim_end_matches('.')
        .eq_ignore_ascii_case(right.trim_end_matches('.'))
}

async fn resolve(client: &Client, host: &str) -> Result<Vec<Ipv4Addr>> {
    let response = client
        .get(RESOLVER)
        .header("accept", "application/dns-json")
        .query(&[("name", host), ("type", "A")])
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    parse_dns(response, host)
}

async fn trace_exit(client: &Client) -> Result<Exit> {
    let body = client
        .get(TRACE)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    read_exit(&body)
}

#[derive(Clone)]
struct GuardState {
    automatic: State,
    manual_lock: bool,
    manual_revision: u64,
    policy: Policy,
    candidate: Option<(Snapshot, Instant)>,
    traffic: Arc<Traffic>,
}

#[derive(Default)]
struct Traffic {
    requests: AtomicU64,
    tunnels: AtomicU64,
}

struct OpenTunnel(Arc<Traffic>);

impl Drop for OpenTunnel {
    fn drop(&mut self) {
        self.0.tunnels.fetch_sub(1, Relaxed);
    }
}

impl GuardState {
    fn new(manual_lock: bool) -> Self {
        Self {
            automatic: State::Closed("preflight pending".into()),
            manual_lock,
            manual_revision: 0,
            policy: Policy::default(),
            candidate: None,
            traffic: Arc::new(Traffic::default()),
        }
    }

    fn active(&self) -> Option<Permit> {
        if self.manual_lock || self.policy.pending {
            return None;
        }
        self.automatic.active()
    }

    fn status(&self) -> String {
        if self.manual_lock {
            "closed manually disconnected".into()
        } else if self.policy.pending {
            format!("closed exit review required; {}", self.automatic.status())
        } else {
            self.automatic.status()
        }
    }

    #[cfg(any(windows, test))]
    fn set_manual_lock(&mut self, locked: bool) {
        if self.manual_lock != locked {
            self.manual_lock = locked;
            self.manual_revision += 1;
            if !locked {
                self.automatic = State::Closed("waiting for fresh preflight".into());
                self.candidate = None;
            }
        }
    }

    fn current_candidate(&self) -> Option<Snapshot> {
        self.candidate
            .filter(|(_, expires)| *expires > Instant::now())
            .map(|(snapshot, _)| snapshot)
    }

    #[cfg(windows)]
    fn approve(&mut self, shown: Snapshot, store: &Store) -> Result<()> {
        ensure!(
            !self.manual_lock && self.policy.pending && self.current_candidate() == Some(shown),
            "当前出口已变化、仍在检查或仍处于手动断路，请重新核对"
        );
        let mut policy = self.policy;
        policy.approve(shown);
        store.save(policy)?;
        self.policy = policy;
        self.manual_revision += 1;
        self.candidate = None;
        self.automatic = State::Closed("waiting for fresh preflight".into());
        Ok(())
    }
}

fn latch_country_change(
    state: &watch::Sender<GuardState>,
    exit: Exit,
    store: &Store,
    saved: &mut Policy,
) {
    state.send_if_modified(|current| {
        let prior = current.policy;
        current.policy.observe_country(exit);
        if current.policy == prior {
            return false;
        }
        current.candidate = None;
        current.automatic = match store.save(current.policy) {
            Ok(()) => {
                *saved = current.policy;
                State::Closed("checking changed exit".into())
            }
            Err(error) => State::Closed(format!("cannot save exit review: {error:#}")),
        };
        true
    });
}

async fn monitor(
    client: Client,
    route: Route,
    expected: Option<Ipv4Addr>,
    state: watch::Sender<GuardState>,
    store: Store,
) {
    let mut generation = 0;
    let mut saved = state.borrow().policy;
    let mut cache = review::Cache::default();
    loop {
        let previous = state.borrow().clone();
        let (exit, dns) = tokio::join!(trace_exit(&client), resolve(&client, "example.com"));
        if let Ok(exit) = &exit {
            // Latch a country change even if the new region violates the hard rules.
            latch_country_change(&state, *exit, &store, &mut saved);
        }
        let checked = exit
            .and_then(|exit| allow_exit(exit, expected))
            .and_then(|exit| {
                dns.context("encrypted DNS check failed")?;
                Ok(exit)
            });
        let checked = match checked {
            Ok(exit) => {
                if let Some(purity) = cache.get(exit.ip) {
                    purity.map(|purity| Snapshot { exit, purity })
                } else {
                    state.send_if_modified(|current| {
                        if current.manual_revision != previous.manual_revision {
                            return false;
                        }
                        let same_exit = current.active().filter(|permit| permit.exit == exit);
                        current.automatic = match same_exit {
                            Some(permit) => State::Open(Permit {
                                expires: Instant::now() + LEASE,
                                ..permit
                            }),
                            None => State::Closed("checking IP reputation".into()),
                        };
                        // Suppress approval while a reputation refresh is in flight.
                        current.candidate = None;
                        true
                    });
                    let result = review::lookup(&client, route, exit.ip)
                        .await
                        .map_err(|error| format!("IP reputation check failed: {error:#}"));
                    cache.put(exit.ip, result.clone());
                    // Recheck the route after the external lookup before accepting the result.
                    let confirmed = trace_exit(&client).await;
                    if let Ok(observed) = confirmed.as_ref() {
                        latch_country_change(&state, *observed, &store, &mut saved);
                    }
                    let confirmed = confirmed.ok() == Some(exit);
                    if confirmed {
                        result.map(|purity| Snapshot { exit, purity })
                    } else {
                        Err("exit changed during IP reputation check".into())
                    }
                }
            }
            Err(error) => Err(format!("{error:#}")),
        };
        state.send_modify(|current| {
            // A probe started before a manual transition cannot release the lock.
            if current.manual_revision != previous.manual_revision {
                return;
            }
            let prior = current.automatic.status();
            let next = match checked {
                Ok(snapshot) => {
                    current.policy.observe(snapshot);
                    let exit = snapshot.exit;
                    if current
                        .automatic
                        .active()
                        .is_none_or(|permit| permit.exit != exit)
                    {
                        generation += 1;
                    }
                    current.candidate = Some((snapshot, Instant::now() + LEASE));
                    State::Open(Permit {
                        exit,
                        generation,
                        expires: Instant::now() + LEASE,
                    })
                }
                Err(reason) => {
                    current.candidate = None;
                    State::Closed(reason)
                }
            };
            if current.policy != saved {
                if let Err(error) = store.save(current.policy) {
                    current.automatic =
                        State::Closed(format!("cannot save exit review: {error:#}"));
                    current.candidate = None;
                    return;
                }
                saved = current.policy;
            }
            if next.status() != prior {
                eprintln!("{}", next.status());
            }
            current.automatic = next;
        });
        sleep(PROBE_INTERVAL).await;
    }
}

enum Request {
    Health,
    Tunnel(String),
}

fn parse_request(header: &[u8]) -> Result<Request> {
    let line = std::str::from_utf8(header)?
        .split("\r\n")
        .next()
        .unwrap_or_default();
    let mut parts = line.split(' ');
    let method = parts.next().context("missing method")?;
    let target = parts.next().context("missing target")?;
    ensure!(matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1")) && parts.next().is_none());
    if method == "GET" && target == "/healthz" {
        return Ok(Request::Health);
    }
    ensure!(method == "CONNECT", "HTTPS CONNECT required");
    let (name, port) = target.rsplit_once(':').context("missing port")?;
    ensure!(port == "443", "only HTTPS port 443 is allowed");
    let name = name.strip_suffix('.').unwrap_or(name);
    ensure!(
        name.len() <= 253
            && name.contains('.')
            && name.parse::<IpAddr>().is_err()
            && name
                .rsplit('.')
                .next()
                .is_some_and(|label| label.bytes().any(|b| b.is_ascii_alphabetic()))
            && name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }),
        "valid DNS hostname required"
    );
    Ok(Request::Tunnel(name.to_ascii_lowercase()))
}

async fn read_request(stream: &mut TcpStream) -> Result<(Request, Vec<u8>)> {
    let mut data = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        let read = stream.read(&mut chunk).await?;
        ensure!(read != 0, "incomplete proxy request");
        let start = data.len().saturating_sub(3);
        data.extend_from_slice(&chunk[..read]);
        if let Some(end) = data[start..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let end = start + end + 4;
            ensure!(end <= HEADER_LIMIT, "proxy request too large");
            return Ok((parse_request(&data[..end])?, data.split_off(end)));
        }
        ensure!(data.len() < HEADER_LIMIT, "proxy request too large");
    }
}

async fn response(stream: &mut TcpStream, status: &str, body: &str) -> Result<()> {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    Ok(())
}

async fn revoked(state: &mut watch::Receiver<GuardState>, generation: u64, manual_revision: u64) {
    loop {
        let current = {
            let state = state.borrow_and_update();
            if state.manual_revision != manual_revision {
                return;
            }
            state.active()
        };
        let Some(valid) = current.filter(|permit| permit.generation == generation) else {
            return;
        };
        tokio::select! {
            biased;
            change = state.changed() => if change.is_err() { return },
            _ = sleep_until(valid.expires) => return,
        }
    }
}

async fn upstream(client: &Client, route: Route, host: &str) -> Result<TcpStream> {
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let addresses = timeout_at(deadline, resolve(client, host)).await??;
    for ip in addresses {
        let attempt = timeout_at(
            deadline.min(Instant::now() + Duration::from_secs(1)),
            route.connect(ip),
        );
        if let Ok(Ok(stream)) = attempt.await {
            return Ok(stream);
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    Err(anyhow!("upstream connection failed"))
}

async fn serve(
    mut local: TcpStream,
    client: &Client,
    route: Route,
    mut state: watch::Receiver<GuardState>,
) -> Result<()> {
    let (request, buffered) = match timeout(PROBE_TIMEOUT, read_request(&mut local)).await {
        Ok(Ok(request)) => request,
        _ => {
            return response(
                &mut local,
                "400 Bad Request",
                "Expected HTTPS CONNECT to a DNS hostname on port 443.\n",
            )
            .await;
        }
    };
    let Request::Tunnel(host) = request else {
        let (active, body) = {
            let state = state.borrow();
            (state.active().is_some(), format!("{}\n", state.status()))
        };
        let status = if active {
            "200 OK"
        } else {
            "503 Service Unavailable"
        };
        return response(&mut local, status, &body).await;
    };
    let (permit, manual_revision, traffic) = {
        let state = state.borrow();
        (
            state.active(),
            state.manual_revision,
            Arc::clone(&state.traffic),
        )
    };
    traffic.requests.fetch_add(1, Relaxed);
    let Some(permit) = permit else {
        return response(
            &mut local,
            "503 Service Unavailable",
            "AI network guard is closed.\n",
        )
        .await;
    };
    let result = tokio::select! {
        biased;
        _ = revoked(&mut state, permit.generation, manual_revision) => {
            return response(&mut local, "503 Service Unavailable", "AI network guard is closed.\n").await;
        },
        result = upstream(client, route, &host) => result,
    };
    let mut remote = match result {
        Ok(remote) => remote,
        Err(_) => {
            return response(
                &mut local,
                "502 Bad Gateway",
                "Encrypted DNS or upstream connection failed.\n",
            )
            .await;
        }
    };
    tokio::select! {
        biased;
        _ = revoked(&mut state, permit.generation, manual_revision) => {},
        result = async {
            local.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
            traffic.tunnels.fetch_add(1, Relaxed);
            let _tunnel = OpenTunnel(traffic);
            remote.write_all(&buffered).await?;
            copy_bidirectional(&mut local, &mut remote).await
        } => { result?; }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(windows)]
    ensure!(
        windows_network::elevated(),
        "请以管理员身份运行 AI 网络断路器"
    );

    #[cfg(windows)]
    if std::env::args_os().len() == 1 {
        return desktop::run();
    }

    let args = Args::parse();
    if args.network_status {
        #[cfg(windows)]
        return windows_network::print_status().await;
        #[cfg(not(windows))]
        bail!("Network discovery requires Windows");
    }
    if args.wsl_status {
        #[cfg(windows)]
        return wsl::print_status().await;
        #[cfg(not(windows))]
        bail!("WSL status requires Windows");
    }
    let route = select_route(args.socks5, args.port)?;
    let client = route.client()?;
    if args.check {
        let (exit, _) = tokio::try_join!(trace_exit(&client), resolve(&client, "example.com"))?;
        let exit = allow_exit(exit, args.expect_ip)?;
        let purity = review::lookup(&client, route, exit.ip).await?;
        ensure!(
            trace_exit(&client).await? == exit,
            "exit changed during IP reputation check"
        );
        println!("open exit={} country={}", exit.ip, country(exit));
        println!("{}", purity.describe());
        return Ok(());
    }

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, args.port)).await?;
    #[cfg(windows)]
    let locked = desktop::stored_lock(args.port)?;
    #[cfg(not(windows))]
    let locked = false;
    let store = Store::for_port(args.port)?;
    let (sender, state) = watch::channel(GuardState {
        policy: store.load()?,
        ..GuardState::new(locked)
    });
    println!("Listening on http://127.0.0.1:{}", args.port);
    run_proxy(
        listener,
        client,
        route,
        args.expect_ip,
        sender,
        state,
        store,
    )
    .await
}

fn select_route(socks5: Option<SocketAddr>, port: u16) -> Result<Route> {
    Ok(match socks5 {
        None => Route::Direct,
        Some(endpoint) => {
            ensure!(
                endpoint.ip().is_loopback() && endpoint.port() != 0,
                "SOCKS5 must be a local listener with a nonzero port"
            );
            ensure!(
                endpoint.port() != port,
                "SOCKS5 and the guard must use different ports"
            );
            Route::Socks5(endpoint)
        }
    })
}

async fn run_proxy(
    listener: TcpListener,
    client: Client,
    route: Route,
    expected: Option<Ipv4Addr>,
    sender: watch::Sender<GuardState>,
    state: watch::Receiver<GuardState>,
    store: Store,
) -> Result<()> {
    tokio::select! {
        () = monitor(client.clone(), route, expected, sender, store) => unreachable!("monitor runs until the proxy stops"),
        result = accept_connections(listener, client, route, state) => result,
    }
}

async fn accept_connections(
    listener: TcpListener,
    client: Client,
    route: Route,
    state: watch::Receiver<GuardState>,
) -> Result<()> {
    let limit = Arc::new(Semaphore::new(128));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset
                ) {
                    continue;
                }
                return Err(error.into());
            }
        };
        if let Ok(slot) = Arc::clone(&limit).try_acquire_owned() {
            let (client, state) = (client.clone(), state.clone());
            tokio::spawn(async move {
                let _slot = slot;
                let _ = serve(stream, &client, route, state).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn health_probe_does_not_count_as_a_protected_app_connection() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let (tx, state) = watch::channel(GuardState::new(true));
        let traffic = Arc::clone(&state.borrow().traffic);
        let worker = tokio::spawn(async move {
            let http = Route::Direct.client().unwrap();
            for _ in 0..2 {
                let (connection, _) = listener.accept().await.unwrap();
                serve(connection, &http, Route::Direct, state.clone())
                    .await
                    .unwrap();
            }
        });
        for (request, count) in [
            ("GET /healthz HTTP/1.1\r\n\r\n", 0),
            ("CONNECT example.com:443 HTTP/1.1\r\n\r\n", 1),
        ] {
            let mut socket = TcpStream::connect(endpoint).await.unwrap();
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut reply = Vec::new();
            socket.read_to_end(&mut reply).await.unwrap();
            assert!(reply.starts_with(b"HTTP/1.1 503 "));
            assert_eq!(traffic.requests.load(Relaxed), count);
            assert_eq!(traffic.tunnels.load(Relaxed), 0);
        }
        worker.await.unwrap();
        drop(tx);
    }

    #[test]
    fn rejects_forbidden_and_unclassified_exits() {
        for code in ["CN", "HK", "MO", "XX", "ZZ", "12", ""] {
            assert!(parse_exit(&format!("ip=8.8.8.8\nloc={code}"), None).is_err());
        }
        assert!(parse_exit("ip=127.0.0.1\nloc=GB", None).is_err());
        assert!(parse_exit("ip=8.8.8.8\nloc=GB\nloc=CN", None).is_err());
        assert!(parse_exit("ip=8.8.8.8\nloc=GB", Some(Ipv4Addr::new(1, 1, 1, 1))).is_err());
        assert!(parse_exit("ip=8.8.8.8\nloc=GB", None).is_ok());
    }

    #[test]
    fn connect_requires_a_dns_name_and_https_port() {
        for target in [
            "127.0.0.1:443",
            "[::1]:443",
            "localhost:443",
            "example.com:80",
            "example.com@other.com:443",
            "127.1:443",
        ] {
            assert!(
                parse_request(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes()).is_err()
            );
        }
        assert!(matches!(
            parse_request(b"CONNECT API.OPENAI.COM:443 HTTP/1.1\r\n\r\n").unwrap(),
            Request::Tunnel(host) if host == "api.openai.com"
        ));
    }

    #[test]
    fn dns_rejects_private_answers_and_unrelated_records() {
        let record = |name: &str, record_type, data: &str| DnsRecord {
            name: name.into(),
            record_type,
            data: data.into(),
        };
        let parse = |answer| {
            parse_dns(
                DnsResponse {
                    status: 0,
                    truncated: false,
                    question: vec![record("example.com.", 1, "")],
                    answer,
                },
                "example.com",
            )
        };
        assert!(parse(vec![record("example.com.", 1, "192.168.0.1")]).is_err());
        assert!(parse(vec![record("other.com.", 1, "8.8.8.8")]).is_err());
        assert_eq!(
            parse(vec![
                record("example.com.", 5, "other.com."),
                record("other.com.", 1, "8.8.8.8")
            ])
            .unwrap(),
            [Ipv4Addr::new(8, 8, 8, 8)]
        );
    }

    #[tokio::test]
    async fn reopening_cannot_restore_an_old_tunnel() {
        let exit = parse_exit("ip=8.8.8.8\nloc=GB", None).unwrap();
        let permit = Permit {
            exit,
            generation: 1,
            expires: Instant::now() + LEASE,
        };
        let (tx, mut rx) = watch::channel(GuardState {
            automatic: State::Open(permit),
            ..GuardState::new(false)
        });
        tx.send_modify(|state| state.automatic = State::Closed("DNS failed".into()));
        tx.send_modify(|state| {
            state.automatic = State::Open(Permit {
                generation: 2,
                ..permit
            })
        });
        timeout(Duration::from_millis(100), revoked(&mut rx, 1, 0))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn manual_resume_requires_fresh_automatic_pass_and_invalidates_old_tunnels() {
        let permit = Permit {
            exit: parse_exit("ip=8.8.8.8\nloc=GB", None).unwrap(),
            generation: 1,
            expires: Instant::now() + LEASE,
        };
        let mut state = GuardState::new(false);
        state.automatic = State::Open(permit);
        assert!(state.active().is_some());
        state.set_manual_lock(true);
        state.automatic = State::Open(permit);
        assert!(state.active().is_none());
        state.automatic = State::Closed("DNS failed".into());
        state.set_manual_lock(false);
        assert!(state.active().is_none());
        state.automatic = State::Open(permit);
        assert!(state.active().is_some());
        let (_tx, mut rx) = watch::channel(state);
        timeout(Duration::from_millis(100), revoked(&mut rx, 1, 0))
            .await
            .unwrap();
    }
}
