#![forbid(unsafe_code)]

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayUrl, TransportAddr};
use moq_net::Reconnect;
use moq_net::reconnect::{self, Action, Attempt, Verdict};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};
use url::Url;

use crate::crypto::jitter_duration;
use crate::protocol::{ALPN_MOQ, ClientError, MOQ_HANDSHAKE_TIMEOUT, moq_versions, peer_node_id};
use crate::transport_iroh::{
    IrohSession, RateController, RateRegistration, inspect_connection_path,
};

/// Minimum duration a relay session must stay established before outer supervision backoff resets.
const STABLE_SESSION: Duration = Duration::from_secs(10);
/// Dial timeout for single-hop `iroh://` QUIC relay (`UDP 39411` + `TCP 3340` fallback).
const IROH_DIAL_TIMEOUT: Duration = Duration::from_secs(8);

/// Configuration for connecting a desktop host or mobile client to a `luma-relay` node over `iroh`.
#[derive(Clone, Debug)]
pub struct RelayLinkConfig {
    pub url: String,
    pub token: String,
    /// Canonical namespace prefix (`luma/{host_ns}`) carried in the MoQ SETUP path for relay scoping.
    pub scope_prefix: String,
    pub cost: u64,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
}

impl RelayLinkConfig {
    pub fn new(
        url: impl Into<String>,
        token: impl Into<String>,
        scope_prefix: impl Into<String>,
    ) -> Self {
        Self {
            url: url.into(),
            token: token.into(),
            scope_prefix: scope_prefix.into(),
            cost: 10,
            backoff_initial: Duration::from_millis(500),
            backoff_max: Duration::from_secs(15),
        }
    }
}

/// Handle to a background pure-`iroh` MoQ relay link task driven by `moq_net::Reconnect`.
pub struct RelayLinkHandle {
    pub url: String,
    connected: Arc<AtomicBool>,
    rtt_us: Arc<AtomicU64>,
    shutdown: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl RelayLinkHandle {
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    pub fn rtt_ms(&self) -> Option<u32> {
        let us = self.rtt_us.load(Ordering::Acquire);
        (us > 0).then_some((us / 1000) as u32)
    }

    pub fn rtt_us_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.rtt_us)
    }

    pub async fn shutdown(mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for RelayLinkHandle {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Parses `[iroh://]<endpoint_id>[?addr=<ip:port>&addr=<ip2:port>&relay=<url>]` into an `EndpointAddr`.
pub fn parse_iroh_relay_addr(raw: &str) -> Result<EndpointAddr, ClientError> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("iroh://").unwrap_or(trimmed);
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let (before_query, query_opt) = match without_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (without_frag, None),
    };
    let host_part = before_query
        .split('/')
        .next()
        .unwrap_or(before_query)
        .trim();
    let relay_id = host_part
        .parse::<EndpointId>()
        .map_err(|e| ClientError::InvalidConfig(format!("invalid iroh relay endpoint id: {e}")))?;
    let mut addr = EndpointAddr::new(relay_id);
    if let Some(query) = query_opt {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let val = v.trim();
                match k.trim() {
                    "addr" | "ip" => {
                        if let Ok(sa) = val.parse::<SocketAddr>() {
                            addr.addrs.insert(TransportAddr::Ip(sa));
                        }
                    }
                    "relay" => {
                        if let Ok(rurl) = RelayUrl::from_str(val) {
                            addr.addrs.insert(TransportAddr::Relay(rurl));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(addr)
}

/// Custom `moq_net::reconnect::Target` preserving `EndpointAddr` multi-IP & `iroh-relay` TCP `:3340`
/// hints while allowing seamless `GOAWAY` redirects to another `iroh://<endpoint_id>` URI.
#[derive(Clone, Debug)]
struct IrohRelayTarget {
    url: Url,
    addr: Result<EndpointAddr, String>,
}

fn normalize_scope_path(scope_prefix: &str) -> Result<String, ClientError> {
    let trimmed = scope_prefix.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Err(ClientError::InvalidConfig(
            "relay scope_prefix must be non-empty".to_string(),
        ));
    }
    Ok(format!("/{trimmed}"))
}

impl IrohRelayTarget {
    fn parse_initial(raw: &str, scope_path: &str) -> Result<Self, ClientError> {
        let trimmed = raw.trim();
        if !trimmed.starts_with("iroh://") {
            return Err(ClientError::InvalidConfig(format!(
                "unsupported relay scheme in '{trimmed}': expected iroh://<endpoint_id>"
            )));
        }
        let addr = parse_iroh_relay_addr(trimmed)?;
        let mut clean_url = Url::parse(&format!("iroh://{}/", addr.id))
            .map_err(|e| ClientError::InvalidConfig(format!("invalid iroh relay url: {e}")))?;
        clean_url.set_path(scope_path);
        Ok(Self {
            url: clean_url,
            addr: Ok(addr),
        })
    }
}

impl From<Url> for IrohRelayTarget {
    fn from(mut url: Url) -> Self {
        let addr = if url.scheme() == "iroh" {
            parse_iroh_relay_addr(url.as_str()).map_err(|e| e.to_string())
        } else {
            Err(format!(
                "unsupported GOAWAY redirect scheme '{}'",
                url.scheme()
            ))
        };
        url.set_query(None);
        url.set_fragment(None);
        Self { url, addr }
    }
}

impl reconnect::Target for IrohRelayTarget {
    fn url(&self) -> &Url {
        &self.url
    }

    fn fixed(&self) -> bool {
        false
    }
}

#[derive(Clone, Debug)]
enum RelayLinkFailure {
    Dial(String),
    Moq(moq_net::Error),
    Policy(reconnect::Failure),
}

impl fmt::Display for RelayLinkFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dial(msg) => f.write_str(msg),
            Self::Moq(err) => fmt::Display::fmt(err, f),
            Self::Policy(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl From<reconnect::Failure> for RelayLinkFailure {
    fn from(value: reconnect::Failure) -> Self {
        Self::Policy(value)
    }
}

impl From<moq_net::Error> for RelayLinkFailure {
    fn from(value: moq_net::Error) -> Self {
        Self::Moq(value)
    }
}

struct DialedRelay {
    session: moq_net::Session,
    driver: moq_net::Driver,
    connection: Connection,
    rate_reg: Option<RateRegistration>,
}

type DialingFuture =
    Pin<Box<dyn Future<Output = Result<DialedRelay, (RelayLinkFailure, Verdict)>> + Send>>;

fn handshake_verdict(err: &moq_net::Error) -> Verdict {
    match err {
        moq_net::Error::Expired
        | moq_net::Error::Stream(moq_net::StreamError::Unauthorized)
        | moq_net::Error::Session(
            moq_net::SessionError::Unauthorized | moq_net::SessionError::Expired,
        ) => Verdict::Settled,
        _ => Verdict::Retry,
    }
}

fn build_policy_config(cfg: &RelayLinkConfig) -> reconnect::Config {
    let initial = cfg.backoff_initial.max(Duration::from_millis(100));
    let max = cfg.backoff_max.max(initial);
    let mut policy = reconnect::Config::default();
    policy.backoff.initial = initial;
    policy.backoff.max = Some(max);
    policy.backoff.healthy = STABLE_SESSION;
    policy.backoff.timeout = None;
    policy.restart = reconnect::Restart::Redial;
    policy.timeout = Some(IROH_DIAL_TIMEOUT + MOQ_HANDSHAKE_TIMEOUT);
    policy
}

#[cfg(feature = "host")]
pub(crate) fn validate_relay_url(raw: &str) -> Result<(), ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("disabled") {
        return Ok(());
    }
    IrohRelayTarget::parse_initial(trimmed, "/luma/0000000000000000").map(|_| ())
}

/// Spawns a permanent self-healing background task maintaining a cost-weighted MoQ link to `luma-relay`
/// over `iroh` (`UDP 39411` primary + `TCP 3340` automatic `iroh-relay` fallback) with seamless `GOAWAY` migration.
pub fn spawn_relay_link(
    config: RelayLinkConfig,
    endpoint: Endpoint,
    publish: Option<moq_net::origin::Consumer>,
    subscribe: Option<moq_net::origin::Producer>,
    rate_ctrl: Option<Arc<RateController>>,
    parent_shutdown: CancellationToken,
) -> Result<RelayLinkHandle, ClientError> {
    let scope_path = normalize_scope_path(&config.scope_prefix)?;
    let target = IrohRelayTarget::parse_initial(&config.url, &scope_path)?;
    let connected = Arc::new(AtomicBool::new(false));
    let rtt_us = Arc::new(AtomicU64::new(0));
    let connected_task = Arc::clone(&connected);
    let rtt_task = Arc::clone(&rtt_us);
    let shutdown = parent_shutdown.child_token();
    let shutdown_task = shutdown.clone();
    let url_clone = config.url.clone();

    let task = tokio::spawn(async move {
        run_iroh_relay_supervisor(
            endpoint,
            target,
            config,
            publish,
            subscribe,
            rate_ctrl,
            connected_task,
            rtt_task,
            shutdown_task,
        )
        .await;
    });

    Ok(RelayLinkHandle {
        url: url_clone,
        connected,
        rtt_us,
        shutdown,
        task: Some(task),
    })
}

struct IrohUplinkRunner {
    endpoint: Endpoint,
    base_client: moq_net::Client,
    scope_path: String,
    rate_ctrl: Option<Arc<RateController>>,
    connected: Arc<AtomicBool>,
    rtt_us: Arc<AtomicU64>,
    live_conn: Arc<Mutex<Option<Connection>>>,
    pending_conn: Option<Connection>,
    drivers: JoinSet<()>,
    established_at: Option<Instant>,
}

impl Drop for IrohUplinkRunner {
    fn drop(&mut self) {
        self.close_tracked_conns(b"relay_drop");
        self.drivers.abort_all();
    }
}

impl IrohUplinkRunner {
    fn close_tracked_conns(&mut self, reason: &[u8]) {
        if let Some(conn) = self.pending_conn.take()
            && conn.close_reason().is_none()
        {
            conn.close(0u32.into(), reason);
        }
        if let Some(conn) = self
            .live_conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            && conn.close_reason().is_none()
        {
            conn.close(0u32.into(), reason);
        }
    }

    fn on_connected(
        &mut self,
        policy: &mut Reconnect<IrohRelayTarget, RelayLinkFailure>,
        dialed: DialedRelay,
    ) {
        let DialedRelay {
            session,
            driver,
            connection,
            rate_reg,
        } = dialed;
        while self.drivers.try_join_next().is_some() {}
        self.drivers.spawn(async move {
            let _reg = rate_reg;
            let _ = moq_net::clock::run(driver).await;
        });
        if let Some(prev) = self.pending_conn.replace(connection)
            && prev.close_reason().is_none()
        {
            prev.close(0u32.into(), b"relay_replaced");
        }
        policy.connected(kio::clock::now(), session);
    }

    fn on_established(&mut self) {
        self.established_at = Some(Instant::now());
        if let Some(conn) = self.pending_conn.take() {
            let (_, init_rtt) = inspect_connection_path(&conn, Some(&self.endpoint));
            self.rtt_us.store(init_rtt, Ordering::Release);
            let relay_id = conn.remote_id();
            *self.live_conn.lock().unwrap_or_else(|e| e.into_inner()) = Some(conn);
            info!(
                relay = %relay_id,
                rtt_ms = init_rtt / 1000,
                "iroh relay MoQ session established"
            );
        }
        self.connected.store(true, Ordering::Release);
    }

    fn on_offline(&mut self) {
        self.pending_conn = None;
        *self.live_conn.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.connected.store(false, Ordering::Release);
        self.rtt_us.store(0, Ordering::Release);
    }

    async fn close_all(&mut self, policy: &Reconnect<IrohRelayTarget, RelayLinkFailure>) {
        self.connected.store(false, Ordering::Release);
        self.rtt_us.store(0, Ordering::Release);
        if let Some(sess) = policy.session() {
            sess.abort(moq_net::Error::Session(moq_net::SessionError::Cancel));
        }
        if let Some((pred, _)) = policy.predecessor() {
            pred.abort(moq_net::Error::Session(moq_net::SessionError::Cancel));
        }
        let drain = tokio::time::timeout(Duration::from_millis(500), async {
            while self.drivers.join_next().await.is_some() {}
        })
        .await;
        if drain.is_err() {
            self.drivers.abort_all();
        }
        // Keep tracked connections live until after drain so even cancelling `close_all` mid-await
        // triggers `Drop` to close them, and ensure explicit QUIC close when no policy session ran.
        self.close_tracked_conns(b"relay_shutdown");
    }

    async fn drive_policy(
        &mut self,
        policy: &mut Reconnect<IrohRelayTarget, RelayLinkFailure>,
    ) -> Result<(), RelayLinkFailure> {
        let mut dial: Option<DialingFuture> = None;
        let mut timer: Option<kio::clock::Sleep> = None;
        loop {
            let action = kio::wait(|waiter| {
                loop {
                    if let Some(pending) = dial.as_mut()
                        && let Poll::Ready(result) = waiter.poll_future(pending.as_mut())
                    {
                        dial = None;
                        match result {
                            Ok(dialed) => self.on_connected(policy, dialed),
                            Err((err, verdict)) => policy.failed(kio::clock::now(), err, verdict),
                        }
                    }
                    let at = match policy.poll(kio::clock::now(), waiter) {
                        Action::Wait(Some(at)) => at,
                        Action::Wait(None) => return Poll::Pending,
                        action => return Poll::Ready(action),
                    };
                    let sleep = timer.get_or_insert_with(|| kio::clock::sleep_until(at));
                    if sleep.deadline() != at {
                        sleep.reset(at);
                    }
                    if waiter.poll_future(Pin::new(sleep)).is_pending() {
                        return Poll::Pending;
                    }
                }
            })
            .await;

            match action {
                Action::Dial(attempt) => {
                    dial = Some(Box::pin(dial_relay_attempt(
                        self.endpoint.clone(),
                        self.base_client.clone(),
                        self.scope_path.clone(),
                        self.rate_ctrl.clone(),
                        attempt,
                    )));
                }
                Action::Abandon => {
                    dial = None;
                }
                Action::Established(_) => {
                    self.on_established();
                }
                Action::Migrating => {
                    info!("iroh relay sent GOAWAY; migrating seamlessly while predecessor drains");
                }
                Action::Retired => {
                    debug!("draining predecessor relay session retired cleanly");
                }
                Action::Offline(err) => {
                    if let Some(ref e) = err {
                        debug!("iroh relay session went offline: {e}");
                    }
                    self.on_offline();
                }
                Action::Retrying(err) => {
                    debug!("iroh relay dial retrying: {err}");
                }
                Action::Probe(_) | Action::Wait(_) => {}
                Action::Done(res) => return res,
            }
        }
    }
}

async fn dial_relay_attempt(
    endpoint: Endpoint,
    base_client: moq_net::Client,
    scope_path: String,
    rate_ctrl: Option<Arc<RateController>>,
    attempt: Attempt<IrohRelayTarget>,
) -> Result<DialedRelay, (RelayLinkFailure, Verdict)> {
    let relay_addr = attempt
        .target()
        .addr
        .clone()
        .map_err(|msg| (RelayLinkFailure::Dial(msg), Verdict::Unusable))?;
    let relay_id = relay_addr.id;

    let conn = match tokio::time::timeout(IROH_DIAL_TIMEOUT, endpoint.connect(relay_addr, ALPN_MOQ))
        .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(err)) => {
            return Err((
                RelayLinkFailure::Dial(format!("iroh relay dial failed: {err}")),
                Verdict::Retry,
            ));
        }
        Err(_) => {
            return Err((
                RelayLinkFailure::Dial("iroh relay dial timed out".to_string()),
                Verdict::Retry,
            ));
        }
    };

    let iroh_sess = IrohSession::new(conn.clone());
    let rate_reg = rate_ctrl.as_ref().map(|rc| rc.register(iroh_sess.rate()));
    let mut client = attempt
        .client(&base_client)
        .with_peer_node(peer_node_id(&relay_id));
    if client
        .url()
        .is_some_and(|u| u.path().trim_matches('/').is_empty())
        && let Some(mut scoped_url) = client.url().cloned()
    {
        scoped_url.set_path(&scope_path);
        client = client.with_url(scoped_url);
    }

    let (session, driver) = match tokio::time::timeout(
        MOQ_HANDSHAKE_TIMEOUT,
        client.connect(moq_net::clock::Instant::now(), iroh_sess),
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            let verdict = handshake_verdict(&err);
            return Err((RelayLinkFailure::Moq(err), verdict));
        }
        Err(_) => {
            return Err((
                RelayLinkFailure::Moq(moq_net::Error::Timeout),
                Verdict::Retry,
            ));
        }
    };

    Ok(DialedRelay {
        session,
        driver,
        connection: conn,
        rate_reg,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal relay supervisor entry wires all owned channel handles once"
)]
async fn run_iroh_relay_supervisor(
    endpoint: Endpoint,
    target: IrohRelayTarget,
    config: RelayLinkConfig,
    publish: Option<moq_net::origin::Consumer>,
    subscribe: Option<moq_net::origin::Producer>,
    rate_ctrl: Option<Arc<RateController>>,
    connected: Arc<AtomicBool>,
    rtt_us: Arc<AtomicU64>,
    shutdown: CancellationToken,
) {
    let mut base_client = moq_net::Client::new()
        .with_versions(moq_versions())
        .with_cost(config.cost.max(1));
    if let Some(pub_origin) = publish {
        base_client = base_client.with_publisher(pub_origin);
    }
    if let Some(sub_origin) = subscribe {
        base_client =
            base_client.with_subscriber(sub_origin.with_link(moq_net::origin::Link::Upstream));
    }
    if let Some(ref rc) = rate_ctrl {
        base_client = base_client.with_allocator(rc.allocator());
    }
    if !config.token.is_empty() {
        base_client = base_client.with_token(moq_net::setup::Token {
            kind: moq_net::setup::Token::OUT_OF_BAND,
            value: config.token.as_bytes().to_vec(),
        });
    }

    let live_conn: Arc<Mutex<Option<Connection>>> = Arc::new(Mutex::new(None));
    let rtt_sampler_conn = Arc::clone(&live_conn);
    let rtt_sampler_ep = endpoint.clone();
    let rtt_sampler_out = Arc::clone(&rtt_us);
    let rtt_sampler_stop = shutdown.clone();
    let rtt_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = rtt_sampler_stop.cancelled() => break,
                _ = tick.tick() => {
                    let conn_opt = rtt_sampler_conn.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    if let Some(conn) = conn_opt {
                        let (_, cur_rtt) = inspect_connection_path(&conn, Some(&rtt_sampler_ep));
                        rtt_sampler_out.store(cur_rtt, Ordering::Release);
                    }
                }
            }
        }
    });

    let scope_path = normalize_scope_path(&config.scope_prefix).unwrap_or_else(|_| "/".to_string());
    let mut runner = IrohUplinkRunner {
        endpoint,
        base_client,
        scope_path,
        rate_ctrl,
        connected: Arc::clone(&connected),
        rtt_us: Arc::clone(&rtt_us),
        live_conn,
        pending_conn: None,
        drivers: JoinSet::new(),
        established_at: None,
    };

    let policy_cfg = build_policy_config(&config);
    let mut backoff = config.backoff_initial.max(Duration::from_millis(100));

    loop {
        if shutdown.is_cancelled() {
            break;
        }
        let mut policy = Reconnect::new(policy_cfg, vec![target.clone()], kio::clock::now())
            .expect("single valid target and nonzero healthy threshold");

        let ended = tokio::select! {
            _ = shutdown.cancelled() => None,
            res = runner.drive_policy(&mut policy) => Some(res),
        };
        let Some(ended) = ended else {
            runner.close_all(&policy).await;
            break;
        };

        runner.close_all(&policy).await;
        if let Err(err) = ended {
            debug!("iroh relay policy run exited ({err}); restarting after backoff");
        }
        if runner
            .established_at
            .take()
            .is_some_and(|at| at.elapsed() >= STABLE_SESSION)
        {
            backoff = config.backoff_initial.max(Duration::from_millis(100));
        }

        tokio::select! {
            _ = shutdown.cancelled() => {
                runner.close_all(&policy).await;
                break;
            }
            _ = tokio::time::sleep(jitter_duration(backoff)) => {}
        }
        backoff = (backoff * 2).min(config.backoff_max.max(backoff));
    }

    rtt_task.abort();
    let _ = rtt_task.await;
    connected.store(false, Ordering::Release);
    rtt_us.store(0, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn uplink_runner_close_all_and_drop_explicitly_close_peer_connections() {
        let server_ep = crate::transport_iroh::bind_client_endpoint_on_port(
            None,
            vec![ALPN_MOQ.to_vec()],
            iroh::RelayMode::Disabled,
            None,
            true,
        )
        .await
        .expect("server ep");
        let client_ep = crate::transport_iroh::bind_client_endpoint_on_port(
            None,
            vec![ALPN_MOQ.to_vec()],
            iroh::RelayMode::Disabled,
            None,
            true,
        )
        .await
        .expect("client ep");
        let server_addr = server_ep.addr();
        let relay_url = format!("iroh://{}?addr=127.0.0.1:39411", server_ep.id());
        let relay_target =
            IrohRelayTarget::parse_initial(&relay_url, "/").expect("valid relay target");
        let policy_cfg = build_policy_config(&RelayLinkConfig::new(&relay_url, "", "/"));

        let open_pair = || {
            let s_ep = server_ep.clone();
            let c_ep = client_ep.clone();
            let addr = server_addr.clone();
            async move {
                let accept_task = tokio::spawn(async move {
                    let inc = s_ep.accept().await.expect("incoming");
                    inc.await.expect("server conn")
                });
                let c_conn = c_ep.connect(addr, ALPN_MOQ).await.expect("client connect");
                let s_conn = accept_task.await.expect("accept join");
                (c_conn, s_conn)
            }
        };

        // 1. close_all must explicitly close pending_conn and live_conn even when policy has no active session.
        let (c_pending, s_pending) = open_pair().await;
        let (c_live, s_live) = open_pair().await;
        let mut runner = IrohUplinkRunner {
            endpoint: client_ep.clone(),
            base_client: moq_net::Client::new(),
            scope_path: "/".to_string(),
            rate_ctrl: None,
            connected: Arc::new(AtomicBool::new(true)),
            rtt_us: Arc::new(AtomicU64::new(5_000)),
            live_conn: Arc::new(Mutex::new(Some(c_live))),
            pending_conn: Some(c_pending),
            drivers: JoinSet::new(),
            established_at: None,
        };
        let policy = Reconnect::new(policy_cfg, vec![relay_target], kio::clock::now())
            .expect("valid reconnect policy");
        runner.close_all(&policy).await;
        assert!(!runner.connected.load(Ordering::Acquire));
        assert_eq!(runner.rtt_us.load(Ordering::Acquire), 0);
        let _ = tokio::time::timeout(Duration::from_secs(2), s_pending.closed())
            .await
            .expect("close_all must close pending_conn promptly");
        let _ = tokio::time::timeout(Duration::from_secs(2), s_live.closed())
            .await
            .expect("close_all must close live_conn promptly");

        // 2. Drop without close_all must also close tracked connections promptly.
        let (c_drop, s_drop) = open_pair().await;
        *runner.live_conn.lock().unwrap_or_else(|e| e.into_inner()) = Some(c_drop);
        drop(runner);
        let _ = tokio::time::timeout(Duration::from_secs(2), s_drop.closed())
            .await
            .expect("Drop must close live_conn promptly");

        client_ep.close().await;
        server_ep.close().await;
    }
}
