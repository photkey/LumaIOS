use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::{self, Connection, ConnectionError, ConnectionStats, PathStats};
use kio::{Bridge, Waiter};
use moq_net::bandwidth::Rate;
use moq_net::transport::poll::{BiStreams, SendOptions, Session as PollSession};
use moq_net::transport::{Address, Metrics, Probe, Wire};

use super::error::IrohTransportError;
use super::group::IrohSendGroup;
use super::rate::{RateHandle, RateShared};
use super::stream::{IrohRecvChunks, IrohRecvStream, IrohSendStream};

/// A stored boxed operation future shared across pollers via `kio::Bridge`.
pub(crate) type OpFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// An in-flight async operation slot (idle when `None`) bridged directly into `kio::Waiter`
/// with zero background tasks or channel hops.
pub(crate) type OpSlot<T> = Bridge<Option<OpFuture<T>>>;

/// Polls the operation stored in `slot`, lazily starting it via `start` when idle.
pub(crate) fn poll_op<T>(
    slot: &OpSlot<T>,
    waiter: &Waiter,
    start: impl FnOnce() -> OpFuture<T>,
) -> Poll<T> {
    slot.poll(waiter, |slot, cx| {
        let op = slot.get_or_insert_with(start);
        let output = ready!(op.as_mut().poll(cx));
        *slot = None;
        Poll::Ready(output)
    })
}

type IrohBi = (endpoint::SendStream, endpoint::RecvStream);

struct IrohMetrics {
    stats: ConnectionStats,
    path: Option<PathStats>,
    estimate: Option<Rate>,
}

impl Metrics for IrohMetrics {
    fn bytes_lost(&self) -> Option<u64> {
        Some(self.stats.lost_bytes)
    }

    fn packets_sent(&self) -> Option<u64> {
        Some(self.stats.udp_tx.datagrams)
    }

    fn packets_received(&self) -> Option<u64> {
        Some(self.stats.udp_rx.datagrams)
    }

    fn packets_lost(&self) -> Option<u64> {
        Some(self.stats.lost_packets)
    }

    fn rtt(&self) -> Option<Duration> {
        self.path.map(|p| p.rtt)
    }

    fn estimated_send_rate(&self) -> Option<Rate> {
        self.estimate
    }
}

/// Zero-task `moq-net` poll session bridged directly over an `iroh::endpoint::Connection`.
pub struct IrohSession {
    conn: Connection,
    accept_uni: OpSlot<Result<endpoint::RecvStream, ConnectionError>>,
    accept_bi: OpSlot<Result<IrohBi, ConnectionError>>,
    open_uni: OpSlot<Result<endpoint::SendStream, ConnectionError>>,
    open_bi: OpSlot<Result<IrohBi, ConnectionError>>,
    recv_datagram: OpSlot<Result<Bytes, ConnectionError>>,
    closed: OpSlot<ConnectionError>,
    wire: Wire,
    rate: Arc<RateShared>,
}

impl IrohSession {
    pub fn new(conn: Connection) -> Self {
        let rate = Arc::new(RateShared::new(conn.clone()));
        Self {
            conn,
            accept_uni: OpSlot::default(),
            accept_bi: OpSlot::default(),
            open_uni: OpSlot::default(),
            open_bi: OpSlot::default(),
            recv_datagram: OpSlot::default(),
            closed: OpSlot::default(),
            wire: Wire::new(),
            rate,
        }
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    #[must_use]
    pub fn rate(&self) -> RateHandle {
        self.rate.handle()
    }

    fn start<T, F>(&self, op: fn(Connection) -> F) -> impl FnOnce() -> OpFuture<T> + '_
    where
        F: Future<Output = T> + Send + 'static,
    {
        move || Box::pin(op(self.conn.clone()))
    }
}

impl PollSession for IrohSession {
    type SendStream = IrohSendStream;
    type RecvStream = IrohRecvStream;
    type Error = IrohTransportError;

    fn poll_accept_uni(&self, waiter: &Waiter) -> Poll<Result<Self::RecvStream, Self::Error>> {
        let start = self.start(|conn| async move { conn.accept_uni().await });
        poll_op(&self.accept_uni, waiter, start)
            .map_ok(IrohRecvChunks::new)
            .map_err(|e| IrohTransportError::from_connection_error(&e))
    }

    fn poll_accept_bi(&self, waiter: &Waiter) -> Poll<Result<BiStreams<Self>, Self::Error>> {
        let start = self.start(|conn| async move { conn.accept_bi().await });
        poll_op(&self.accept_bi, waiter, start)
            .map_ok(|(send, recv)| {
                (
                    IrohSendStream::new(
                        send,
                        SendOptions::default(),
                        Some(Arc::clone(&self.rate.stale_group_resets)),
                    ),
                    IrohRecvChunks::new(recv),
                )
            })
            .map_err(|e| IrohTransportError::from_connection_error(&e))
    }

    fn poll_open_uni(
        &self,
        waiter: &Waiter,
        options: SendOptions<'_, IrohSendGroup>,
    ) -> Poll<Result<Self::SendStream, Self::Error>> {
        let start = self.start(|conn| async move { conn.open_uni().await });
        poll_op(&self.open_uni, waiter, start)
            .map_ok(|send| {
                IrohSendStream::new(
                    send,
                    options,
                    Some(Arc::clone(&self.rate.stale_group_resets)),
                )
            })
            .map_err(|e| IrohTransportError::from_connection_error(&e))
    }

    fn poll_open_bi(
        &self,
        waiter: &Waiter,
        options: SendOptions<'_, IrohSendGroup>,
    ) -> Poll<Result<BiStreams<Self>, Self::Error>> {
        let start = self.start(|conn| async move { conn.open_bi().await });
        poll_op(&self.open_bi, waiter, start)
            .map_ok(|(send, recv)| {
                (
                    IrohSendStream::new(
                        send,
                        options,
                        Some(Arc::clone(&self.rate.stale_group_resets)),
                    ),
                    IrohRecvChunks::new(recv),
                )
            })
            .map_err(|e| IrohTransportError::from_connection_error(&e))
    }

    fn send_group(&self, priority: i64) -> Option<IrohSendGroup> {
        Some(IrohSendGroup::new(priority))
    }

    fn send_datagram(
        &self,
        payload: Bytes,
        _options: SendOptions<'_, IrohSendGroup>,
    ) -> Result<(), Self::Error> {
        self.conn
            .send_datagram(payload)
            .map_err(|e| IrohTransportError::from_send_datagram_error(&e))
    }

    fn poll_recv_datagram(&self, waiter: &Waiter) -> Poll<Result<Bytes, Self::Error>> {
        let start = self.start(|conn| async move { conn.read_datagram().await });
        poll_op(&self.recv_datagram, waiter, start)
            .map_err(|e| IrohTransportError::from_connection_error(&e))
    }

    fn max_datagram_size(&self) -> usize {
        self.conn.max_datagram_size().unwrap_or(0)
    }

    fn protocol(&self) -> Option<&str> {
        std::str::from_utf8(self.conn.alpn()).ok()
    }

    fn address(&self) -> Address {
        Address::Setup
    }

    fn close(&self, code: u32, reason: &str) {
        if self.conn.close_reason().is_some() {
            return;
        }
        self.conn
            .close(endpoint::VarInt::from_u32(code), reason.as_bytes());
    }

    fn poll_closed(&self, waiter: &Waiter) -> Poll<Self::Error> {
        let start = self.start(|conn| async move { conn.closed().await });
        poll_op(&self.closed, waiter, start)
            .map(|err| IrohTransportError::from_connection_error(&err))
    }

    fn metrics(&self) -> impl Metrics {
        let stats = self.conn.stats();
        self.wire.set_sent_bytes(stats.udp_tx.bytes);
        self.wire.set_received_bytes(stats.udp_rx.bytes);
        self.wire.set_lost_bytes(stats.lost_bytes);
        let paths = self.conn.paths();
        let path = paths
            .iter()
            .find(|p| p.is_selected())
            .or_else(|| paths.iter().next())
            .map(|p| p.stats());
        let estimate = self.rate.sample(Instant::now()).estimate;
        IrohMetrics {
            stats,
            path,
            estimate,
        }
    }

    fn probe(&self) -> Option<Probe> {
        Some(self.rate.probe.clone())
    }

    fn wire(&self) -> Option<Wire> {
        Some(self.wire.clone())
    }
}
