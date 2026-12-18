use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, ready};

use bytes::{Buf, Bytes};
use iroh::endpoint::{self, StoppedError, VarInt};
use kio::Waiter;
use moq_net::transport::poll::{Buffered, Chunks, SendOptions, SendStream};

use super::conn::{OpSlot, poll_op};
use super::error::IrohTransportError;
use super::group::{self, IrohSendGroup, Membership, SharedStream, lock_stream};

pub struct IrohSendStream {
    stream: SharedStream,
    priority: i64,
    membership: Option<Membership>,
    ended: bool,
    closed: OpSlot<Result<Option<VarInt>, StoppedError>>,
    stale_group_resets: Option<Arc<AtomicU64>>,
}

impl IrohSendStream {
    pub fn new(
        stream: endpoint::SendStream,
        options: SendOptions<'_, IrohSendGroup>,
        stale_group_resets: Option<Arc<AtomicU64>>,
    ) -> Self {
        let _ = stream.set_incremental(true);
        let stream = Arc::new(Mutex::new(stream));
        let membership = options
            .group
            .map(|group| group.join(Arc::clone(&stream), options.priority));
        let send = Self {
            stream,
            priority: options.priority,
            membership,
            ended: false,
            closed: OpSlot::default(),
            stale_group_resets,
        };
        if send.membership.is_none() {
            send.apply_ungrouped();
        }
        send
    }

    fn apply_ungrouped(&self) {
        let _ = lock_stream(&self.stream).set_priority(group::ungrouped(self.priority));
    }
}

impl Drop for IrohSendStream {
    fn drop(&mut self) {
        // Leave the send group first so queued peer streams immediately promote.
        self.membership = None;
        if !self.ended {
            let _ = lock_stream(&self.stream).reset(VarInt::from_u32(0));
        }
    }
}

impl SendStream for IrohSendStream {
    type Error = IrohTransportError;
    type Group = IrohSendGroup;
    type Offset = ();

    fn offset(&self) -> Self::Offset {}

    fn poll_write(&mut self, waiter: &Waiter, buf: &[u8]) -> Poll<Result<usize, Self::Error>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut stream = lock_stream(&self.stream);
        let mut cx = waiter.context();
        match Pin::new(&mut *stream).poll_write(&mut cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(IrohTransportError::from_write_error(&err))),
        }
    }

    fn poll_write_buf<B: Buf>(
        &mut self,
        waiter: &Waiter,
        buf: &mut B,
    ) -> Poll<Result<usize, Self::Error>> {
        let size = ready!(self.poll_write(waiter, buf.chunk()))?;
        buf.advance(size);
        Poll::Ready(Ok(size))
    }

    fn set_priority(&mut self, priority: i64) {
        self.priority = priority;
        match &self.membership {
            Some(membership) => membership.set_order(priority),
            None => self.apply_ungrouped(),
        }
    }

    fn set_group(&mut self, group: &Self::Group) {
        if self
            .membership
            .as_ref()
            .is_some_and(|membership| membership.group().same(group))
        {
            return;
        }
        self.membership = None;
        self.membership = Some(group.join(Arc::clone(&self.stream), self.priority));
    }

    fn finish(&mut self) -> Result<(), Self::Error> {
        self.ended = true;
        lock_stream(&self.stream)
            .finish()
            .map_err(|e| IrohTransportError::transport(e.to_string()))
    }

    fn reset(&mut self, code: u32) {
        self.ended = true;
        if code == moq_net::StreamError::Old.to_code()
            && let Some(ref counter) = self.stale_group_resets
        {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        let _ = lock_stream(&self.stream).reset(VarInt::from_u32(code));
    }

    fn reset_at(&mut self, _offset: &Self::Offset, code: u32) {
        self.reset(code);
    }

    fn poll_closed(&self, waiter: &Waiter) -> Poll<Result<(), Self::Error>> {
        poll_op(&self.closed, waiter, || {
            Box::pin(lock_stream(&self.stream).stopped())
        })
        .map(|stopped| match stopped {
            Ok(None) => Ok(()),
            Ok(Some(code)) => Err(IrohTransportError {
                message: format!("stream stopped by peer: {code}"),
                close_kind: moq_net::transport::CloseKind::Transport,
                session_error: None,
                stream_error: Some(code.into_inner() as u32),
            }),
            Err(err) => Err(IrohTransportError::from_stopped_error(&err)),
        })
    }
}

/// Zero-copy `moq-net` receive chunk adapter backed directly by `iroh::endpoint::RecvStream::read_chunk`.
pub struct IrohRecvChunks {
    stream: endpoint::RecvStream,
    stopped: bool,
}

impl IrohRecvChunks {
    pub fn new(stream: endpoint::RecvStream) -> Buffered<Self> {
        Buffered::new(Self {
            stream,
            stopped: false,
        })
    }
}

impl Chunks for IrohRecvChunks {
    type Error = IrohTransportError;

    fn poll_read_chunk(
        &mut self,
        waiter: &Waiter,
        max: usize,
    ) -> Poll<Result<Option<Bytes>, Self::Error>> {
        if self.stopped {
            return Poll::Ready(Ok(None));
        }
        if max == 0 {
            return Poll::Ready(Ok(Some(Bytes::new())));
        }
        // `RecvStream::read_chunk` is cancel-safe and returns zero-copy `Bytes` straight from noq buffers.
        let read = pin!(self.stream.read_chunk(max));
        let mut cx = waiter.context();
        match read.poll(&mut cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(opt)) => Poll::Ready(Ok(opt)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(IrohTransportError::from_read_error(&err))),
        }
    }

    fn stop(&mut self, code: u32) {
        self.stopped = true;
        let _ = self.stream.stop(VarInt::from_u32(code));
    }
}

pub type IrohRecvStream = Buffered<IrohRecvChunks>;
