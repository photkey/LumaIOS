//! Maps `moq-net` send groups onto iroh QUIC stream urgencies using 16-tier dynamic reranking.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use iroh::endpoint;
use moq_net::transport::poll;

/// Number of dense rank tiers inside one send group.
const TIERS: i32 = 16;

/// Symmetric clamp for group priorities (`subscriber * 256 + publisher` fits comfortably inside).
const GROUP_PRIORITY_LIMIT: i64 = 1 << 20;

/// Urgency base for ungrouped (control) streams, strictly above every grouped stream urgency.
const UNGROUPED_BASE: i32 = 1 << 29;

/// Symmetric clamp for ungrouped priorities so every ungrouped urgency stays in `(2^28, 2^30)`.
const UNGROUPED_LIMIT: i64 = (1 << 28) - 1;

/// Returns the QUIC urgency of an ungrouped (control) stream at `priority`.
#[inline]
pub(crate) fn ungrouped(priority: i64) -> i32 {
    UNGROUPED_BASE + priority.clamp(-UNGROUPED_LIMIT, UNGROUPED_LIMIT) as i32
}

/// Returns the QUIC urgency of a stream at `tier` inside a group at `priority`.
#[inline]
pub(crate) fn grouped(priority: i64, tier: usize) -> i32 {
    let priority = priority.clamp(-GROUP_PRIORITY_LIMIT, GROUP_PRIORITY_LIMIT) as i32;
    let tier = i32::try_from(tier).unwrap_or(i32::MAX).min(TIERS - 1);
    priority * TIERS + (TIERS - 1 - tier)
}

/// Shared handle to a QUIC `SendStream` accessed by both its writer and its `IrohSendGroup`.
pub(crate) type SharedStream = Arc<Mutex<endpoint::SendStream>>;

#[inline]
pub(crate) fn lock_stream(stream: &SharedStream) -> MutexGuard<'_, endpoint::SendStream> {
    stream.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Two-level send scheduler over iroh's single-level `i32` stream urgency.
///
/// - Ungrouped control streams always stay above every group (`2^29 + p`).
/// - Grouped media streams rank by `16 * group_priority + (15 - tier)`, where `tier` is
///   the dense rank of the stream's order inside its group (newest/highest order = tier 0).
/// - `iroh 1` enables `send_fairness` unconditionally, so equal-urgency heads across
///   equal-priority groups share bandwidth round-robin while backfill tiers strictly yield
///   to live edges and control streams.
#[derive(Clone)]
pub struct IrohSendGroup {
    state: Arc<Mutex<GroupState>>,
}

impl std::fmt::Debug for IrohSendGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.lock();
        f.debug_struct("IrohSendGroup")
            .field("priority", &state.priority)
            .field("members", &state.members.len())
            .finish()
    }
}

#[derive(Debug)]
struct GroupState {
    priority: i64,
    next_id: u64,
    members: Vec<Member>,
}

#[derive(Debug)]
struct Member {
    id: u64,
    order: i64,
    stream: SharedStream,
    urgency: Option<i32>,
}

/// A stream's active membership inside an `IrohSendGroup`; dropping it reranks remaining streams.
#[derive(Debug)]
pub(crate) struct Membership {
    group: IrohSendGroup,
    id: u64,
}

impl IrohSendGroup {
    pub(crate) fn new(priority: i64) -> Self {
        Self {
            state: Arc::new(Mutex::new(GroupState {
                priority,
                next_id: 0,
                members: Vec::new(),
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, GroupState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn join(&self, stream: SharedStream, order: i64) -> Membership {
        let mut state = self.lock();
        let id = state.next_id;
        state.next_id += 1;
        state.members.push(Member {
            id,
            order,
            stream,
            urgency: None,
        });
        state.rerank();
        Membership {
            group: self.clone(),
            id,
        }
    }

    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }
}

impl poll::SendGroup for IrohSendGroup {
    fn set_priority(&mut self, priority: i64) {
        let mut state = self.lock();
        if state.priority != priority {
            state.priority = priority;
            state.rerank();
        }
    }
}

impl Membership {
    pub(crate) fn group(&self) -> &IrohSendGroup {
        &self.group
    }

    pub(crate) fn set_order(&self, order: i64) {
        let mut state = self.group.lock();
        if let Some(member) = state.members.iter_mut().find(|m| m.id == self.id) {
            member.order = order;
        }
        state.rerank();
    }
}

impl Drop for Membership {
    fn drop(&mut self) {
        let mut state = self.group.lock();
        state.members.retain(|m| m.id != self.id);
        state.rerank();
    }
}

impl GroupState {
    fn rerank(&mut self) {
        let n = self.members.len();
        if n == 0 {
            return;
        }
        let mut stack_buf = [0i64; 32];
        let heap_buf: Vec<i64>;
        let unique_orders: &[i64] = if n <= stack_buf.len() {
            for (dst, m) in stack_buf[..n].iter_mut().zip(&self.members) {
                *dst = m.order;
            }
            let slice = &mut stack_buf[..n];
            slice.sort_unstable_by(|a, b| b.cmp(a));
            let mut unique_len = 1usize;
            for i in 1..n {
                if slice[i] != slice[unique_len - 1] {
                    slice[unique_len] = slice[i];
                    unique_len += 1;
                }
            }
            &stack_buf[..unique_len]
        } else {
            let mut v: Vec<i64> = self.members.iter().map(|m| m.order).collect();
            v.sort_unstable_by(|a, b| b.cmp(a));
            v.dedup();
            heap_buf = v;
            &heap_buf
        };

        for member in &mut self.members {
            let tier = unique_orders
                .binary_search_by(|order| member.order.cmp(order))
                .unwrap_or_else(|tier| tier);
            let urgency = grouped(self.priority, tier);
            if member.urgency != Some(urgency) {
                let _ = lock_stream(&member.stream).set_priority(urgency);
                member.urgency = Some(urgency);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ungrouped_strictly_outranks_all_grouped_streams() {
        assert!(ungrouped(i64::MIN) > grouped(i64::MAX, 0));
        assert!(ungrouped(1) > ungrouped(0));
    }

    #[test]
    fn higher_group_outranks_every_tier_of_lower_group() {
        // Live (priority=10) tier 15 strictly beats backfill (priority=1) tier 0
        assert!(grouped(10, 15) > grouped(1, 0));
        assert!(grouped(1, TIERS as usize) > grouped(0, 0));
        assert!(grouped(3, 0) > grouped(3, 1));
        assert_eq!(grouped(3, (TIERS - 1) as usize), grouped(3, 999));
    }
}
