use futures_util::StreamExt;
use slab::Slab;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio_util::time::DelayQueue;
use tokio_util::time::delay_queue::Key as DelayKey;

const EMPTY_SLOT: u32 = u32::MAX;

/// Metadata for a single in-flight SMPP PDU tracked by [`Window`].
pub struct InFlight<T> {
    pub seq: u32,
    pub payload: T,
    delay_key: DelayKey,
}

/// High-throughput `O(1)` SMPP in-flight window.
///
/// Backed by:
/// - A pre-allocated [`Slab<InFlight<T>>`] for zero-allocation in-flight storage.
/// - A power-of-two `Vec<u32>` sequence ring (linear probing with backward-shift deletion)
///   mapping `sequence_number -> slab_key` in `O(1)`.
/// - A single [`DelayQueue<usize>`] timeout wheel (zero per-PDU timer tasks).
pub struct Window<T> {
    max_window: usize,
    slab: Slab<InFlight<T>>,
    seq_ring: Vec<u32>,
    mask: usize,
    timeouts: DelayQueue<usize>,
    next_seq: u32,
}

impl<T> Window<T> {
    pub fn new(max_window: usize) -> Self {
        let max_window = max_window.max(1);
        // Load factor <= 0.5 ensures O(1) lookup with ~1 probe on average.
        let ring_len = (max_window.saturating_mul(2)).next_power_of_two().max(4);
        Self {
            max_window,
            slab: Slab::with_capacity(max_window),
            seq_ring: vec![EMPTY_SLOT; ring_len],
            mask: ring_len - 1,
            timeouts: DelayQueue::with_capacity(max_window),
            next_seq: 1,
        }
    }

    /// Allocates the next unsigned 32-bit SMPP sequence number (`1..=u32::MAX`, never `0`).
    pub fn next_sequence(&mut self) -> u32 {
        let seq = self.next_seq;
        self.next_seq = if seq == u32::MAX { 1 } else { seq + 1 };
        seq
    }

    pub fn len(&self) -> usize {
        self.slab.len()
    }

    pub fn capacity(&self) -> usize {
        self.max_window
    }

    pub fn is_empty(&self) -> bool {
        self.slab.is_empty()
    }

    pub fn is_full(&self) -> bool {
        self.slab.len() >= self.max_window
    }

    /// Inserts an in-flight entry with the given `seq` and response timeout.
    ///
    /// Returns `Err(payload)` if the window is full or `seq` is already in-flight.
    pub fn insert(&mut self, seq: u32, payload: T, timeout: Duration) -> Result<(), T> {
        if self.is_full() || self.find_slot(seq).is_some() {
            return Err(payload);
        }

        let entry = self.slab.vacant_entry();
        let slab_key = entry.key();
        let delay_key = self.timeouts.insert(slab_key, timeout);
        entry.insert(InFlight {
            seq,
            payload,
            delay_key,
        });

        let mut idx = (seq as usize) & self.mask;
        while self.seq_ring[idx] != EMPTY_SLOT {
            idx = (idx + 1) & self.mask;
        }
        self.seq_ring[idx] = slab_key as u32;
        Ok(())
    }

    /// Completes an in-flight entry by `sequence_number`, cancelling its timeout in `O(1)`.
    pub fn complete(&mut self, seq: u32) -> Option<T> {
        let slot = self.find_slot(seq)?;
        let slab_key = self.seq_ring[slot] as usize;
        self.remove_slot(slot);
        let in_flight = self.slab.remove(slab_key);
        self.timeouts.remove(&in_flight.delay_key);
        Some(in_flight.payload)
    }

    /// Polls the timeout wheel for the next expired in-flight entry.
    pub fn poll_expired(&mut self, cx: &mut Context<'_>) -> Poll<Option<(u32, T)>> {
        match self.timeouts.poll_expired(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(expired)) => {
                let slab_key = expired.into_inner();
                if let Some(in_flight) = self.slab.try_remove(slab_key) {
                    if let Some(slot) = self.find_slot_by_key(in_flight.seq, slab_key) {
                        self.remove_slot(slot);
                    }
                    Poll::Ready(Some((in_flight.seq, in_flight.payload)))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    /// Awaits the next expired in-flight entry (returns `None` immediately when empty).
    pub async fn next_expired(&mut self) -> Option<(u32, T)> {
        while let Some(expired) = self.timeouts.next().await {
            let slab_key = expired.into_inner();
            if let Some(in_flight) = self.slab.try_remove(slab_key) {
                if let Some(slot) = self.find_slot_by_key(in_flight.seq, slab_key) {
                    self.remove_slot(slot);
                }
                return Some((in_flight.seq, in_flight.payload));
            }
        }
        None
    }

    /// Drains all in-flight entries (e.g. on disconnect), clearing the ring and timeout wheel.
    pub fn drain_all(&mut self) -> Vec<(u32, T)> {
        self.seq_ring.fill(EMPTY_SLOT);
        self.timeouts.clear();
        self.slab
            .drain()
            .map(|entry| (entry.seq, entry.payload))
            .collect()
    }

    fn find_slot(&self, seq: u32) -> Option<usize> {
        let mut idx = (seq as usize) & self.mask;
        while self.seq_ring[idx] != EMPTY_SLOT {
            let key = self.seq_ring[idx] as usize;
            if self.slab[key].seq == seq {
                return Some(idx);
            }
            idx = (idx + 1) & self.mask;
        }
        None
    }

    fn find_slot_by_key(&self, seq: u32, slab_key: usize) -> Option<usize> {
        let mut idx = (seq as usize) & self.mask;
        let target = slab_key as u32;
        while self.seq_ring[idx] != EMPTY_SLOT {
            if self.seq_ring[idx] == target {
                return Some(idx);
            }
            idx = (idx + 1) & self.mask;
        }
        None
    }

    /// Backward-shift deletion: preserves linear-probing invariants with zero tombstones.
    fn remove_slot(&mut self, idx: usize) {
        let mut hole = idx;
        let mut cur = (hole + 1) & self.mask;
        while self.seq_ring[cur] != EMPTY_SLOT {
            let key = self.seq_ring[cur] as usize;
            let ideal = (self.slab[key].seq as usize) & self.mask;
            let dist_cur = cur.wrapping_sub(ideal) & self.mask;
            let dist_hole = hole.wrapping_sub(ideal) & self.mask;
            if dist_hole < dist_cur {
                self.seq_ring[hole] = self.seq_ring[cur];
                hole = cur;
            }
            cur = (cur + 1) & self.mask;
        }
        self.seq_ring[hole] = EMPTY_SLOT;
    }
}
