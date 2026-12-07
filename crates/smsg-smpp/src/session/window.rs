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

    /// Maximum valid SMPP v3.4/v5.0 sequence number (`0x7FFF_FFFF`).
    pub const MAX_SEQUENCE_NUMBER: u32 = 0x7FFF_FFFF;

    /// Allocates the next SMPP sequence number (`1..=0x7FFF_FFFF`, never `0` or `>= 0x8000_0000`).
    pub fn next_sequence(&mut self) -> u32 {
        let seq = self.next_seq;
        self.next_seq = if seq >= Self::MAX_SEQUENCE_NUMBER || seq == 0 {
            1
        } else {
            seq + 1
        };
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
        self.complete_if(seq, |_| true)
    }

    /// Completes an in-flight entry by `sequence_number` only if `predicate` returns `true`
    /// for its payload. If `predicate` returns `false`, the entry remains in the window untouched.
    pub fn complete_if<F>(&mut self, seq: u32, predicate: F) -> Option<T>
    where
        F: FnOnce(&T) -> bool,
    {
        let slot = self.find_slot(seq)?;
        let slab_key = self.seq_ring[slot] as usize;
        if !predicate(&self.slab[slab_key].payload) {
            return None;
        }
        self.remove_slot(slot);
        let in_flight = self.slab.remove(slab_key);
        self.timeouts.remove(&in_flight.delay_key);
        Some(in_flight.payload)
    }

    /// Polls the timeout wheel for the next expired in-flight entry.
    pub fn poll_expired(&mut self, cx: &mut Context<'_>) -> Poll<Option<(u32, T)>> {
        loop {
            match self.timeouts.poll_expired(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(expired)) => {
                    let slab_key = expired.into_inner();
                    if let Some(in_flight) = self.slab.try_remove(slab_key) {
                        if let Some(slot) = self.find_slot_by_key(in_flight.seq, slab_key) {
                            self.remove_slot(slot);
                        }
                        return Poll::Ready(Some((in_flight.seq, in_flight.payload)));
                    }
                    // Entry was already completed; loop to re-poll timeouts and uphold Waker contract.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;

    #[test]
    fn next_sequence_wraps_at_0x7fff_ffff_and_never_emits_zero_or_high_bit() {
        let mut win: Window<u8> = Window::new(4);
        win.next_seq = Window::<u8>::MAX_SEQUENCE_NUMBER - 1;
        assert_eq!(win.next_sequence(), 0x7FFF_FFFE);
        assert_eq!(win.next_sequence(), 0x7FFF_FFFF);
        assert_eq!(win.next_sequence(), 1);
        assert_eq!(win.next_sequence(), 2);
    }

    #[tokio::test]
    async fn complete_if_leaves_unmatched_entry_intact() {
        let mut win: Window<&'static str> = Window::new(4);
        win.insert(10, "submit", Duration::from_secs(10)).unwrap();
        assert_eq!(win.complete_if(10, |v| *v == "enquire"), None);
        assert_eq!(win.len(), 1);
        assert_eq!(win.complete_if(10, |v| *v == "submit"), Some("submit"));
        assert!(win.is_empty());
    }

    #[tokio::test]
    async fn poll_expired_loops_past_stale_slab_key_and_wakes_for_next_entry() {
        tokio::time::pause();
        let mut win: Window<u32> = Window::new(4);
        win.insert(1, 100, Duration::from_millis(10)).unwrap();
        win.insert(2, 200, Duration::from_millis(25)).unwrap();

        // Manually remove entry 1 from slab/ring while leaving its DelayQueue entry stale.
        let slot1 = win.find_slot(1).unwrap();
        let key1 = win.seq_ring[slot1] as usize;
        win.remove_slot(slot1);
        let _ = win.slab.remove(key1);

        // Advance past entry 1 (stale) but before entry 2 -> poll_expired must loop and register waker.
        tokio::time::advance(Duration::from_millis(15)).await;
        let fut = poll_fn(|cx| win.poll_expired(cx));
        tokio::pin!(fut);
        assert!(
            tokio::time::timeout(Duration::from_millis(1), &mut fut)
                .await
                .is_err()
        );

        // Advance past entry 2 -> poll_expired wakes and returns entry 2 cleanly.
        tokio::time::advance(Duration::from_millis(15)).await;
        let expired = fut.await;
        assert_eq!(expired, Some((2, 200)));
        assert!(win.is_empty());
    }
}
