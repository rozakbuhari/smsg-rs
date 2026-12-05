//! Inbound MO multipart header detection (SAR, 8-bit UDH, 16-bit UDH) and
//! concurrent TTL-bounded reassembly.

use crate::coding::is_sim_data_download;
use crate::split::ESM_CLASS_UDHI;
use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use scc::HashMap as SccHashMap;
use scc::hash_map::Entry;
use smsg_core::Cid;
use std::time::{Duration, Instant};

/// Default TTL for incomplete multipart MO reassembly entries (300 seconds).
pub const DEFAULT_REASSEMBLY_TTL: Duration = Duration::from_secs(300);

/// Extracted multipart concatenation metadata from an inbound MO PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultipartHeader {
    pub ref_num: u16,
    pub total: u8,
    pub seq: u8,
    /// Byte offset into `short_message` where the user payload begins
    /// (`0` for SAR, `1 + udhl` for UDH).
    pub body_offset: usize,
}

/// Detect multipart concatenation metadata from SMPP SAR TLVs, 8-bit UDH (`05 00 03`),
/// or 16-bit UDH (`06 08 04`).
///
/// Automatically skips GSM Class 2 SIM/USIM data download messages (`(dc & 0xF0) == 0xF0`
/// and `(dc & 0x03) == 2`).
pub fn detect_multipart(
    esm_class: u8,
    data_coding: u8,
    short_message: &[u8],
    sar: Option<(u16, u8, u8)>,
) -> Option<MultipartHeader> {
    if is_sim_data_download(data_coding) {
        return None;
    }

    // 1. SAR TLVs take precedence if present and valid.
    if let Some((ref_num, total, seq)) = sar
        && total > 1
        && seq >= 1
        && seq <= total
    {
        return Some(MultipartHeader {
            ref_num,
            total,
            seq,
            body_offset: 0,
        });
    }

    // 2. UDH concatenation IE (8-bit IEI=0x00 len=3, or 16-bit IEI=0x08 len=4).
    if (esm_class & ESM_CLASS_UDHI) == 0 || short_message.is_empty() {
        return None;
    }

    let udhl = short_message[0] as usize;
    let udh_end = 1usize.checked_add(udhl)?;
    if short_message.len() < udh_end {
        return None;
    }

    let mut pos = 1usize;
    while pos + 2 <= udh_end {
        let iei = short_message[pos];
        let iedl = short_message[pos + 1] as usize;
        let data_start = pos + 2;
        let data_end = data_start.checked_add(iedl)?;
        if data_end > udh_end {
            break;
        }

        match (iei, iedl) {
            (0x00, 3) => {
                let ref_num = short_message[data_start] as u16;
                let total = short_message[data_start + 1];
                let seq = short_message[data_start + 2];
                if total > 1 && seq >= 1 && seq <= total {
                    return Some(MultipartHeader {
                        ref_num,
                        total,
                        seq,
                        body_offset: udh_end,
                    });
                }
            }
            (0x08, 4) => {
                let ref_num =
                    u16::from_be_bytes([short_message[data_start], short_message[data_start + 1]]);
                let total = short_message[data_start + 2];
                let seq = short_message[data_start + 3];
                if total > 1 && seq >= 1 && seq <= total {
                    return Some(MultipartHeader {
                        ref_num,
                        total,
                        seq,
                        body_offset: udh_end,
                    });
                }
            }
            _ => {}
        }

        pos = data_end;
    }

    None
}

type ReassemblyKey = (Cid, CompactString, CompactString, u16, u8);

struct ReassemblyEntry {
    parts: Vec<Option<Bytes>>,
    received: usize,
    created_at: Instant,
}

impl ReassemblyEntry {
    fn new(total: u8, now: Instant) -> Self {
        Self {
            parts: vec![None; total as usize],
            received: 0,
            created_at: now,
        }
    }

    fn assemble(self) -> Bytes {
        let total_len: usize = self
            .parts
            .iter()
            .map(|p| p.as_ref().map_or(0, Bytes::len))
            .sum();
        let mut buf = BytesMut::with_capacity(total_len);
        for part in self.parts.into_iter().flatten() {
            buf.extend_from_slice(&part);
        }
        buf.freeze()
    }
}

/// Thread-safe, TTL-bounded multipart MO reassembler backed by `scc::HashMap`.
pub struct MoReassembler {
    entries: SccHashMap<ReassemblyKey, ReassemblyEntry>,
    ttl: Duration,
}

impl Default for MoReassembler {
    fn default() -> Self {
        Self::new(DEFAULT_REASSEMBLY_TTL)
    }
}

impl MoReassembler {
    /// Create a new reassembler with the given expiration TTL.
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: SccHashMap::new(),
            ttl,
        }
    }

    /// Return the configured TTL.
    #[inline]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Number of in-flight incomplete multipart assemblies.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if there are no in-flight assemblies.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Insert a single multipart segment (with UDH already stripped if applicable).
    ///
    /// Returns `Some(reassembled_bytes)` as soon as all `1..=header.total` unique
    /// parts have arrived (in any order). Duplicate sequence numbers overwrite the
    /// slot without double-counting.
    pub fn insert(
        &self,
        cid: Cid,
        src: impl Into<CompactString>,
        dst: impl Into<CompactString>,
        header: MultipartHeader,
        body: Bytes,
    ) -> Option<Bytes> {
        if header.seq == 0 || header.seq > header.total {
            return None;
        }
        if header.total == 1 {
            return Some(body);
        }

        let key: ReassemblyKey = (cid, src.into(), dst.into(), header.ref_num, header.total);
        let idx = (header.seq - 1) as usize;
        let now = Instant::now();

        match self.entries.entry(key) {
            Entry::Occupied(mut occ) => {
                let entry = occ.get_mut();
                if now.saturating_duration_since(entry.created_at) >= self.ttl {
                    *entry = ReassemblyEntry::new(header.total, now);
                }
                if entry.parts[idx].is_none() {
                    entry.received += 1;
                }
                entry.parts[idx] = Some(body);

                if entry.received == header.total as usize {
                    let completed = occ.remove();
                    Some(completed.assemble())
                } else {
                    None
                }
            }
            Entry::Vacant(vac) => {
                let mut entry = ReassemblyEntry::new(header.total, now);
                entry.parts[idx] = Some(body);
                entry.received = 1;
                vac.insert_entry(entry);
                None
            }
        }
    }

    /// Remove all incomplete assemblies whose age is `>= ttl`.
    /// Returns the number of evicted entries.
    pub fn evict_expired(&self) -> usize {
        let now = Instant::now();
        let ttl = self.ttl;
        let mut evicted = 0usize;
        self.entries.retain(|_, entry| {
            if now.saturating_duration_since(entry.created_at) >= ttl {
                evicted += 1;
                false
            } else {
                true
            }
        });
        evicted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cid() -> Cid {
        Cid::new("smpp_01").unwrap()
    }

    #[test]
    fn detect_sar_udh8_udh16_and_skip_sim_class2() {
        // SAR
        let h = detect_multipart(0x00, 0, b"hello", Some((0x1234, 3, 2))).unwrap();
        assert_eq!(
            h,
            MultipartHeader {
                ref_num: 0x1234,
                total: 3,
                seq: 2,
                body_offset: 0
            }
        );

        // 8-bit UDH
        let udh8 = [0x05, 0x00, 0x03, 0x2A, 0x02, 0x01, b'A', b'B'];
        let h = detect_multipart(0x40, 0, &udh8, None).unwrap();
        assert_eq!(
            h,
            MultipartHeader {
                ref_num: 0x2A,
                total: 2,
                seq: 1,
                body_offset: 6
            }
        );

        // 16-bit UDH
        let udh16 = [0x06, 0x08, 0x04, 0xAB, 0xCD, 0x03, 0x02, b'X'];
        let h = detect_multipart(0x40, 0, &udh16, None).unwrap();
        assert_eq!(
            h,
            MultipartHeader {
                ref_num: 0xABCD,
                total: 3,
                seq: 2,
                body_offset: 7
            }
        );

        // GSM Class 2 SIM data download skipped
        assert_eq!(detect_multipart(0x40, 0xF6, &udh8, None), None);
        assert_eq!(detect_multipart(0x00, 0xF2, b"sim", Some((1, 2, 1))), None);
    }

    fn all_permutations(n: usize) -> Vec<Vec<usize>> {
        let mut items: Vec<usize> = (1..=n).collect();
        let mut out = Vec::new();
        fn heap(k: usize, a: &mut [usize], out: &mut Vec<Vec<usize>>) {
            if k == 1 {
                out.push(a.to_vec());
                return;
            }
            heap(k - 1, a, out);
            for i in 0..(k - 1) {
                if k.is_multiple_of(2) {
                    a.swap(i, k - 1);
                } else {
                    a.swap(0, k - 1);
                }
                heap(k - 1, a, out);
            }
        }
        heap(n, &mut items, &mut out);
        out
    }

    #[test]
    fn reassembler_all_permutations_2_to_5_parts() {
        let reassembler = MoReassembler::default();
        let cid = test_cid();

        for total in 2usize..=5 {
            let expected: Vec<u8> = (1..=total)
                .flat_map(|i| format!("part{i}|").into_bytes())
                .collect();

            for (perm_idx, perm) in all_permutations(total).into_iter().enumerate() {
                let ref_num = (total * 1000 + perm_idx) as u16;
                let mut result = None;
                for (step, &seq) in perm.iter().enumerate() {
                    let header = MultipartHeader {
                        ref_num,
                        total: total as u8,
                        seq: seq as u8,
                        body_offset: 0,
                    };
                    let body = Bytes::from(format!("part{seq}|"));
                    let res = reassembler.insert(cid.clone(), "111", "222", header, body);
                    if step + 1 < total {
                        assert!(res.is_none());
                    } else {
                        result = res;
                    }
                }
                assert_eq!(result.unwrap().as_ref(), expected.as_slice());
            }
        }
        assert!(reassembler.is_empty());
    }

    #[test]
    fn reassembler_handles_duplicates_and_ttl_eviction() {
        let reassembler = MoReassembler::new(Duration::from_millis(20));
        let cid = test_cid();
        let h1 = MultipartHeader {
            ref_num: 1,
            total: 2,
            seq: 1,
            body_offset: 0,
        };
        assert!(
            reassembler
                .insert(cid.clone(), "src", "dst", h1, Bytes::from_static(b"a"))
                .is_none()
        );
        // Duplicate seq=1 must not complete a 2-part message
        assert!(
            reassembler
                .insert(cid.clone(), "src", "dst", h1, Bytes::from_static(b"a"))
                .is_none()
        );
        assert_eq!(reassembler.len(), 1);

        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(reassembler.evict_expired(), 1);
        assert!(reassembler.is_empty());
    }
}
