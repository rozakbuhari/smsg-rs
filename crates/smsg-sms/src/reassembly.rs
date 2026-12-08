//! Inbound MO multipart header detection (SAR, 8-bit UDH, 16-bit UDH) and
//! concurrent TTL-bounded reassembly.

use crate::coding::is_sim_data_download;
use crate::gsm0338::NationalLanguageShift;
use crate::split::ESM_CLASS_UDHI;
#[cfg(feature = "reassembly")]
use bytes::{Bytes, BytesMut};
#[cfg(feature = "reassembly")]
use compact_str::CompactString;
#[cfg(feature = "reassembly")]
use scc::HashMap as SccHashMap;
#[cfg(feature = "reassembly")]
use scc::hash_map::Entry;
#[cfg(feature = "reassembly")]
use smsg_core::Cid;
#[cfg(feature = "reassembly")]
use std::collections::BTreeMap;
#[cfg(feature = "reassembly")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "reassembly")]
use std::time::{Duration, Instant};

/// Default TTL for incomplete multipart MO reassembly entries (300 seconds).
#[cfg(feature = "reassembly")]
pub const DEFAULT_REASSEMBLY_TTL: Duration = Duration::from_secs(300);

/// Default cap on concurrent incomplete multipart MO assemblies to prevent OOM DoS.
#[cfg(feature = "reassembly")]
pub const DEFAULT_MAX_REASSEMBLY_ENTRIES: usize = 10_000;

/// Default cap on total buffered payload bytes across all incomplete MO assemblies (32 MiB).
#[cfg(feature = "reassembly")]
pub const DEFAULT_MAX_REASSEMBLY_BYTES: usize = 32 * 1024 * 1024;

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

/// Returns the byte offset immediately after the UDH if `esm_class` has `UDHI` (`0x40`)
/// and `short_message` begins with a valid UDH header, or `0` otherwise.
#[inline]
pub fn udh_body_offset(esm_class: u8, short_message: &[u8]) -> usize {
    if (esm_class & ESM_CLASS_UDHI) == 0 || short_message.is_empty() {
        return 0;
    }
    let udhl = short_message[0] as usize;
    1usize
        .checked_add(udhl)
        .filter(|&end| end <= short_message.len())
        .unwrap_or(0)
}

/// Parses 3GPP TS 23.038 National Language Shift IEIs (`0x24` Single Shift / `0x25` Locking Shift)
/// from an inbound MO UDH when `esm_class & 0x40 != 0`.
#[inline]
pub fn parse_udh_national_language(esm_class: u8, short_message: &[u8]) -> NationalLanguageShift {
    if udh_body_offset(esm_class, short_message) == 0 {
        return NationalLanguageShift::DEFAULT;
    }
    NationalLanguageShift::from_udh(short_message)
}

/// Returns `(body_offset, national_language_shift)` for an inbound MO carrying a UDH.
#[inline]
pub fn strip_udh_and_parse_nli(
    esm_class: u8,
    short_message: &[u8],
) -> (usize, NationalLanguageShift) {
    let offset = udh_body_offset(esm_class, short_message);
    if offset == 0 {
        (0, NationalLanguageShift::DEFAULT)
    } else {
        (offset, NationalLanguageShift::from_udh(short_message))
    }
}

/// Detect multipart concatenation metadata AND any 3GPP TS 23.038 National Language Shift IEIs
/// (`0x24`/`0x25`) from SMPP SAR TLVs, 8-bit UDH (`05 00 03`), or 16-bit UDH (`06 08 04`).
pub fn detect_multipart_with_nli(
    esm_class: u8,
    data_coding: u8,
    short_message: &[u8],
    sar: Option<(u16, u8, u8)>,
) -> (Option<MultipartHeader>, NationalLanguageShift) {
    let nli = parse_udh_national_language(esm_class, short_message);
    let header = detect_multipart(esm_class, data_coding, short_message, sar);
    (header, nli)
}

/// Detect multipart concatenation metadata from SMPP SAR TLVs, 8-bit UDH (`05 00 03`),
/// or 16-bit UDH (`06 08 04`).
///
/// - Automatically skips GSM Class 2 SIM/USIM data download messages (`0xF2`, `0xF6`, `0x16`).
/// - Handles simultaneous SAR + UDH by setting `body_offset` to skip the UDH when `esm_class & 0x40 != 0`.
/// - Recognizes 1-of-1 concatenation headers (`total == 1, seq == 1`) so callers strip the UDH cleanly.
pub fn detect_multipart(
    esm_class: u8,
    data_coding: u8,
    short_message: &[u8],
    sar: Option<(u16, u8, u8)>,
) -> Option<MultipartHeader> {
    if is_sim_data_download(data_coding) {
        return None;
    }

    let udh_end = udh_body_offset(esm_class, short_message);

    // 1. SAR TLVs take precedence if present and valid; still strip UDH if UDHI bit is set.
    if let Some((ref_num, total, seq)) = sar
        && total >= 1
        && seq >= 1
        && seq <= total
    {
        return Some(MultipartHeader {
            ref_num,
            total,
            seq,
            body_offset: udh_end,
        });
    }

    // 2. UDH concatenation IE (8-bit IEI=0x00 len=3, or 16-bit IEI=0x08 len=4).
    if udh_end == 0 {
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
                if total >= 1 && seq >= 1 && seq <= total {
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
                if total >= 1 && seq >= 1 && seq <= total {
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

#[cfg(feature = "reassembly")]
type ReassemblyKey = (Cid, CompactString, CompactString, u16, u8);

#[cfg(feature = "reassembly")]
struct ReassemblyEntry {
    /// Received segments keyed by 1-based sequence number (avoids upfront 255-slot allocation DoS).
    parts: BTreeMap<u8, Bytes>,
    bytes: usize,
    created_at: Instant,
}

#[cfg(feature = "reassembly")]
impl ReassemblyEntry {
    fn new(now: Instant) -> Self {
        Self {
            parts: BTreeMap::new(),
            bytes: 0,
            created_at: now,
        }
    }

    fn assemble(self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.bytes);
        for (_seq, part) in self.parts {
            buf.extend_from_slice(&part);
        }
        buf.freeze()
    }
}

/// Thread-safe, TTL- and memory-bounded multipart MO reassembler backed by `scc::HashMap`.
#[cfg(feature = "reassembly")]
pub struct MoReassembler {
    entries: SccHashMap<ReassemblyKey, ReassemblyEntry>,
    ttl: Duration,
    max_entries: usize,
    max_total_bytes: usize,
    total_bytes: AtomicUsize,
}

#[cfg(feature = "reassembly")]
impl Default for MoReassembler {
    fn default() -> Self {
        Self::new(DEFAULT_REASSEMBLY_TTL)
    }
}

#[cfg(feature = "reassembly")]
impl MoReassembler {
    /// Create a new reassembler with the given expiration TTL and default memory/entry caps.
    pub fn new(ttl: Duration) -> Self {
        Self::with_limits(
            ttl,
            DEFAULT_MAX_REASSEMBLY_ENTRIES,
            DEFAULT_MAX_REASSEMBLY_BYTES,
        )
    }

    /// Create a new reassembler with explicit TTL, max concurrent incomplete entries, and max total buffered bytes.
    pub fn with_limits(ttl: Duration, max_entries: usize, max_total_bytes: usize) -> Self {
        Self {
            entries: SccHashMap::new(),
            ttl,
            max_entries,
            max_total_bytes,
            total_bytes: AtomicUsize::new(0),
        }
    }

    /// Return the configured TTL.
    #[inline]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Return the configured maximum concurrent incomplete entries.
    #[inline]
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Return the configured maximum total buffered payload bytes.
    #[inline]
    pub fn max_total_bytes(&self) -> usize {
        self.max_total_bytes
    }

    /// Current total buffered payload bytes across all incomplete assemblies.
    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes.load(Ordering::Relaxed)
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
    /// slot without double-counting. Evicts expired and oldest entries when capacity
    /// limits (`max_entries` or `max_total_bytes`) are reached.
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
        if self.max_entries == 0 || body.len() > self.max_total_bytes {
            return None;
        }

        let key: ReassemblyKey = (cid, src.into(), dst.into(), header.ref_num, header.total);
        let body_len = body.len();

        // Enforce entry and byte bounds BEFORE acquiring an `scc::HashMap` entry bucket lock
        // to guarantee lock-order safety (no re-entrant scan while holding a bucket lock).
        let key_exists = self.entries.contains(&key);
        let need_entry_slot = !key_exists && self.entries.len() >= self.max_entries;
        let need_bytes = self
            .total_bytes
            .load(Ordering::Acquire)
            .saturating_add(body_len)
            > self.max_total_bytes;
        if need_entry_slot || need_bytes {
            self.evict_expired();
            self.evict_oldest_for_capacity(if key_exists { 0 } else { 1 }, body_len, Some(&key));
            // Re-check bounds after eviction; if still unable to fit, drop cleanly.
            if (!key_exists && self.entries.len() >= self.max_entries)
                || self
                    .total_bytes
                    .load(Ordering::Acquire)
                    .saturating_add(body_len)
                    > self.max_total_bytes
            {
                return None;
            }
        }

        let now = Instant::now();
        match self.entries.entry(key) {
            Entry::Occupied(mut occ) => {
                let entry = occ.get_mut();
                if now.saturating_duration_since(entry.created_at) >= self.ttl {
                    self.sub_total_bytes(entry.bytes);
                    *entry = ReassemblyEntry::new(now);
                }
                let prev_part_len = entry
                    .parts
                    .insert(header.seq, body)
                    .map_or(0, |old| old.len());
                entry.bytes = entry
                    .bytes
                    .saturating_sub(prev_part_len)
                    .saturating_add(body_len);
                if body_len >= prev_part_len {
                    self.total_bytes
                        .fetch_add(body_len - prev_part_len, Ordering::AcqRel);
                } else {
                    self.sub_total_bytes(prev_part_len - body_len);
                }

                if entry.parts.len() == header.total as usize {
                    let completed = occ.remove();
                    self.sub_total_bytes(completed.bytes);
                    Some(completed.assemble())
                } else {
                    None
                }
            }
            Entry::Vacant(vac) => {
                let mut entry = ReassemblyEntry::new(now);
                entry.parts.insert(header.seq, body);
                entry.bytes = body_len;
                self.total_bytes.fetch_add(body_len, Ordering::AcqRel);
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
        let mut freed_bytes = 0usize;
        self.entries.retain(|_, entry| {
            if now.saturating_duration_since(entry.created_at) >= ttl {
                evicted += 1;
                freed_bytes = freed_bytes.saturating_add(entry.bytes);
                false
            } else {
                true
            }
        });
        if freed_bytes > 0 {
            self.sub_total_bytes(freed_bytes);
        }
        evicted
    }

    fn evict_oldest_for_capacity(
        &self,
        needed_slots: usize,
        needed_bytes: usize,
        exclude_key: Option<&ReassemblyKey>,
    ) {
        while (needed_slots > 0 && self.entries.len() + needed_slots > self.max_entries)
            || self
                .total_bytes
                .load(Ordering::Acquire)
                .saturating_add(needed_bytes)
                > self.max_total_bytes
        {
            let mut oldest: Option<(Instant, ReassemblyKey)> = None;
            self.entries.scan(|k, entry| {
                if exclude_key.is_some_and(|ex| ex == k) {
                    return;
                }
                if oldest.as_ref().is_none_or(|(ts, _)| entry.created_at < *ts) {
                    oldest = Some((entry.created_at, k.clone()));
                }
            });
            let Some((_, oldest_key)) = oldest else {
                break;
            };
            if let Some((_, removed)) = self.entries.remove(&oldest_key) {
                self.sub_total_bytes(removed.bytes);
            } else {
                break;
            }
        }
    }

    fn sub_total_bytes(&self, amount: usize) {
        let mut cur = self.total_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(amount);
            match self.total_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(all(test, feature = "reassembly"))]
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
        assert_eq!(reassembler.total_bytes(), 0);
    }

    #[test]
    fn detect_multipart_simultaneous_sar_udh_1_of_1_class2_text_and_nli() {
        // 1. Simultaneous SAR + UDH strips UDH (body_offset = 1 + udhl, NOT 0).
        let udh_plus_body = [0x05, 0x00, 0x03, 0x07, 0x02, 0x01, b'H', b'i'];
        let h_both = detect_multipart(0x40, 0, &udh_plus_body, Some((7, 2, 1))).unwrap();
        assert_eq!(h_both.body_offset, 6);
        assert_eq!(&udh_plus_body[h_both.body_offset..], b"Hi");

        // 2. 1-of-1 concat UDH (8-bit and 16-bit) strips UDH and completes immediately in insert.
        let one_of_one_8 = [0x05, 0x00, 0x03, 0x11, 0x01, 0x01, b'O', b'K'];
        let h1 = detect_multipart(0x40, 0, &one_of_one_8, None).unwrap();
        assert_eq!(h1.total, 1);
        assert_eq!(h1.seq, 1);
        assert_eq!(h1.body_offset, 6);
        let r = MoReassembler::default();
        let assembled = r
            .insert(
                test_cid(),
                "src",
                "dst",
                h1,
                Bytes::copy_from_slice(&one_of_one_8[h1.body_offset..]),
            )
            .unwrap();
        assert_eq!(assembled.as_ref(), b"OK");

        let one_of_one_16 = [0x06, 0x08, 0x04, 0x12, 0x34, 0x01, 0x01, b'Z'];
        let h16 = detect_multipart(0x40, 0, &one_of_one_16, None).unwrap();
        assert_eq!(h16.total, 1);
        assert_eq!(h16.body_offset, 7);

        // 3. Class 2 text codings (0x12 GSM-7, 0x1A UCS-2) are NOT skipped as SIM data download.
        let udh8 = [0x05, 0x00, 0x03, 0x2A, 0x02, 0x01, b'A'];
        assert!(detect_multipart(0x40, 0x12, &udh8, None).is_some());
        assert!(detect_multipart(0x40, 0x1A, &udh8, None).is_some());

        // 4. UDH with concat + NLI Locking/Single Shift IEIs (0x25 Turkish, 0x24 Turkish)
        let nli_udh = [
            0x0B, // udhl = 11
            0x00, 0x03, 0x05, 0x02, 0x01, // concat8
            0x25, 0x01, 0x01, // locking Turkish
            0x24, 0x01, 0x01, // single Turkish
            0x0B, // 'Ğ' in Turkish locking shift
        ];
        let (hdr, nli) = detect_multipart_with_nli(0x40, 0, &nli_udh, None);
        let hdr = hdr.unwrap();
        assert_eq!(hdr.body_offset, 12);
        assert_eq!(nli.locking, crate::gsm0338::NationalLanguage::Turkish);
        assert_eq!(nli.single, crate::gsm0338::NationalLanguage::Turkish);
        assert_eq!(
            crate::coding::decode_text_with_shift(&nli_udh[hdr.body_offset..], 0, nli),
            "Ğ"
        );
    }

    #[test]
    fn reassembler_enforces_max_entries_and_max_total_bytes_bounds() {
        let r = MoReassembler::with_limits(Duration::from_secs(300), 3, 20);
        let cid = test_cid();

        // Flood 10 incomplete total=255 entries -> len never exceeds max_entries (3).
        for i in 0u16..10 {
            let h = MultipartHeader {
                ref_num: i + 1,
                total: 255,
                seq: 1,
                body_offset: 0,
            };
            assert!(
                r.insert(cid.clone(), "src", "dst", h, Bytes::from_static(b"1234"))
                    .is_none()
            );
            assert!(r.len() <= 3);
            assert!(r.total_bytes() <= 20);
        }
        assert_eq!(r.len(), 3);
        assert_eq!(r.total_bytes(), 12);

        // Byte cap eviction: insert 10-byte entries -> total_bytes stays <= 20.
        for i in 100u16..105 {
            let h = MultipartHeader {
                ref_num: i,
                total: 2,
                seq: 1,
                body_offset: 0,
            };
            let _ = r.insert(cid.clone(), "src", "dst", h, Bytes::from(vec![b'B'; 10]));
            assert!(r.total_bytes() <= 20);
            assert!(r.len() <= 3);
        }

        // Single body larger than max_total_bytes (25 > 20) is dropped cleanly.
        let big_h = MultipartHeader {
            ref_num: 999,
            total: 2,
            seq: 1,
            body_offset: 0,
        };
        assert!(
            r.insert(cid, "src", "dst", big_h, Bytes::from(vec![b'X'; 25]))
                .is_none()
        );
        assert!(r.total_bytes() <= 20);
    }
}
