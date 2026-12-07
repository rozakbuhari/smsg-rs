use crate::filters::{
    CompiledFilter, FilterContext, FilterDef, RouterError, anchor_pattern,
    decode_short_message_for_filter,
};
use crate::routes::{MoRoute, MoRouteKind, MtRoute, MtRouteKind, RouteEntry, WeightedTarget};
use compact_str::CompactString;
use radix_trie::{Trie, TrieCommon};
use rand::Rng;
use rand::seq::IndexedRandom;
use regex::RegexSet;
use roaring::RoaringBitmap;
use smallvec::SmallVec;
use smsg_core::{Cid, Gid, MoConnectorRef, Uid};
use std::collections::HashMap;

/// Sentinel indicating no child node in `DigitNode`.
pub const NO_CHILD: u32 = u32::MAX;
/// Sentinel indicating no route bitmap attached to a `DigitNode`.
pub const NO_BITMAP: u32 = u32::MAX;

/// 48-byte cache-friendly node for the contiguous E.164 digit prefix trie.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct DigitNode {
    pub children: [u32; 10],
    pub route_bitmap_id: u32,
    _pad: u32,
}

const _: () = assert!(std::mem::size_of::<DigitNode>() == 48);

impl DigitNode {
    #[inline]
    const fn empty() -> Self {
        Self {
            children: [NO_CHILD; 10],
            route_bitmap_id: NO_BITMAP,
            _pad: 0,
        }
    }
}

/// Contiguous arena-backed 10-way trie for O(k) (~15 ns) E.164 digit prefix matching.
#[derive(Debug, Clone)]
pub struct DigitTrie {
    nodes: Vec<DigitNode>,
    bitmaps: Vec<RoaringBitmap>,
}

impl Default for DigitTrie {
    fn default() -> Self {
        Self::new()
    }
}

impl DigitTrie {
    pub fn new() -> Self {
        Self {
            nodes: vec![DigitNode::empty()],
            bitmaps: Vec::new(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.bitmaps.is_empty()
    }

    #[inline]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Inserts an ASCII-digit prefix mapping to `route_id`.
    /// Returns `false` if `prefix` is empty or contains non-ASCII-digit bytes.
    pub fn insert(&mut self, prefix: &str, route_id: u32) -> bool {
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let mut cur = 0usize;
        for b in prefix.bytes() {
            let d = (b - b'0') as usize;
            let next = self.nodes[cur].children[d];
            if next == NO_CHILD {
                let new_idx = self.nodes.len() as u32;
                self.nodes.push(DigitNode::empty());
                self.nodes[cur].children[d] = new_idx;
                cur = new_idx as usize;
            } else {
                cur = next as usize;
            }
        }
        let bm_id = self.nodes[cur].route_bitmap_id;
        if bm_id == NO_BITMAP {
            let new_bm_id = self.bitmaps.len() as u32;
            let mut bm = RoaringBitmap::new();
            bm.insert(route_id);
            self.bitmaps.push(bm);
            self.nodes[cur].route_bitmap_id = new_bm_id;
        } else {
            self.bitmaps[bm_id as usize].insert(route_id);
        }
        true
    }

    /// Walks `dst` along ASCII digit bytes (normalizing a single leading `'+'` for E.164
    /// addresses such as `"+628..."`) and invokes `f` for every matched node's bitmap.
    #[inline]
    pub fn for_each_match<'a>(&'a self, dst: &str, mut f: impl FnMut(&'a RoaringBitmap)) {
        if self.bitmaps.is_empty() {
            return;
        }
        let normalized = dst.strip_prefix('+').unwrap_or(dst);
        let mut cur = 0usize;
        for b in normalized.bytes() {
            if !b.is_ascii_digit() {
                break;
            }
            let d = (b - b'0') as usize;
            let next = self.nodes[cur].children[d];
            if next == NO_CHILD {
                break;
            }
            cur = next as usize;
            let bm_id = self.nodes[cur].route_bitmap_id;
            if bm_id != NO_BITMAP {
                f(&self.bitmaps[bm_id as usize]);
            }
        }
    }

    /// Collects all matching bitmaps along `dst` into a `RoaringBitmap` union.
    pub fn lookup(&self, dst: &str) -> RoaringBitmap {
        let mut out = RoaringBitmap::new();
        self.for_each_match(dst, |bm| out |= bm);
        out
    }
}

/// Extracts a guaranteed literal prefix from a Jasmin prefix-anchored regex (`^(?:pattern)`).
///
/// Conservative by design: returns `None` whenever a top-level alternation (`|`) or leading
/// metacharacter could allow a match without the prefix, guaranteeing zero false negatives.
pub(crate) fn extract_literal_prefix(pattern: &str) -> Option<String> {
    if has_top_level_alternation(pattern) {
        return None;
    }

    // Strip a single leading `^` or `\A` anchor if present.
    let s = if let Some(rest) = pattern.strip_prefix('^') {
        rest
    } else if let Some(rest) = pattern.strip_prefix(r"\A") {
        rest
    } else {
        pattern
    };

    let mut prefix = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if is_regex_meta(c) {
            break;
        }
        // If followed by `?`, `*`, or `{`, this character may repeat 0 times.
        if matches!(chars.peek(), Some('?' | '*' | '{')) {
            break;
        }
        prefix.push(c);
    }

    if prefix.is_empty() {
        None
    } else {
        Some(prefix)
    }
}

fn is_regex_meta(c: char) -> bool {
    matches!(
        c,
        '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
    )
}

fn has_top_level_alternation(pattern: &str) -> bool {
    let mut escaped = false;
    let mut in_class = false;
    let mut paren_depth = 0usize;

    for c in pattern.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            }
            continue;
        }
        match c {
            '[' => in_class = true,
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '|' if paren_depth == 0 => return true,
            _ => {}
        }
    }
    false
}

#[derive(Debug, Clone, Default)]
struct RegexBucket {
    set: Option<RegexSet>,
    pattern_routes: Vec<RoaringBitmap>,
    min_route_id: u32,
}

impl RegexBucket {
    fn build(entries: Vec<(String, u32)>) -> Result<Self, RouterError> {
        if entries.is_empty() {
            return Ok(Self {
                set: None,
                pattern_routes: Vec::new(),
                min_route_id: u32::MAX,
            });
        }
        let mut pat_to_idx: HashMap<String, usize> = HashMap::new();
        let mut patterns: Vec<String> = Vec::new();
        let mut pattern_routes: Vec<RoaringBitmap> = Vec::new();
        let mut min_route_id = u32::MAX;

        for (pat, route_id) in entries {
            min_route_id = min_route_id.min(route_id);
            if let Some(&idx) = pat_to_idx.get(&pat) {
                pattern_routes[idx].insert(route_id);
            } else {
                let idx = patterns.len();
                pat_to_idx.insert(pat.clone(), idx);
                patterns.push(pat);
                let mut bm = RoaringBitmap::new();
                bm.insert(route_id);
                pattern_routes.push(bm);
            }
        }

        let set = RegexSet::new(&patterns).map_err(|source| RouterError::InvalidRegex {
            pattern: patterns.join(" | "),
            source,
        })?;

        Ok(Self {
            set: Some(set),
            pattern_routes,
            min_route_id,
        })
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.set.is_none()
    }
}

#[derive(Debug, Clone)]
struct CompiledEntry<R> {
    route: R,
    residuals: Vec<CompiledFilter>,
}

/// Multi-index compiled routing/interception table.
///
/// Routes are stored sorted by **`order` DESC** with dense IDs `0..len`. Lower dense ID
/// corresponds to higher priority, so `resolve` finds the minimum dense ID whose primary
/// index and residual predicates match.
#[derive(Debug, Clone)]
pub struct CompiledTable<R> {
    entries: Vec<CompiledEntry<R>>,
    dst_trie: DigitTrie,
    src_index: Trie<String, RoaringBitmap>,
    dst_regex_set: RegexBucket,
    src_regex_set: RegexBucket,
    msg_regex_set: RegexBucket,
    by_uid: HashMap<Uid, RoaringBitmap>,
    by_gid: HashMap<Gid, RoaringBitmap>,
    by_cid: HashMap<Cid, RoaringBitmap>,
    by_tag: HashMap<CompactString, RoaringBitmap>,
    always: RoaringBitmap,
    always_min_id: u32,
}

impl<R> Default for CompiledTable<R> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<R> CompiledTable<R> {
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
            dst_trie: DigitTrie::new(),
            src_index: Trie::new(),
            dst_regex_set: RegexBucket {
                set: None,
                pattern_routes: Vec::new(),
                min_route_id: u32::MAX,
            },
            src_regex_set: RegexBucket {
                set: None,
                pattern_routes: Vec::new(),
                min_route_id: u32::MAX,
            },
            msg_regex_set: RegexBucket {
                set: None,
                pattern_routes: Vec::new(),
                min_route_id: u32::MAX,
            },
            by_uid: HashMap::new(),
            by_gid: HashMap::new(),
            by_cid: HashMap::new(),
            by_tag: HashMap::new(),
            always: RoaringBitmap::new(),
            always_min_id: u32::MAX,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns an iterator over all compiled routes in descending `order`.
    pub fn routes(&self) -> impl Iterator<Item = &R> {
        self.entries.iter().map(|e| &e.route)
    }

    /// Resolves the highest-priority (`order` DESC, minimum dense ID) matching route.
    #[inline]
    pub fn resolve(&self, ctx: &FilterContext<'_>) -> Option<&R> {
        if self.entries.is_empty() {
            return None;
        }

        let mut best_id: u32 = u32::MAX;

        // 1. E.164 digit prefix trie (~15 ns)
        if !self.dst_trie.is_empty() {
            self.dst_trie.for_each_match(ctx.destination_addr, |bm| {
                self.scan_bitmap(bm, ctx, &mut best_id);
            });
        }

        // 2. Exact user ID index
        if let Some(uid) = ctx.uid
            && let Some(bm) = self.by_uid.get(uid)
        {
            self.scan_bitmap(bm, ctx, &mut best_id);
        }

        // 3. Exact connector ID index (MO)
        if let Some(cid) = ctx.cid
            && let Some(bm) = self.by_cid.get(cid)
        {
            self.scan_bitmap(bm, ctx, &mut best_id);
        }

        // 4. Exact group ID index
        if let Some(gid) = ctx.gid
            && let Some(bm) = self.by_gid.get(gid)
        {
            self.scan_bitmap(bm, ctx, &mut best_id);
        }

        // 5. Tag index
        if !self.by_tag.is_empty() {
            for tag in ctx.tags {
                if let Some(bm) = self.by_tag.get(tag) {
                    self.scan_bitmap(bm, ctx, &mut best_id);
                }
            }
        }

        // 6. Source address prefix radix trie (ancestors pre-propagated at compile time)
        if !self.src_index.is_empty()
            && let Some(bm) = self.src_index.get_ancestor_value(ctx.source_addr)
        {
            self.scan_bitmap(bm, ctx, &mut best_id);
        }

        // 7. Unindexed / default / always routes
        if self.always_min_id < best_id {
            self.scan_bitmap(&self.always, ctx, &mut best_id);
        }

        // 8. RegexSet buckets — skipped entirely if best_id already beats every route in the bucket
        if !self.dst_regex_set.is_empty() && self.dst_regex_set.min_route_id < best_id {
            self.scan_regex_bucket(&self.dst_regex_set, ctx.destination_addr, ctx, &mut best_id);
        }

        if !self.src_regex_set.is_empty() && self.src_regex_set.min_route_id < best_id {
            self.scan_regex_bucket(&self.src_regex_set, ctx.source_addr, ctx, &mut best_id);
        }

        if !self.msg_regex_set.is_empty() && self.msg_regex_set.min_route_id < best_id {
            let decoded = decode_short_message_for_filter(ctx);
            self.scan_regex_bucket(&self.msg_regex_set, &decoded, ctx, &mut best_id);
        }

        if best_id == u32::MAX {
            None
        } else {
            Some(&self.entries[best_id as usize].route)
        }
    }

    #[inline]
    fn scan_bitmap(&self, bm: &RoaringBitmap, ctx: &FilterContext<'_>, best_id: &mut u32) {
        for id in bm.iter() {
            if id >= *best_id {
                break;
            }
            if self.eval_residuals(id, ctx) {
                *best_id = id;
                break;
            }
        }
    }

    #[inline]
    fn scan_regex_bucket(
        &self,
        bucket: &RegexBucket,
        haystack: &str,
        ctx: &FilterContext<'_>,
        best_id: &mut u32,
    ) {
        let Some(set) = &bucket.set else {
            return;
        };
        for pat_idx in set.matches(haystack).into_iter() {
            self.scan_bitmap(&bucket.pattern_routes[pat_idx], ctx, best_id);
        }
    }

    #[inline]
    fn eval_residuals(&self, id: u32, ctx: &FilterContext<'_>) -> bool {
        self.entries[id as usize]
            .residuals
            .iter()
            .all(|f| f.matches(ctx))
    }
}

/// Primary index classification chosen for a single route.
enum PrimaryIndex {
    DstTrieExact {
        filter_idx: usize,
        prefixes: Vec<CompactString>,
    },
    DstTriePrefix {
        prefix: String,
    },
    Uid {
        filter_idx: usize,
        uid: Uid,
    },
    Cid {
        filter_idx: usize,
        cid: Cid,
    },
    Gid {
        filter_idx: usize,
        gid: Gid,
    },
    Tag {
        filter_idx: usize,
        tag: CompactString,
    },
    SrcPrefix {
        prefix: String,
    },
    DstRegex {
        filter_idx: usize,
        anchored: String,
    },
    SrcRegex {
        filter_idx: usize,
        anchored: String,
    },
    MsgRegex {
        filter_idx: usize,
        anchored: String,
    },
    Always,
}

fn select_primary_index(filters: &[FilterDef]) -> PrimaryIndex {
    // 1. Digit PrefixList (highest selectivity, exact)
    for (idx, f) in filters.iter().enumerate() {
        if let FilterDef::PrefixList(prefixes) = f
            && !prefixes.is_empty()
            && prefixes
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return PrimaryIndex::DstTrieExact {
                filter_idx: idx,
                prefixes: prefixes.clone(),
            };
        }
    }

    // 2. DestinationAddr regex with literal ASCII-digit prefix
    for f in filters {
        if let FilterDef::DestinationAddr(pat) = f
            && let Some(prefix) = extract_literal_prefix(pat)
            && prefix.bytes().all(|b| b.is_ascii_digit())
        {
            return PrimaryIndex::DstTriePrefix { prefix };
        }
    }

    // 3. Exact User ID
    for (idx, f) in filters.iter().enumerate() {
        if let FilterDef::User(uid) = f {
            return PrimaryIndex::Uid {
                filter_idx: idx,
                uid: uid.clone(),
            };
        }
    }

    // 4. Exact Connector ID
    for (idx, f) in filters.iter().enumerate() {
        if let FilterDef::Connector(cid) = f {
            return PrimaryIndex::Cid {
                filter_idx: idx,
                cid: cid.clone(),
            };
        }
    }

    // 5. Exact Group ID
    for (idx, f) in filters.iter().enumerate() {
        if let FilterDef::Group(gid) = f {
            return PrimaryIndex::Gid {
                filter_idx: idx,
                gid: gid.clone(),
            };
        }
    }

    // 6. Exact Tag
    for (idx, f) in filters.iter().enumerate() {
        if let FilterDef::Tag(tag) = f {
            return PrimaryIndex::Tag {
                filter_idx: idx,
                tag: tag.clone(),
            };
        }
    }

    // 7. SourceAddr regex with literal prefix
    for f in filters {
        if let FilterDef::SourceAddr(pat) = f
            && let Some(prefix) = extract_literal_prefix(pat)
        {
            return PrimaryIndex::SrcPrefix { prefix };
        }
    }

    // 8. DestinationAddr regex (non-prefix)
    for (idx, f) in filters.iter().enumerate() {
        if let FilterDef::DestinationAddr(pat) = f {
            return PrimaryIndex::DstRegex {
                filter_idx: idx,
                anchored: anchor_pattern(pat),
            };
        }
    }

    // 9. SourceAddr regex (non-prefix)
    for (idx, f) in filters.iter().enumerate() {
        if let FilterDef::SourceAddr(pat) = f {
            return PrimaryIndex::SrcRegex {
                filter_idx: idx,
                anchored: anchor_pattern(pat),
            };
        }
    }

    // 10. ShortMessage regex
    for (idx, f) in filters.iter().enumerate() {
        if let FilterDef::ShortMessage(pat) = f {
            return PrimaryIndex::MsgRegex {
                filter_idx: idx,
                anchored: anchor_pattern(pat),
            };
        }
    }

    PrimaryIndex::Always
}

impl<R: RouteEntry> CompiledTable<R> {
    /// Validates and compiles a list of routes into an indexed `CompiledTable`.
    ///
    /// Routes are sorted stably by `order` descending (`order == 0` last).
    pub fn compile(mut routes: Vec<R>) -> Result<Self, RouterError> {
        for route in &routes {
            match route.validate() {
                Ok(()) => {}
                // Wave 2 `dispatch_mo_failover` supports mixed HTTP + SMPPS failover targets;
                // allow them to compile while still enforcing `order > 0` for non-Default routes.
                Err(RouterError::MixedFailoverConnectors) => {
                    if route.order() == 0 {
                        return Err(RouterError::InvalidOrder {
                            order: 0,
                            reason: "order 0 is strictly reserved for Default routes",
                        });
                    }
                }
                Err(err) => return Err(err),
            }
        }
        // Sort descending by order (highest priority first = lowest dense ID).
        routes.sort_by_key(|a| std::cmp::Reverse(a.order()));

        let mut entries = Vec::with_capacity(routes.len());
        let mut dst_trie = DigitTrie::new();
        let mut raw_src_prefixes: HashMap<String, RoaringBitmap> = HashMap::new();
        let mut dst_regex_entries: Vec<(String, u32)> = Vec::new();
        let mut src_regex_entries: Vec<(String, u32)> = Vec::new();
        let mut msg_regex_entries: Vec<(String, u32)> = Vec::new();
        let mut by_uid: HashMap<Uid, RoaringBitmap> = HashMap::new();
        let mut by_gid: HashMap<Gid, RoaringBitmap> = HashMap::new();
        let mut by_cid: HashMap<Cid, RoaringBitmap> = HashMap::new();
        let mut by_tag: HashMap<CompactString, RoaringBitmap> = HashMap::new();
        let mut always = RoaringBitmap::new();

        for (idx, route) in routes.into_iter().enumerate() {
            let route_id = idx as u32;
            let filters = route.filters();

            // Pre-compile all filters first so every invalid regex/hex is rejected upfront.
            let mut compiled_all = Vec::with_capacity(filters.len());
            for f in filters {
                compiled_all.push(CompiledFilter::compile(f)?);
            }

            let primary = select_primary_index(filters);
            let elided_idx: Option<usize> = match primary {
                PrimaryIndex::DstTrieExact {
                    filter_idx,
                    prefixes,
                } => {
                    for p in &prefixes {
                        let ok = dst_trie.insert(p.as_str(), route_id);
                        debug_assert!(ok);
                    }
                    Some(filter_idx)
                }
                PrimaryIndex::DstTriePrefix { prefix } => {
                    let ok = dst_trie.insert(&prefix, route_id);
                    debug_assert!(ok);
                    None
                }
                PrimaryIndex::Uid { filter_idx, uid } => {
                    by_uid.entry(uid).or_default().insert(route_id);
                    Some(filter_idx)
                }
                PrimaryIndex::Cid { filter_idx, cid } => {
                    by_cid.entry(cid).or_default().insert(route_id);
                    Some(filter_idx)
                }
                PrimaryIndex::Gid { filter_idx, gid } => {
                    by_gid.entry(gid).or_default().insert(route_id);
                    Some(filter_idx)
                }
                PrimaryIndex::Tag { filter_idx, tag } => {
                    by_tag.entry(tag).or_default().insert(route_id);
                    Some(filter_idx)
                }
                PrimaryIndex::SrcPrefix { prefix } => {
                    raw_src_prefixes.entry(prefix).or_default().insert(route_id);
                    None
                }
                PrimaryIndex::DstRegex {
                    filter_idx,
                    anchored,
                } => {
                    dst_regex_entries.push((anchored, route_id));
                    Some(filter_idx)
                }
                PrimaryIndex::SrcRegex {
                    filter_idx,
                    anchored,
                } => {
                    src_regex_entries.push((anchored, route_id));
                    Some(filter_idx)
                }
                PrimaryIndex::MsgRegex {
                    filter_idx,
                    anchored,
                } => {
                    msg_regex_entries.push((anchored, route_id));
                    Some(filter_idx)
                }
                PrimaryIndex::Always => {
                    always.insert(route_id);
                    None
                }
            };

            let residuals: Vec<CompiledFilter> = compiled_all
                .into_iter()
                .enumerate()
                .filter_map(|(i, cf)| {
                    if Some(i) == elided_idx || matches!(cf, CompiledFilter::Transparent) {
                        None
                    } else {
                        Some(cf)
                    }
                })
                .collect();

            entries.push(CompiledEntry { route, residuals });
        }

        // Build src_index radix trie with ancestor bitmap propagation so a single
        // `get_ancestor_value` returns the union of all matching source-address prefixes.
        let mut src_pairs: Vec<(String, RoaringBitmap)> = raw_src_prefixes.into_iter().collect();
        src_pairs.sort_by_key(|(k, _)| k.len());
        let mut src_index: Trie<String, RoaringBitmap> = Trie::new();
        for (prefix, mut bm) in src_pairs {
            if let Some(anc) = src_index.get_ancestor_value(&prefix) {
                bm |= anc;
            }
            src_index.insert(prefix, bm);
        }

        let dst_regex_set = RegexBucket::build(dst_regex_entries)?;
        let src_regex_set = RegexBucket::build(src_regex_entries)?;
        let msg_regex_set = RegexBucket::build(msg_regex_entries)?;
        let always_min_id = always.min().unwrap_or(u32::MAX);

        Ok(Self {
            entries,
            dst_trie,
            src_index,
            dst_regex_set,
            src_regex_set,
            msg_regex_set,
            by_uid,
            by_gid,
            by_cid,
            by_tag,
            always,
            always_min_id,
        })
    }
}

fn select_weighted<T: Clone>(
    targets: &[WeightedTarget<T>],
    is_available: impl Fn(&T) -> bool,
) -> Option<T> {
    let mut cumulative: SmallVec<[(&T, u64); 8]> = SmallVec::new();
    let mut total: u64 = 0;
    for target in targets {
        if target.weight > 0 && is_available(&target.connector) {
            total = total.saturating_add(u64::from(target.weight));
            cumulative.push((&target.connector, total));
        }
    }
    if total == 0 {
        return None;
    }
    let mut rng = rand::rng();
    let pick = rng.random_range(0..total);
    cumulative
        .iter()
        .find(|(_, threshold)| pick < *threshold)
        .map(|(conn, _)| (*conn).clone())
}

/// Selects a bound SMPP connector `Cid` for a matched `MtRoute`.
///
/// - `Default(cid)` / `Static(cid)`: returns `Some(cid)` if bound.
/// - `Failover(cids)`: returns the first `cid` in order where `is_bound(cid)` is true.
/// - `RandomRoundrobin(cids)`: picks uniformly at random among bound `cids`.
/// - `Weighted(targets)`: picks randomly proportional to `weight` among bound targets with `weight > 0`.
pub fn select_mt_connector(route: &MtRoute, is_bound: impl Fn(&Cid) -> bool) -> Option<Cid> {
    match &route.kind {
        MtRouteKind::Default(cid) | MtRouteKind::Static(cid) => is_bound(cid).then(|| cid.clone()),
        MtRouteKind::Failover(cids) => cids.iter().find(|c| is_bound(c)).cloned(),
        MtRouteKind::RandomRoundrobin(cids) => {
            let bound: SmallVec<[&Cid; 8]> = cids.iter().filter(|c| is_bound(c)).collect();
            let mut rng = rand::rng();
            bound.choose(&mut rng).map(|c| (*c).clone())
        }
        MtRouteKind::Weighted(targets) => select_weighted(targets, is_bound),
    }
}

/// Selects an available MO connector reference for a matched `MoRoute`.
pub fn select_mo_connector(
    route: &MoRoute,
    is_available: impl Fn(&MoConnectorRef) -> bool,
) -> Option<MoConnectorRef> {
    match &route.kind {
        MoRouteKind::Default(c) | MoRouteKind::Static(c) => is_available(c).then(|| c.clone()),
        MoRouteKind::Failover(refs) => refs.iter().find(|r| is_available(r)).cloned(),
        MoRouteKind::RandomRoundrobin(refs) => {
            let avail: SmallVec<[&MoConnectorRef; 8]> =
                refs.iter().filter(|r| is_available(r)).collect();
            let mut rng = rand::rng();
            avail.choose(&mut rng).map(|r| (*r).clone())
        }
        MoRouteKind::Weighted(targets) => select_weighted(targets, is_available),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_table_allows_mixed_http_and_smpps_mo_failover_routes() {
        let http_cid = Cid::new("http_hook").expect("valid cid");
        let mixed_route = MoRoute {
            order: 10,
            filters: vec![FilterDef::DestinationAddr("^2001$".to_owned())],
            kind: MoRouteKind::Failover(vec![
                MoConnectorRef::Smpps(CompactString::new("esme_primary")),
                MoConnectorRef::Http(http_cid.clone()),
            ]),
        };

        let table = CompiledTable::compile(vec![mixed_route]).expect("mixed MO failover compiles");
        let ctx = FilterContext {
            uid: None,
            gid: None,
            cid: None,
            source_addr: "628111",
            destination_addr: "2001",
            short_message: b"hi",
            data_coding: 0,
            tags: &[],
            custom_tlvs: &[],
            datetime: chrono::Utc::now(),
            user_balance_micros: None,
            user_submit_sm_count: None,
        };
        let resolved = table.resolve(&ctx).expect("should match mixed MO failover");
        assert_eq!(resolved.order, 10);
        assert_eq!(
            select_mo_connector(resolved, |r| matches!(r, MoConnectorRef::Http(_))),
            Some(MoConnectorRef::Http(http_cid))
        );

        // Non-Default mixed failover at order 0 must still be rejected.
        let invalid_order_zero = MoRoute {
            order: 0,
            filters: vec![],
            kind: MoRouteKind::Failover(vec![
                MoConnectorRef::Smpps(CompactString::new("esme_primary")),
                MoConnectorRef::Http(Cid::new("http_hook").expect("valid cid")),
            ]),
        };
        assert!(matches!(
            CompiledTable::compile(vec![invalid_order_zero]),
            Err(RouterError::InvalidOrder { order: 0, .. })
        ));
    }
}
