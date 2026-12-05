use crate::compile::CompiledTable;
use crate::routes::{InterceptorRule, MoRoute, MtRoute};
use arc_swap::{ArcSwap, Guard};
use compact_str::CompactString;
use smsg_core::{
    Cid, CompiledValueFilters, Gid, Group, HttpConnector, SmppClientConfig, Uid, User,
};
use std::collections::HashMap;
use std::sync::Arc;

/// Immutable, lock-free compiled configuration & routing snapshot of the gateway.
#[derive(Debug, Clone)]
pub struct GatewaySnapshot {
    pub version: u64,
    pub groups: HashMap<Gid, Group>,
    pub users_by_uid: HashMap<Uid, User>,
    pub users_by_username: HashMap<CompactString, Uid>,
    pub compiled_value_filters: HashMap<Uid, CompiledValueFilters>,
    pub smpp_connectors: HashMap<Cid, SmppClientConfig>,
    pub http_connectors: HashMap<Cid, HttpConnector>,
    pub mt_routes: CompiledTable<MtRoute>,
    pub mo_routes: CompiledTable<MoRoute>,
    pub mt_interceptors: CompiledTable<InterceptorRule>,
    pub mo_interceptors: CompiledTable<InterceptorRule>,
}

impl Default for GatewaySnapshot {
    fn default() -> Self {
        Self::empty()
    }
}

impl GatewaySnapshot {
    pub fn empty() -> Self {
        Self {
            version: 0,
            groups: HashMap::new(),
            users_by_uid: HashMap::new(),
            users_by_username: HashMap::new(),
            compiled_value_filters: HashMap::new(),
            smpp_connectors: HashMap::new(),
            http_connectors: HashMap::new(),
            mt_routes: CompiledTable::empty(),
            mo_routes: CompiledTable::empty(),
            mt_interceptors: CompiledTable::empty(),
            mo_interceptors: CompiledTable::empty(),
        }
    }

    #[inline]
    pub fn user_by_username(&self, username: &str) -> Option<&User> {
        let uid = self.users_by_username.get(username)?;
        self.users_by_uid.get(uid)
    }

    #[inline]
    pub fn is_group_enabled(&self, gid: &Gid) -> bool {
        self.groups.get(gid).is_some_and(|g| g.enabled)
    }
}

/// Atomic hot-swappable container for `GatewaySnapshot` using `arc-swap`.
#[derive(Debug)]
pub struct SnapshotStore(ArcSwap<GatewaySnapshot>);

impl Default for SnapshotStore {
    fn default() -> Self {
        Self::new(Arc::new(GatewaySnapshot::empty()))
    }
}

impl SnapshotStore {
    pub fn new(initial: Arc<GatewaySnapshot>) -> Self {
        Self(ArcSwap::new(initial))
    }

    #[inline]
    pub fn load(&self) -> Guard<Arc<GatewaySnapshot>> {
        self.0.load()
    }

    #[inline]
    pub fn load_full(&self) -> Arc<GatewaySnapshot> {
        self.0.load_full()
    }

    #[inline]
    pub fn swap(&self, next: Arc<GatewaySnapshot>) -> Arc<GatewaySnapshot> {
        self.0.swap(next)
    }

    #[inline]
    pub fn rcu<F>(&self, f: F) -> Arc<GatewaySnapshot>
    where
        F: FnMut(&Arc<GatewaySnapshot>) -> Arc<GatewaySnapshot>,
    {
        self.0.rcu(f)
    }
}
