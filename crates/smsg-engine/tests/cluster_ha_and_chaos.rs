mod common;

use bytes::Bytes;
use compact_str::CompactString;
use smallvec::SmallVec;
use smsg_core::{GatewayError, MoConnectorRef, Money, Uid};
use smsg_engine::{EngineConfig, GatewayEngine, MtSource, MtSubmitRequest};
use smsg_router::{MoRoute, MoRouteKind, MtRoute, MtRouteKind};
use smsg_sim::{SmscSimConfig, SmscSimulator};
use smsg_smpp::{CommandStatus, SubmitSm, Tlv, find_tlv, tlv_tag};
use smsg_sms::parse_dlr;
use smsg_store::{ClusterStoreConfig, ConfigStore, Ledger, QuotaOp};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use uuid::Uuid;

struct DockerClusterInfra {
    nats_name: String,
    pg_name: String,
    nats_url: String,
    postgres_url: String,
}

impl DockerClusterInfra {
    async fn start() -> Self {
        let id = Uuid::now_v7().simple().to_string();
        let nats_name = format!("smsg-test-nats-{id}");
        let pg_name = format!("smsg-test-pg-{id}");

        let nats_out = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &nats_name,
                "--tmpfs",
                "/data",
                "-p",
                "127.0.0.1:0:4222",
                "nats:2.11-alpine",
                "-js",
                "-sd",
                "/data",
            ])
            .output()
            .expect("spawn docker run nats");
        assert!(
            nats_out.status.success(),
            "docker run nats failed: {}",
            String::from_utf8_lossy(&nats_out.stderr)
        );

        let pg_out = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &pg_name,
                "--tmpfs",
                "/var/lib/postgresql/data",
                "-p",
                "127.0.0.1:0:5432",
                "-e",
                "POSTGRES_USER=smsg",
                "-e",
                "POSTGRES_PASSWORD=smsg",
                "-e",
                "POSTGRES_DB=smsg",
                "postgres:17-alpine",
            ])
            .output()
            .expect("spawn docker run postgres");
        if !pg_out.status.success() {
            let _ = Command::new("docker")
                .args(["rm", "-f", &nats_name])
                .output();
            panic!(
                "docker run postgres failed: {}",
                String::from_utf8_lossy(&pg_out.stderr)
            );
        }

        // Construct guard immediately so Drop always removes both containers even if readiness panics.
        let mut infra = Self {
            nats_name,
            pg_name,
            nats_url: String::new(),
            postgres_url: String::new(),
        };

        let nats_port = read_docker_port(&infra.nats_name, "4222/tcp");
        let pg_port = read_docker_port(&infra.pg_name, "5432/tcp");
        infra.nats_url = format!("nats://127.0.0.1:{nats_port}");
        infra.postgres_url = format!("postgres://smsg:smsg@127.0.0.1:{pg_port}/smsg");

        let deadline = Instant::now() + Duration::from_secs(45);

        // Wait for NATS JetStream TCP + client readiness.
        loop {
            if TcpStream::connect(("127.0.0.1", nats_port)).await.is_ok()
                && async_nats::connect(&infra.nats_url).await.is_ok()
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for NATS container {} on port {nats_port}",
                infra.nats_name
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // Wait for PostgreSQL TCP + SQL readiness (after initdb finishes).
        loop {
            if TcpStream::connect(("127.0.0.1", pg_port)).await.is_ok() {
                let pg_name_c = infra.pg_name.clone();
                let ready = tokio::task::spawn_blocking(move || {
                    Command::new("docker")
                        .args([
                            "exec",
                            "-e",
                            "PGPASSWORD=smsg",
                            &pg_name_c,
                            "psql",
                            "-h",
                            "127.0.0.1",
                            "-U",
                            "smsg",
                            "-d",
                            "smsg",
                            "-tAc",
                            "SELECT 1",
                        ])
                        .output()
                        .ok()
                        .is_some_and(|o| {
                            o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "1"
                        })
                })
                .await
                .unwrap_or(false);
                if ready {
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for Postgres container {} on port {pg_port}",
                infra.pg_name
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        infra
    }

    fn cluster_config(&self, node_id: &str) -> ClusterStoreConfig {
        ClusterStoreConfig {
            node_id: CompactString::new(node_id),
            nats_urls: vec![self.nats_url.clone()],
            postgres_url: self.postgres_url.clone(),
            stream_replicas: 1,
            lease_ttl_secs: 3,
            lease_renew_secs: 1,
            self_fence_secs: 2.2,
            credit_lease_chunk: Money::from_f64_rounded(5.0),
            credit_lease_ttl_secs: 3,
            mt_stream_max_bytes: 256 * 1024 * 1024,
            dlq_stream_max_bytes: 128 * 1024 * 1024,
            ..Default::default()
        }
    }

    async fn query_pg_scalar(&self, sql: &str) -> String {
        let pg_name = self.pg_name.clone();
        let sql_owned = sql.to_string();
        tokio::task::spawn_blocking(move || {
            let out = Command::new("docker")
                .args([
                    "exec",
                    "-e",
                    "PGPASSWORD=smsg",
                    &pg_name,
                    "psql",
                    "-h",
                    "127.0.0.1",
                    "-U",
                    "smsg",
                    "-d",
                    "smsg",
                    "-tAc",
                    &sql_owned,
                ])
                .output()
                .expect("docker exec psql");
            assert!(
                out.status.success(),
                "psql query `{sql_owned}` failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        })
        .await
        .expect("join psql blocking task")
    }
}

impl Drop for DockerClusterInfra {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.nats_name, &self.pg_name])
            .output();
    }
}

fn read_docker_port(container: &str, internal_port: &str) -> u16 {
    let out = Command::new("docker")
        .args(["port", container, internal_port])
        .output()
        .expect("docker port");
    assert!(
        out.status.success(),
        "docker port {container} {internal_port} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let first_line = stdout
        .lines()
        .next()
        .expect("docker port returned empty output")
        .trim();
    let port_str = first_line
        .rsplit(':')
        .next()
        .expect("malformed docker port output");
    port_str
        .parse::<u16>()
        .unwrap_or_else(|e| panic!("failed to parse host port from `{first_line}`: {e}"))
}

fn http_mt_req(username: &str, password: &str, dst: &str, text: &str) -> MtSubmitRequest {
    MtSubmitRequest {
        username: CompactString::new(username),
        password: Some(CompactString::new(password)),
        source_addr: Some(CompactString::const_new("ACME")),
        destination_addr: CompactString::new(dst),
        content: Some(text.to_string()),
        ..Default::default()
    }
}

/// Submits an MT with bounded retry on transient `RouteNotFound` / `ConnectorNotFound`
/// errors that can occur while delayed NATS config-change snapshots settle under load.
async fn submit_mt_retry(
    node: &GatewayEngine,
    source: MtSource,
    req: MtSubmitRequest,
    context: &str,
) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match node.submit_mt(source, req.clone()).await {
            Ok(_) => return,
            Err(GatewayError::RouteNotFound | GatewayError::ConnectorNotFound)
                if Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            Err(err) => panic!("{context}: {err:?}"),
        }
    }
}

#[tokio::test]
async fn cluster_config_sync_and_instant_auth_revocation() {
    let infra = DockerClusterInfra::start().await;
    let smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        dlr_enabled: false,
        ..Default::default()
    })
    .await
    .expect("start smsc");

    let node1 =
        GatewayEngine::open_cluster(infra.cluster_config("node-1"), EngineConfig::default())
            .await
            .expect("open node1");
    let node2 =
        GatewayEngine::open_cluster(infra.cluster_config("node-2"), EngineConfig::default())
            .await
            .expect("open node2");

    // Provision group g1, user u1 (alice/secret, balance 10.0), connector smsc1, default MT route on node1.
    let mut user = common::upsert_group_and_user(&node1, "g1", "u1", "alice", "secret", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
    })
    .await;
    let cid = common::upsert_smpp_connector(&node1, "smsc1", smsc.local_addr(), |c| {
        c.binds = 1;
    })
    .await;
    common::upsert_mt_route(
        &node1,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::from_f64_rounded(1.0),
        },
    )
    .await;

    let sync_start = Instant::now();
    node1.reload_snapshot().await.expect("node1 reload");

    // Wait for NATS smsg.cluster.config.changed to propagate snapshot to node2.
    common::wait_until(Duration::from_secs(10), || {
        let snap = node2.snapshots.load_full();
        snap.users_by_username.contains_key("alice") && snap.smpp_connectors.contains_key(&cid)
    })
    .await;
    let config_sync_ms = sync_start.elapsed().as_millis();
    eprintln!("[test1] config sync propagated to node2 in {config_sync_ms} ms");

    // Wait for connector bind to establish across cluster before submitting on node2.
    common::wait_until(Duration::from_secs(15), || {
        smsc.stats().snapshot().binds >= 1 && node2.connectors.is_bound(&cid)
    })
    .await;

    submit_mt_retry(
        &node2,
        MtSource::Http,
        http_mt_req("alice", "secret", "6281110001", "hello from node2"),
        "expected MT submit on node2 to succeed after config sync",
    )
    .await;
    common::wait_until(Duration::from_secs(15), || {
        smsc.stats().snapshot().submits_ok == 1
    })
    .await;

    // Disable user u1 (enabled = false, auth_epoch += 1) via node1.config_store.
    user.enabled = false;
    user.auth_epoch = user.auth_epoch.saturating_add(1);
    let revoke_start = Instant::now();
    node1
        .config_store
        .upsert_user(&user)
        .await
        .expect("disable user u1");

    // Verify node2 promptly rejects alice with GatewayError::Authentication.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match node2
            .submit_mt(
                MtSource::Http,
                http_mt_req("alice", "secret", "6281110002", "should fail"),
            )
            .await
        {
            Err(GatewayError::Authentication(_)) => {
                let revoke_ms = revoke_start.elapsed().as_millis();
                eprintln!("[test1] instant auth revocation propagated to node2 in {revoke_ms} ms");
                break;
            }
            other => {
                assert!(
                    Instant::now() < deadline,
                    "expected node2 to reject disabled user promptly, last result: {other:?}"
                );
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        }
    }

    node1.shutdown().await;
    node2.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn cluster_single_bind_smsc_fencing_and_zero_ralybnd_rolling_deploy() {
    let infra = DockerClusterInfra::start().await;
    let smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        dlr_enabled: false,
        max_binds: Some(1),
        ..Default::default()
    })
    .await
    .expect("start strict single-bind smsc");

    let node1 =
        GatewayEngine::open_cluster(infra.cluster_config("node-1"), EngineConfig::default())
            .await
            .expect("open node1");
    let node2 =
        GatewayEngine::open_cluster(infra.cluster_config("node-2"), EngineConfig::default())
            .await
            .expect("open node2");

    common::upsert_group_and_user(&node1, "g1", "u1", "alice", "secret", |_| {}).await;
    let cid = common::upsert_smpp_connector(&node1, "smsc1", smsc.local_addr(), |c| {
        c.binds = 1;
    })
    .await;
    common::upsert_mt_route(
        &node1,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::ZERO,
        },
    )
    .await;
    node1.reload_snapshot().await.expect("node1 reload");

    // Wait until exactly 1 node holds the single bind and both nodes have synced the snapshot + cluster lease.
    common::wait_until(Duration::from_secs(15), || {
        let st = smsc.stats().snapshot();
        let snap2 = node2.snapshots.load_full();
        st.binds >= 1
            && st.ralybnd_count == 0
            && node1.connectors.is_bound(&cid)
            && node2.connectors.is_bound(&cid)
            && snap2.smpp_connectors.contains_key(&cid)
            && snap2.users_by_username.contains_key("alice")
    })
    .await;
    assert_eq!(smsc.stats().snapshot().ralybnd_count, 0);

    // Submit 20 MTs on node1 and 20 MTs on node2.
    for i in 0..20 {
        submit_mt_retry(
            &node1,
            MtSource::Http,
            http_mt_req("alice", "secret", "6281111001", &format!("n1-{i}")),
            "node1 submit",
        )
        .await;
        submit_mt_retry(
            &node2,
            MtSource::Http,
            http_mt_req("alice", "secret", "6281111002", &format!("n2-{i}")),
            "node2 submit",
        )
        .await;
    }

    // Generous deadline: the full workspace runs ~134 tests + 10 Docker containers concurrently.
    common::wait_until(Duration::from_secs(30), || {
        smsc.stats().snapshot().submits_ok >= 40
    })
    .await;
    assert_eq!(
        smsc.stats().snapshot().ralybnd_count,
        0,
        "expected zero ESME_RALYBND during steady-state dual-node traffic"
    );

    // Identify which node holds the bind vs standby.
    let node1_slots = node1
        .lease_controller
        .as_ref()
        .expect("lease controller")
        .owned_slots()
        .await;
    let node2_slots = node2
        .lease_controller
        .as_ref()
        .expect("lease controller")
        .owned_slots()
        .await;
    assert_eq!(
        node1_slots.len() + node2_slots.len(),
        1,
        "expected exactly one node to own the single SMSC slot"
    );

    let (active_node, standby_node, active_label) = if !node1_slots.is_empty() {
        (node1, node2, "node-1")
    } else {
        (node2, node1, "node-2")
    };

    // Graceful rolling deploy: shut down active node and measure failover until standby delivers 20 more MTs.
    let failover_start = Instant::now();
    active_node.shutdown().await;

    // Wait for standby to take over the single bind.
    common::wait_until(Duration::from_secs(15), || {
        standby_node.connectors.can_submit(&cid)
    })
    .await;
    let takeover_ms = failover_start.elapsed().as_millis();

    for i in 0..20 {
        submit_mt_retry(
            &standby_node,
            MtSource::Http,
            http_mt_req("alice", "secret", "6281111003", &format!("post-{i}")),
            "standby submit",
        )
        .await;
    }

    // Generous deadline: the full workspace runs ~134 tests + 10 Docker containers concurrently.
    common::wait_until(Duration::from_secs(30), || {
        smsc.stats().snapshot().submits_ok >= 60
    })
    .await;
    let total_failover_delivery_ms = failover_start.elapsed().as_millis();
    eprintln!(
        "[test2] rolling deploy ({active_label} shutdown): bind takeover in {takeover_ms} ms, \
         +20 MTs delivered in {total_failover_delivery_ms} ms, ralybnd_count = {}",
        smsc.stats().snapshot().ralybnd_count
    );

    assert_eq!(
        smsc.stats().snapshot().ralybnd_count,
        0,
        "expected zero ESME_RALYBND during graceful rolling deploy"
    );

    standby_node.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn cluster_multi_bind_slots_rebalance_on_join_and_leave() {
    let infra = DockerClusterInfra::start().await;
    let smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        dlr_enabled: false,
        max_binds: Some(8),
        ..Default::default()
    })
    .await
    .expect("start 8-bind smsc");

    let node1 =
        GatewayEngine::open_cluster(infra.cluster_config("node-1"), EngineConfig::default())
            .await
            .expect("open node1");
    common::upsert_group_and_user(&node1, "g1", "u1", "alice", "secret", |_| {}).await;
    let cid = common::upsert_smpp_connector(&node1, "smsc8", smsc.local_addr(), |c| {
        c.binds = 8;
    })
    .await;
    node1.reload_snapshot().await.expect("node1 reload");

    let ctrl1 = node1.lease_controller.clone().expect("lease controller 1");
    let owned = |c: &std::sync::Arc<smsg_engine::cluster_ha::ConnectorLeaseController>| {
        let c = c.clone();
        async move { c.owned_slots().await.len() }
    };

    // Phase 1: a lone node owns all 8 bind slots.
    let deadline = Instant::now() + Duration::from_secs(10);
    while owned(&ctrl1).await != 8 {
        assert!(Instant::now() < deadline, "node1 never claimed all 8 slots");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    common::wait_until(Duration::from_secs(15), || {
        let st = smsc.stats().snapshot();
        st.binds >= 8 && st.ralybnd_count == 0
    })
    .await;

    // Phase 2: node2 joins; slots rebalance to a fair 4 + 4 split with no double bind.
    let join_start = Instant::now();
    let node2 =
        GatewayEngine::open_cluster(infra.cluster_config("node-2"), EngineConfig::default())
            .await
            .expect("open node2");
    let ctrl2 = node2.lease_controller.clone().expect("lease controller 2");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (a, b) = (owned(&ctrl1).await, owned(&ctrl2).await);
        if a == 4 && b == 4 {
            break;
        }
        assert!(a + b <= 8, "slot double-ownership detected: {a} + {b}");
        assert!(Instant::now() < deadline, "rebalance stalled at {a} + {b}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let rebalance_ms = join_start.elapsed().as_millis();
    common::wait_until(Duration::from_secs(15), || {
        node1.connectors.is_bound(&cid) && node2.connectors.is_bound(&cid)
    })
    .await;
    assert_eq!(smsc.stats().snapshot().ralybnd_count, 0);

    // Phase 3: node2 leaves gracefully; node1 reclaims all 8 slots.
    let leave_start = Instant::now();
    node2.shutdown().await;
    let deadline = Instant::now() + Duration::from_secs(15);
    while owned(&ctrl1).await != 8 {
        assert!(
            Instant::now() < deadline,
            "node1 never reclaimed all 8 slots"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let reclaim_ms = leave_start.elapsed().as_millis();
    common::wait_until(Duration::from_secs(15), || node1.connectors.is_bound(&cid)).await;
    assert_eq!(
        smsc.stats().snapshot().ralybnd_count,
        0,
        "expected zero ESME_RALYBND across join/leave rebalancing"
    );
    eprintln!(
        "[test5] 8-bind rebalance: join -> 4+4 in {rebalance_ms} ms, leave -> 8+0 in {reclaim_ms} ms"
    );

    node1.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn cluster_hard_crash_failover_and_credit_lease_reaper() {
    let infra = DockerClusterInfra::start().await;
    let smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        dlr_enabled: false,
        max_binds: Some(1),
        ..Default::default()
    })
    .await
    .expect("start smsc");

    // Start node1 first so node1 acquires the SMSC bind, then start node2.
    let node1 =
        GatewayEngine::open_cluster(infra.cluster_config("node-1"), EngineConfig::default())
            .await
            .expect("open node1");

    common::upsert_group_and_user(&node1, "g1", "u1", "alice", "secret", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(20.0));
        u.mt.quotas.early_decrement_percent = None;
    })
    .await;
    let cid = common::upsert_smpp_connector(&node1, "smsc1", smsc.local_addr(), |c| {
        c.binds = 1;
    })
    .await;
    common::upsert_mt_route(
        &node1,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::from_f64_rounded(1.0),
        },
    )
    .await;
    node1.reload_snapshot().await.expect("node1 reload");

    common::wait_until(Duration::from_secs(15), || {
        let st = smsc.stats().snapshot();
        st.binds >= 1 && st.ralybnd_count == 0 && node1.connectors.can_submit(&cid)
    })
    .await;

    let node2 =
        GatewayEngine::open_cluster(infra.cluster_config("node-2"), EngineConfig::default())
            .await
            .expect("open node2");
    common::wait_until(Duration::from_secs(15), || {
        node2
            .snapshots
            .load_full()
            .users_by_username
            .contains_key("alice")
    })
    .await;

    // Submit 3 MTs on node1: acquires a 5.0 credit lease, spends 3.0, holds 2.0 unspent locally.
    for i in 0..3 {
        submit_mt_retry(
            &node1,
            MtSource::Http,
            http_mt_req("alice", "secret", "6282220001", &format!("pre-crash-{i}")),
            "node1 submit",
        )
        .await;
    }
    common::wait_until(Duration::from_secs(20), || {
        smsc.stats().snapshot().submits_ok == 3
    })
    .await;

    // Wait for node1's 1s lease flush tick to record all 3.0 spent in PostgreSQL credit_leases
    // while keeping 2.0 unspent locally before we simulate the hard crash.
    let flush_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let spent = infra
            .query_pg_scalar(
                "SELECT COALESCE(SUM(spent_balance), 0) FROM credit_leases WHERE node_id = 'node-1' AND uid = 'u1'",
            )
            .await;
        if spent == "3000000" {
            break;
        }
        assert!(
            Instant::now() < flush_deadline,
            "expected node-1 credit_leases.spent_balance to reach 3000000 before crash, got `{spent}`"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Hard crash node1: drop WITHOUT calling shutdown()!
    let crash_start = Instant::now();
    drop(node1);

    // Wait for 3s lease TTL expiry and node2 to win the SMSC single-bind lease.
    common::wait_until(Duration::from_secs(20), || {
        node2.connectors.can_submit(&cid)
    })
    .await;
    let crash_failover_ms = crash_start.elapsed().as_millis();

    // Submit 2 new MTs on node2 and wait for all 5 total MTs to reach SMSC.
    for i in 0..2 {
        submit_mt_retry(
            &node2,
            MtSource::Http,
            http_mt_req("alice", "secret", "6282220002", &format!("post-crash-{i}")),
            "node2 submit after crash",
        )
        .await;
    }
    common::wait_until(Duration::from_secs(20), || {
        smsc.stats().snapshot().submits_ok == 5
    })
    .await;

    // Wait for node2's background reaper to delete node1's expired PostgreSQL credit lease.
    let reap_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let remaining_rows = infra
            .query_pg_scalar("SELECT COUNT(*) FROM credit_leases WHERE node_id = 'node-1'")
            .await;
        if remaining_rows == "0" {
            break;
        }
        assert!(
            Instant::now() < reap_deadline,
            "expected node-1 expired credit_leases row to be reaped, remaining count: {remaining_rows}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let reap_elapsed_ms = crash_start.elapsed().as_millis();
    eprintln!(
        "[test3] hard crash failover: bind takeover in {crash_failover_ms} ms, \
         credit lease reaped in {reap_elapsed_ms} ms"
    );

    // Gracefully shut down node2 so its unspent credit lease returns to user_quotas.
    node2.shutdown().await;
    smsc.shutdown();

    let balance_micros: i64 = infra
        .query_pg_scalar("SELECT balance_micros FROM user_quotas WHERE uid = 'u1'")
        .await
        .parse()
        .expect("parse balance_micros");
    assert_eq!(
        balance_micros, 15_000_000,
        "expected exact 15.0 balance (20.0 - 5 * 1.0 = 15_000_000 micros), got {balance_micros}"
    );
}

#[tokio::test]
async fn cluster_cross_node_dlr_rendezvous_and_esme_return_routing() {
    let infra = DockerClusterInfra::start().await;
    let smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        max_binds: Some(1),
        dlr_enabled: true,
        dlr_before_resp_prob: 0.5,
        ..Default::default()
    })
    .await
    .expect("start smsc with 50% early DLRs");

    // Start node2 first so node2 owns the single upstream SMSC bind.
    let node2 =
        GatewayEngine::open_cluster(infra.cluster_config("node-2"), EngineConfig::default())
            .await
            .expect("open node2");

    common::upsert_group_and_user(&node2, "g1", "u1", "alice", "secret", |_| {}).await;
    let cid = common::upsert_smpp_connector(&node2, "smsc1", smsc.local_addr(), |c| {
        c.binds = 1;
    })
    .await;
    common::upsert_mt_route(
        &node2,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::ZERO,
        },
    )
    .await;
    common::upsert_mo_route(
        &node2,
        &MoRoute {
            order: 0,
            filters: vec![],
            kind: MoRouteKind::Default(MoConnectorRef::Smpps(CompactString::const_new("alice"))),
        },
    )
    .await;
    node2.reload_snapshot().await.expect("node2 reload");

    // Wait until node2 holds the upstream SMSC bind.
    common::wait_until(Duration::from_secs(15), || {
        let st = smsc.stats().snapshot();
        st.binds >= 1 && st.ralybnd_count == 0 && node2.connectors.can_submit(&cid)
    })
    .await;
    assert_eq!(
        node2
            .lease_controller
            .as_ref()
            .expect("lease controller")
            .owned_slots()
            .await
            .len(),
        1
    );

    // Now start node1 (which will NOT hold the SMSC bind) and run SmppServer on node1.
    let node1 =
        GatewayEngine::open_cluster(infra.cluster_config("node-1"), EngineConfig::default())
            .await
            .expect("open node1");
    common::wait_until(Duration::from_secs(15), || {
        node1.connectors.is_bound(&cid)
            && node1
                .snapshots
                .load_full()
                .users_by_username
                .contains_key("alice")
    })
    .await;
    assert!(
        node1
            .lease_controller
            .as_ref()
            .expect("lease controller")
            .owned_slots()
            .await
            .is_empty(),
        "expected node2 to keep the single SMSC bind"
    );

    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&node1).await;
    let mut esme = common::TestEsmeClient::bind_transceiver(smpps_addr, "alice", "secret").await;

    // Submit 30 submit_sm PDUs (registered_delivery = 1) from ESME to node1.
    let mut submitted_ids = HashSet::with_capacity(30);
    for i in 0..30 {
        let pdu = SubmitSm {
            source_addr: CompactString::const_new("ALICE"),
            destination_addr: CompactString::from(format!("62833300{i:02}")),
            registered_delivery: 1,
            short_message: Bytes::from(format!("cross-node-dlr-{i}")),
            ..Default::default()
        };
        let (status, msg_id) = esme.submit_sm(pdu).await;
        assert_eq!(status, CommandStatus::EsmeRok, "submit #{i} failed");
        assert!(!msg_id.is_empty(), "expected non-empty message_id");
        assert!(
            submitted_ids.insert(msg_id.to_string()),
            "duplicate submit_sm_resp message_id {msg_id}"
        );
    }

    // Receive 30/30 deliver_sm DLR receipts on ESME bound to node1.
    let mut received_dlr_ids = HashSet::with_capacity(30);
    for idx in 0..30 {
        let dlr = esme.recv_deliver_sm(Duration::from_secs(15)).await;
        assert!(
            dlr.is_delivery_receipt(),
            "expected DLR deliver_sm #{idx}, got esm_class={:#x}",
            dlr.esm_class
        );
        let receipted_id = find_tlv(&dlr.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID)
            .map(Tlv::as_c_str_lossy)
            .unwrap_or_default();
        let parsed = parse_dlr(&dlr.short_message, None, None, None)
            .unwrap_or_else(|| panic!("failed to parse DLR #{idx}: {:?}", dlr.short_message));
        assert_eq!(
            parsed.stat.as_str(),
            "DELIVRD",
            "expected DELIVRD status on DLR #{idx}"
        );
        let id_key = if !receipted_id.is_empty() {
            receipted_id.to_string()
        } else {
            parsed.id.to_string()
        };
        assert!(
            submitted_ids.contains(&id_key),
            "received DLR for unknown msg_id `{id_key}`"
        );
        assert!(
            received_dlr_ids.insert(id_key.clone()),
            "received duplicate DLR for msg_id `{id_key}`"
        );
    }
    assert_eq!(received_dlr_ids.len(), 30, "expected 30/30 unique DLRs");
    assert_eq!(smsc.stats().snapshot().submits_ok, 30);

    // Inject 1 inbound MO via SmscSimulator (arrives on node2) -> routed across JetStream to ESME on node1.
    let sent_mo = smsc
        .send_mo(
            "6289990001",
            "5555",
            vec![(
                Bytes::from_static(b"HELLO CLUSTER MO"),
                0x00,
                SmallVec::new(),
            )],
        )
        .await
        .expect("send_mo");
    assert_eq!(sent_mo, 1);

    let mo = esme.recv_deliver_sm(Duration::from_secs(10)).await;
    assert!(
        !mo.is_delivery_receipt(),
        "expected MO deliver_sm, got delivery receipt"
    );
    assert_eq!(mo.source_addr.as_str(), "6289990001");
    assert_eq!(mo.destination_addr.as_str(), "5555");
    assert_eq!(mo.short_message.as_ref(), b"HELLO CLUSTER MO");

    eprintln!(
        "[test4] cross-node DLR rendezvous + MO return routing verified: 30/30 DELIVRD + 1/1 MO"
    );

    smpps_cancel.cancel();
    node1.shutdown().await;
    node2.shutdown().await;
    smsc.shutdown();
}

/// Verifies that cluster mode supports native PostgreSQL TLS (`sqlx` `tls-rustls-ring-native-roots`)
/// as required by Amazon RDS PostgreSQL 17 (`rds.force_ssl = 1`):
/// 1. Plaintext `sslmode=disable` is rejected by a `hostssl`-only PostgreSQL server.
/// 2. `sslmode=require` succeeds end-to-end through `GatewayEngine::open_cluster`.
/// 3. `sslmode=verify-full` without `sslrootcert` rejects an untrusted CA.
/// 4. `sslmode=verify-full&sslrootcert=<ca.pem>` succeeds with full CA + hostname verification.
#[tokio::test]
#[ignore = "requires Docker (nats:2.11-alpine + postgres:17-alpine)"]
async fn test5_postgres_tls_require_and_verify_full() {
    // 1. Generate a test CA and a server cert signed by that CA for `localhost` + `127.0.0.1`.
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "smsg-test-rds-ca");
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed ca");

    let mut srv_params =
        rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("server params");
    srv_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    let srv_key = rcgen::KeyPair::generate().expect("server key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_cert, &ca_key)
        .expect("sign server cert");

    let cert_dir = tempfile::tempdir().expect("tempdir for tls certs");
    let ca_pem_path = cert_dir.path().join("ca.pem");
    let srv_crt_path = cert_dir.path().join("server.crt");
    let srv_key_path = cert_dir.path().join("server.key");
    std::fs::write(&ca_pem_path, ca_cert.pem()).expect("write ca.pem");
    std::fs::write(&srv_crt_path, srv_cert.pem()).expect("write server.crt");
    std::fs::write(&srv_key_path, srv_key.serialize_pem()).expect("write server.key");

    // 2. Launch ephemeral NATS + TLS-only PostgreSQL 17 containers (guarded for cleanup on panic).
    let id = Uuid::now_v7().simple().to_string();
    let nats_name = format!("smsg-test-tls-nats-{id}");
    let pg_name = format!("smsg-test-tls-pg-{id}");

    struct Guard(String, String);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = Command::new("docker")
                .args(["rm", "-f", &self.0, &self.1])
                .output();
        }
    }
    let _guard = Guard(nats_name.clone(), pg_name.clone());

    let nats_out = Command::new("docker")
        .args([
            "run",
            "-d",
            "--name",
            &nats_name,
            "--tmpfs",
            "/data",
            "-p",
            "127.0.0.1:0:4222",
            "nats:2.11-alpine",
            "-js",
            "-sd",
            "/data",
        ])
        .output()
        .expect("spawn docker run nats");
    assert!(
        nats_out.status.success(),
        "docker run nats failed: {}",
        String::from_utf8_lossy(&nats_out.stderr)
    );

    // Mount cert_dir read-only at /certs-in, copy to /tmp/pgssl owned by postgres:postgres (0600),
    // and enforce TLS-only TCP auth (`hostssl` without `host` fallback) just like RDS `rds.force_ssl = 1`.
    let cert_mount = format!("{}:/certs-in:ro", cert_dir.path().display());
    let pg_bootstrap = "\
        mkdir -p /tmp/pgssl /docker-entrypoint-initdb.d && \
        cp /certs-in/server.crt /tmp/pgssl/server.crt && \
        cp /certs-in/server.key /tmp/pgssl/server.key && \
        chown -R postgres:postgres /tmp/pgssl && \
        chmod 600 /tmp/pgssl/server.key && \
        printf '#!/bin/sh\\ncat <<EOF > \"$PGDATA/pg_hba.conf\"\\nlocal all all trust\\nhostssl all all 0.0.0.0/0 scram-sha-256\\nhostssl all all ::/0 scram-sha-256\\nEOF\\n' > /docker-entrypoint-initdb.d/00-force-ssl.sh && \
        chmod +x /docker-entrypoint-initdb.d/00-force-ssl.sh && \
        exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/pgssl/server.crt -c ssl_key_file=/tmp/pgssl/server.key";

    let pg_out = Command::new("docker")
        .args([
            "run",
            "-d",
            "--name",
            &pg_name,
            "--tmpfs",
            "/var/lib/postgresql/data",
            "-p",
            "127.0.0.1:0:5432",
            "-v",
            &cert_mount,
            "-e",
            "POSTGRES_USER=smsg",
            "-e",
            "POSTGRES_PASSWORD=smsg",
            "-e",
            "POSTGRES_DB=smsg",
            "postgres:17-alpine",
            "sh",
            "-c",
            pg_bootstrap,
        ])
        .output()
        .expect("spawn docker run postgres tls");
    assert!(
        pg_out.status.success(),
        "docker run postgres tls failed: {}",
        String::from_utf8_lossy(&pg_out.stderr)
    );

    let nats_port = read_docker_port(&nats_name, "4222/tcp");
    let pg_port = read_docker_port(&pg_name, "5432/tcp");
    let nats_url = format!("nats://127.0.0.1:{nats_port}");

    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if TcpStream::connect(("127.0.0.1", nats_port)).await.is_ok()
            && async_nats::connect(&nats_url).await.is_ok()
        {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for NATS");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    loop {
        if TcpStream::connect(("127.0.0.1", pg_port)).await.is_ok() {
            let pg_name_c = pg_name.clone();
            let ready = tokio::task::spawn_blocking(move || {
                Command::new("docker")
                    .args([
                        "exec",
                        "-e",
                        "PGPASSWORD=smsg",
                        &pg_name_c,
                        "psql",
                        "-U",
                        "smsg",
                        "-d",
                        "smsg",
                        "-c",
                        "SELECT 1",
                    ])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
            })
            .await
            .unwrap_or(false);
            if ready {
                break;
            }
        }
        assert!(Instant::now() < deadline, "timed out waiting for TLS PG");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let make_cfg = |node: &str, pg_url: String| ClusterStoreConfig {
        node_id: CompactString::new(node),
        nats_urls: vec![nats_url.clone()],
        postgres_url: pg_url,
        stream_replicas: 1,
        lease_ttl_secs: 6,
        lease_renew_secs: 2,
        self_fence_secs: 4.0,
        credit_lease_chunk: Money::from_f64_rounded(10.0),
        credit_lease_ttl_secs: 30,
        mt_stream_max_bytes: 256 * 1024 * 1024,
        dlq_stream_max_bytes: 128 * 1024 * 1024,
        ..Default::default()
    };

    // Case A: plaintext `sslmode=disable` MUST be rejected by `hostssl`-only Postgres.
    let disabled_url = format!("postgres://smsg:smsg@127.0.0.1:{pg_port}/smsg?sslmode=disable");
    let err = GatewayEngine::open_cluster(
        make_cfg("tls-disabled", disabled_url),
        EngineConfig::default(),
    )
    .await
    .err()
    .expect("sslmode=disable must fail against hostssl-only postgres");
    eprintln!("[test5] sslmode=disable rejected as expected: {err}");

    // Case B: `sslmode=require` MUST succeed (RDS default without downloading CA bundle).
    let require_url = format!("postgres://smsg:smsg@127.0.0.1:{pg_port}/smsg?sslmode=require");
    let engine_req =
        GatewayEngine::open_cluster(make_cfg("tls-req", require_url), EngineConfig::default())
            .await
            .expect("sslmode=require should connect over TLS");
    engine_req
        .config_store
        .upsert_group(&smsg_core::Group::new(
            smsg_core::Gid::new("tls-grp").unwrap(),
        ))
        .await
        .expect("upsert group over TLS");
    engine_req.shutdown().await;

    // Case C: `sslmode=verify-full` WITHOUT `sslrootcert` MUST reject our self-signed CA.
    let unverified_url =
        format!("postgres://smsg:smsg@localhost:{pg_port}/smsg?sslmode=verify-full");
    let err = GatewayEngine::open_cluster(
        make_cfg("tls-unverified", unverified_url),
        EngineConfig::default(),
    )
    .await
    .err()
    .expect("sslmode=verify-full without sslrootcert must reject self-signed CA");
    eprintln!("[test5] sslmode=verify-full without CA rejected as expected: {err}");

    // Case D: `sslmode=verify-full&sslrootcert=<ca.pem>` MUST succeed and read back persisted state.
    let verified_url = format!(
        "postgres://smsg:smsg@localhost:{pg_port}/smsg?sslmode=verify-full&sslrootcert={}",
        ca_pem_path.display()
    );
    let engine_vf =
        GatewayEngine::open_cluster(make_cfg("tls-vf", verified_url), EngineConfig::default())
            .await
            .expect("sslmode=verify-full with sslrootcert should connect over verified TLS");
    let grp = engine_vf
        .config_store
        .get_group(&smsg_core::Gid::new("tls-grp").unwrap())
        .await
        .expect("get group over verified TLS")
        .expect("group persisted from sslmode=require session");
    assert_eq!(grp.gid.as_str(), "tls-grp");
    engine_vf.shutdown().await;
    eprintln!("[test5] PostgreSQL TLS sslmode=require + sslmode=verify-full verified end-to-end");
}

#[tokio::test]
async fn cluster_h23_negative_adjust_sms_revokes_peer_lease_and_concurrent_ops_no_deadlock() {
    let infra = DockerClusterInfra::start().await;
    let smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        dlr_enabled: false,
        max_binds: Some(1),
        ..Default::default()
    })
    .await
    .expect("start smsc");

    let node1 =
        GatewayEngine::open_cluster(infra.cluster_config("node-1"), EngineConfig::default())
            .await
            .expect("open node1");

    // 1. Verify 0004 migration created idx_credit_leases_uid on credit_leases(uid).
    let idx_count = infra
        .query_pg_scalar(
            "SELECT COUNT(*) FROM pg_indexes
             WHERE tablename = 'credit_leases' AND indexname = 'idx_credit_leases_uid'",
        )
        .await;
    assert_eq!(idx_count, "1", "expected idx_credit_leases_uid index");

    // 2. Provision user u1 with 2000 SMS so node2 leases 1000 SMS (leaving 1000 in user_quotas).
    common::upsert_group_and_user(&node1, "g1", "u1", "alice", "secret", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(100.0));
        u.mt.quotas.submit_sm_count = Some(2_000);
        u.mt.quotas.early_decrement_percent = None;
    })
    .await;
    let cid = common::upsert_smpp_connector(&node1, "smsc1", smsc.local_addr(), |c| {
        c.binds = 1;
    })
    .await;
    common::upsert_mt_route(
        &node1,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::from_f64_rounded(0.01),
        },
    )
    .await;
    node1.reload_snapshot().await.expect("node1 reload");

    common::wait_until(Duration::from_secs(15), || {
        smsc.stats().snapshot().binds >= 1 && node1.connectors.can_submit(&cid)
    })
    .await;

    let node2 =
        GatewayEngine::open_cluster(infra.cluster_config("node-2"), EngineConfig::default())
            .await
            .expect("open node2");
    common::wait_until(Duration::from_secs(15), || {
        let snap = node2.snapshots.load_full();
        snap.users_by_username.contains_key("alice") && !snap.mt_routes.is_empty()
    })
    .await;

    // Submit 1 MT on node2: acquires a 1000-SMS lease, leaving 1000 SMS in user_quotas and 999 on node2.
    submit_mt_retry(
        &node2,
        MtSource::Http,
        http_mt_req("alice", "secret", "6283330001", "lease-seed"),
        "node2 seed lease submit",
    )
    .await;
    common::wait_until(Duration::from_secs(15), || {
        smsc.stats().snapshot().submits_ok == 1
    })
    .await;

    let lease_count_before = infra
        .query_pg_scalar(
            "SELECT COUNT(*) FROM credit_leases WHERE node_id = 'node-2' AND uid = 'u1'",
        )
        .await;
    assert_eq!(lease_count_before, "1");

    // 3. Admin on node1 calls AdjustSmsCount(-1500): must revoke node2's peer lease (returning 999
    //    unspent SMS to user_quotas' 1000 -> 1999) and reduce total SMS to 499 (not clamped to 0
    //    with node2 still holding 999).
    let uid = Uid::new("u1").unwrap();
    let after = node1
        .ledger
        .apply_quota_change(&uid, QuotaOp::AdjustSmsCount(-1_500))
        .await
        .expect("apply AdjustSmsCount(-1500)");
    assert_eq!(after.submit_sm_count, Some(499));

    let lease_count_after = infra
        .query_pg_scalar("SELECT COUNT(*) FROM credit_leases WHERE uid = 'u1'")
        .await;
    assert_eq!(
        lease_count_after, "0",
        "peer lease must be revoked on negative AdjustSmsCount"
    );

    let pg_sms: i64 = infra
        .query_pg_scalar("SELECT sms_count FROM user_quotas WHERE uid = 'u1'")
        .await
        .parse()
        .expect("parse sms_count");
    assert_eq!(pg_sms, 499);

    // 4. Verify node2 observes the revocation on its next flush/charge and sees 499 SMS remaining.
    node2
        .ledger
        .checkpoint(0)
        .await
        .expect("node2 flush after revocation");
    assert_eq!(
        node2
            .ledger
            .get_quotas(&uid)
            .and_then(|q| q.submit_sm_count),
        Some(499)
    );

    // 5. Concurrent multi-user quota + ledger stress across node1 and node2 must complete with zero deadlocks.
    let mut stress_uids = Vec::new();
    for i in 0..3 {
        let u = format!("hu{i}");
        let uname = format!("user_{i}");
        common::upsert_group_and_user(&node1, "g1", &u, &uname, "secret", |usr| {
            usr.mt.quotas.balance = Some(Money::from_f64_rounded(1_000.0));
            usr.mt.quotas.submit_sm_count = Some(100_000);
        })
        .await;
        stress_uids.push(Uid::new(u).unwrap());
    }

    let mut set = tokio::task::JoinSet::new();
    let l1 = node1.ledger.clone();
    let l2 = node2.ledger.clone();
    let u_a = stress_uids.clone();
    let u_b = stress_uids.clone();
    set.spawn(async move {
        for r in 0..15 {
            for u in &u_a {
                l1.apply_quota_change(
                    u,
                    if r % 2 == 0 {
                        QuotaOp::AdjustSmsCount(-1)
                    } else {
                        QuotaOp::AdjustBalance(Money::from_micros(-1_000))
                    },
                )
                .await
                .expect("node1 apply_quota_change deadlock-free");
            }
            l1.checkpoint(0).await.expect("node1 flush deadlock-free");
        }
    });
    set.spawn(async move {
        for r in 0..15 {
            for u in u_b.iter().rev() {
                l2.apply_quota_change(
                    u,
                    if r % 2 == 0 {
                        QuotaOp::SetSmsCount(Some(100_000))
                    } else {
                        QuotaOp::AdjustSmsCount(5)
                    },
                )
                .await
                .expect("node2 apply_quota_change deadlock-free");
            }
            l2.checkpoint(0).await.expect("node2 flush deadlock-free");
        }
    });
    while let Some(res) = set.join_next().await {
        res.expect("stress task panicked");
    }

    node1.shutdown().await;
    node2.shutdown().await;
    smsc.shutdown();
}
