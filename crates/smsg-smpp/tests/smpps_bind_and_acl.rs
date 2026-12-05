use bytes::BytesMut;
use compact_str::CompactString;
use ipnet::IpNet;
use smsg_core::BindMode;
use smsg_smpp::{
    BindAuthResult, BindRequest, CommandId, CommandStatus, Pdu, PduBody, PduHeader, SessionInfo,
    SmppCodec, SmppServerConfig, SmppServerHandler, SmppServerRegistry, SmppServerStats, SubmitSm,
    SubmitSmOutcome, find_tlv, serve_connection, tlv_tag,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
struct AclUser {
    uid: CompactString,
    password: CompactString,
    enabled: bool,
    group_enabled: bool,
    can_bind: bool,
    max_bindings: Option<u32>,
    allowed_cidrs: Vec<IpNet>,
}

struct AclHandler {
    users: HashMap<CompactString, AclUser>,
}

impl AclHandler {
    fn new(users: Vec<(&str, AclUser)>) -> Self {
        Self {
            users: users
                .into_iter()
                .map(|(k, v)| (CompactString::new(k), v))
                .collect(),
        }
    }
}

fn ip_matches_cidr(peer_ip: IpAddr, cidrs: &[IpNet]) -> bool {
    if cidrs.is_empty() {
        return true;
    }
    let normalized = match peer_ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    cidrs.iter().any(|net| net.contains(&normalized))
}

impl SmppServerHandler for AclHandler {
    async fn authenticate_bind(
        &self,
        req: &BindRequest,
        _mode: BindMode,
        peer_addr: SocketAddr,
    ) -> BindAuthResult {
        let Some(user) = self.users.get(&req.system_id) else {
            return BindAuthResult::Rejected(CommandStatus::EsmeRinvpaswd);
        };
        if user.password != req.password {
            return BindAuthResult::Rejected(CommandStatus::EsmeRinvpaswd);
        }
        if !user.enabled || !user.group_enabled || !user.can_bind {
            return BindAuthResult::Rejected(CommandStatus::EsmeRbindfail);
        }
        if !ip_matches_cidr(peer_addr.ip(), &user.allowed_cidrs) {
            return BindAuthResult::Rejected(CommandStatus::EsmeRbindfail);
        }
        BindAuthResult::Ok {
            uid: user.uid.clone(),
            max_bindings: user.max_bindings,
        }
    }

    async fn on_submit_sm(&self, _session: &SessionInfo, _pdu: SubmitSm) -> SubmitSmOutcome {
        SubmitSmOutcome::Accepted {
            message_id: CompactString::new("msg-ok"),
            tlvs: Vec::new(),
        }
    }
}

async fn write_pdu<S: AsyncWrite + Unpin>(stream: &mut S, pdu: &Pdu) {
    let mut codec = SmppCodec::default();
    let mut buf = BytesMut::new();
    codec.encode(pdu, &mut buf).unwrap();
    stream.write_all(&buf).await.unwrap();
    stream.flush().await.unwrap();
}

async fn read_pdu<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut BytesMut) -> Option<Pdu> {
    let mut codec = SmppCodec::default();
    let mut scratch = [0u8; 4096];
    loop {
        if let Some(pdu) = codec.decode(buf).unwrap() {
            return Some(pdu);
        }
        let n = stream.read(&mut scratch).await.unwrap();
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&scratch[..n]);
    }
}

fn bind_pdu(cmd: CommandId, seq: u32, sys_id: &str, password: &str) -> Pdu {
    Pdu::bind_request(
        cmd,
        seq,
        BindRequest {
            system_id: CompactString::new(sys_id),
            password: CompactString::new(password),
            ..Default::default()
        },
    )
}

fn default_user(uid: &str, password: &str) -> AclUser {
    AclUser {
        uid: CompactString::new(uid),
        password: CompactString::new(password),
        enabled: true,
        group_enabled: true,
        can_bind: true,
        max_bindings: None,
        allowed_cidrs: Vec::new(),
    }
}

fn peer_v4(a: u8, b: u8, c: u8, d: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), 40000)
}

#[tokio::test]
async fn bind_all_three_modes_echo_system_id_and_interface_version() {
    let cfg = Arc::new(SmppServerConfig {
        system_id: CompactString::new("smsg-gw"),
        ..Default::default()
    });
    let handler = Arc::new(AclHandler::new(vec![(
        "alice",
        default_user("uid-alice", "s3cr3t"),
    )]));
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    for (req_cmd, expected_resp_cmd, mode_name) in [
        (
            CommandId::BindTransceiver,
            CommandId::BindTransceiverResp,
            "trx",
        ),
        (
            CommandId::BindTransmitter,
            CommandId::BindTransmitterResp,
            "tx",
        ),
        (CommandId::BindReceiver, CommandId::BindReceiverResp, "rx"),
    ] {
        let (mut client, server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            server,
            peer_v4(127, 0, 0, 1),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        write_pdu(&mut client, &bind_pdu(req_cmd, 7, "alice", "s3cr3t")).await;
        let mut rbuf = BytesMut::new();
        let resp = read_pdu(&mut client, &mut rbuf).await.expect(mode_name);
        assert_eq!(resp.command_id(), expected_resp_cmd);
        assert_eq!(resp.command_status(), CommandStatus::EsmeRok);
        assert_eq!(resp.sequence_number(), 7);
        let PduBody::BindResp(body) = resp.body else {
            panic!("expected BindResp body");
        };
        assert_eq!(body.system_id.as_str(), "smsg-gw");
        let iface_tlv = find_tlv(&body.tlvs, tlv_tag::SC_INTERFACE_VERSION)
            .expect("sc_interface_version TLV must be present");
        assert_eq!(iface_tlv.as_u8(), Some(0x34));

        write_pdu(&mut client, &Pdu::unbind(8)).await;
        let ur = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(ur.command_id(), CommandId::UnbindResp);
        drop(client);
        srv.await.unwrap();
    }

    assert_eq!(stats.bound_connections_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.bind_count.load(Ordering::Relaxed), 3);
    assert_eq!(stats.unbind_count.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn invalid_username_and_password_return_exact_16_byte_no_body_on_error() {
    let cfg = Arc::new(SmppServerConfig::default());
    let handler = Arc::new(AclHandler::new(vec![(
        "alice",
        default_user("uid-alice", "correct"),
    )]));
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    for (sys_id, pass) in [("unknown_user", "correct"), ("alice", "wrong_pass")] {
        let (mut client, server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            server,
            peer_v4(127, 0, 0, 1),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        write_pdu(
            &mut client,
            &bind_pdu(CommandId::BindTransceiver, 42, sys_id, pass),
        )
        .await;

        // Read raw bytes until EOF to verify exact 16-byte header-only wire frame (noBodyOnError).
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        assert_eq!(
            raw.len(),
            PduHeader::LEN,
            "error bind_resp must be exact 16-byte header-only"
        );
        assert_eq!(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]), 16);
        assert_eq!(
            u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]),
            CommandId::BindTransceiverResp.as_u32()
        );
        assert_eq!(
            u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]),
            CommandStatus::EsmeRinvpaswd.as_u32()
        );
        assert_eq!(u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]), 42);
        srv.await.unwrap();
    }
}

#[tokio::test]
async fn disabled_user_disabled_group_and_bind_false_rejected_with_rbindfail() {
    let mut disabled_user = default_user("u1", "pw");
    disabled_user.enabled = false;
    let mut disabled_group = default_user("u2", "pw");
    disabled_group.group_enabled = false;
    let mut no_bind = default_user("u3", "pw");
    no_bind.can_bind = false;

    let handler = Arc::new(AclHandler::new(vec![
        ("disabled_u", disabled_user),
        ("disabled_g", disabled_group),
        ("no_bind", no_bind),
    ]));
    let cfg = Arc::new(SmppServerConfig::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    for sys_id in ["disabled_u", "disabled_g", "no_bind"] {
        let (mut client, server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            server,
            peer_v4(127, 0, 0, 1),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        write_pdu(
            &mut client,
            &bind_pdu(CommandId::BindTransceiver, 1, sys_id, "pw"),
        )
        .await;
        let mut rbuf = BytesMut::new();
        let resp = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(resp.command_status(), CommandStatus::EsmeRbindfail);
        assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }
}

#[tokio::test]
async fn cidr_allowlist_ipv4_ipv6_and_ipv4_mapped_ipv6() {
    let mut user = default_user("cidr_u", "pw");
    user.allowed_cidrs = vec![
        "10.0.0.0/24".parse().unwrap(),
        "2001:db8::/32".parse().unwrap(),
    ];
    let handler = Arc::new(AclHandler::new(vec![("cidr_u", user)]));
    let cfg = Arc::new(SmppServerConfig::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let cases: Vec<(SocketAddr, CommandStatus)> = vec![
        (peer_v4(10, 0, 0, 5), CommandStatus::EsmeRok),
        (peer_v4(192, 168, 1, 5), CommandStatus::EsmeRbindfail),
        (
            SocketAddr::new(
                IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>().unwrap()),
                5000,
            ),
            CommandStatus::EsmeRok,
        ),
        (
            SocketAddr::new(IpAddr::V6("2001:db9::1".parse::<Ipv6Addr>().unwrap()), 5000),
            CommandStatus::EsmeRbindfail,
        ),
        // IPv4-mapped IPv6 ::ffff:10.0.0.5 must match 10.0.0.0/24
        (
            SocketAddr::new(
                IpAddr::V6("::ffff:10.0.0.5".parse::<Ipv6Addr>().unwrap()),
                5000,
            ),
            CommandStatus::EsmeRok,
        ),
        // IPv4-mapped IPv6 outside allowlist must be denied
        (
            SocketAddr::new(
                IpAddr::V6("::ffff:172.16.0.1".parse::<Ipv6Addr>().unwrap()),
                5000,
            ),
            CommandStatus::EsmeRbindfail,
        ),
    ];

    for (peer, expected) in cases {
        let (mut client, server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            server,
            peer,
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        write_pdu(
            &mut client,
            &bind_pdu(CommandId::BindTransceiver, 1, "cidr_u", "pw"),
        )
        .await;
        let mut rbuf = BytesMut::new();
        let resp = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(resp.command_status(), expected, "peer={peer}");
        drop(client);
        srv.await.unwrap();
    }
}

#[tokio::test]
async fn double_bind_returns_ralybnd_without_killing_active_session() {
    let handler = Arc::new(AclHandler::new(vec![("u", default_user("u", "pw"))]));
    let cfg = Arc::new(SmppServerConfig::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let (mut client, server) = tokio::io::duplex(4096);
    let srv = tokio::spawn(serve_connection(
        server,
        peer_v4(127, 0, 0, 1),
        cfg,
        handler,
        registry,
        stats,
        cancel,
        None,
    ));
    let mut rbuf = BytesMut::new();

    write_pdu(
        &mut client,
        &bind_pdu(CommandId::BindTransceiver, 1, "u", "pw"),
    )
    .await;
    assert_eq!(
        read_pdu(&mut client, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // Second bind on already-bound session -> ESME_RALYBND
    write_pdu(
        &mut client,
        &bind_pdu(CommandId::BindTransmitter, 2, "u", "pw"),
    )
    .await;
    let r2 = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(r2.command_id(), CommandId::BindTransmitterResp);
    assert_eq!(r2.command_status(), CommandStatus::EsmeRalybnd);
    assert_eq!(r2.sequence_number(), 2);

    // Active session must still accept submit_sm and enquire_link
    write_pdu(&mut client, &Pdu::enquire_link(3)).await;
    let r3 = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(r3.command_id(), CommandId::EnquireLinkResp);
    assert_eq!(r3.command_status(), CommandStatus::EsmeRok);

    write_pdu(&mut client, &Pdu::submit_sm(4, SubmitSm::default())).await;
    let r4 = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(r4.command_id(), CommandId::SubmitSmResp);
    assert_eq!(r4.command_status(), CommandStatus::EsmeRok);

    drop(client);
    srv.await.unwrap();
}

#[tokio::test]
async fn max_bindings_zero_one_and_32_concurrent_race_against_four() {
    let mut zero_u = default_user("zero", "pw");
    zero_u.max_bindings = Some(0);
    let mut one_u = default_user("one", "pw");
    one_u.max_bindings = Some(1);
    let mut four_u = default_user("four", "pw");
    four_u.max_bindings = Some(4);

    let handler = Arc::new(AclHandler::new(vec![
        ("zero", zero_u),
        ("one", one_u),
        ("four", four_u),
    ]));
    let cfg = Arc::new(SmppServerConfig::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    // 1. max_bindings = 0 rejects all
    {
        let (mut c, s) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            s,
            peer_v4(127, 0, 0, 1),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        write_pdu(
            &mut c,
            &bind_pdu(CommandId::BindTransceiver, 1, "zero", "pw"),
        )
        .await;
        let mut rbuf = BytesMut::new();
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRbindfail
        );
        srv.await.unwrap();
    }

    // 2. max_bindings = 1 rejects 2nd, allows after 1st drops/unbinds
    {
        let (mut c1, s1) = tokio::io::duplex(4096);
        let srv1 = tokio::spawn(serve_connection(
            s1,
            peer_v4(127, 0, 0, 1),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        write_pdu(
            &mut c1,
            &bind_pdu(CommandId::BindTransceiver, 1, "one", "pw"),
        )
        .await;
        let mut b1 = BytesMut::new();
        assert_eq!(
            read_pdu(&mut c1, &mut b1).await.unwrap().command_status(),
            CommandStatus::EsmeRok
        );

        // 2nd rejected
        let (mut c2, s2) = tokio::io::duplex(4096);
        let srv2 = tokio::spawn(serve_connection(
            s2,
            peer_v4(127, 0, 0, 1),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        write_pdu(
            &mut c2,
            &bind_pdu(CommandId::BindTransceiver, 2, "one", "pw"),
        )
        .await;
        let mut b2 = BytesMut::new();
        assert_eq!(
            read_pdu(&mut c2, &mut b2).await.unwrap().command_status(),
            CommandStatus::EsmeRbindfail
        );
        srv2.await.unwrap();

        // Drop 1st -> slot freed
        drop(c1);
        srv1.await.unwrap();

        // 3rd succeeds
        let (mut c3, s3) = tokio::io::duplex(4096);
        let srv3 = tokio::spawn(serve_connection(
            s3,
            peer_v4(127, 0, 0, 1),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        write_pdu(
            &mut c3,
            &bind_pdu(CommandId::BindTransceiver, 3, "one", "pw"),
        )
        .await;
        let mut b3 = BytesMut::new();
        assert_eq!(
            read_pdu(&mut c3, &mut b3).await.unwrap().command_status(),
            CommandStatus::EsmeRok
        );
        drop(c3);
        srv3.await.unwrap();
    }

    // 3. 32-task concurrent bind race against max_bindings = 4
    {
        let barrier = Arc::new(tokio::sync::Barrier::new(32));
        let mut tasks = Vec::new();
        let mut srvs = Vec::new();

        for i in 0..32u32 {
            let (mut client, server) = tokio::io::duplex(4096);
            srvs.push(tokio::spawn(serve_connection(
                server,
                peer_v4(127, 0, 0, 1),
                cfg.clone(),
                handler.clone(),
                registry.clone(),
                stats.clone(),
                cancel.clone(),
                None,
            )));
            let b = barrier.clone();
            tasks.push(tokio::spawn(async move {
                b.wait().await;
                write_pdu(
                    &mut client,
                    &bind_pdu(CommandId::BindTransceiver, i + 1, "four", "pw"),
                )
                .await;
                let mut rbuf = BytesMut::new();
                let resp = read_pdu(&mut client, &mut rbuf).await.unwrap();
                (resp.command_status(), client)
            }));
        }

        let mut ok = 0usize;
        let mut fail = 0usize;
        let mut held = Vec::new();
        for t in tasks {
            let (st, c) = t.await.unwrap();
            if st == CommandStatus::EsmeRok {
                ok += 1;
                held.push(c);
            } else {
                assert_eq!(st, CommandStatus::EsmeRbindfail);
                fail += 1;
            }
        }
        assert_eq!(ok, 4);
        assert_eq!(fail, 28);
        assert_eq!(registry.active_bind_count("four"), 4);

        drop(held);
        for s in srvs {
            s.await.unwrap();
        }
        assert_eq!(registry.active_bind_count("four"), 0);
    }
}

#[tokio::test]
async fn live_admin_unbind_user_with_and_without_ban_and_unban() {
    // Use uid ("uid-bob") distinct from system_id ("bob_sys") so we test BOTH system_id and uid ban checks.
    let handler = Arc::new(AclHandler::new(vec![(
        "bob_sys",
        default_user("uid-bob", "pw"),
    )]));
    let cfg = Arc::new(SmppServerConfig::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    // 1. Bind, kick with ban=false -> can rebind
    {
        let (mut c, s) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            s,
            peer_v4(127, 0, 0, 1),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        let mut rbuf = BytesMut::new();
        write_pdu(
            &mut c,
            &bind_pdu(CommandId::BindTransceiver, 1, "bob_sys", "pw"),
        )
        .await;
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRok
        );

        assert_eq!(registry.unbind_user("uid-bob", false), 1);
        assert!(!registry.is_banned("uid-bob"));
        let unbind_req = read_pdu(&mut c, &mut rbuf).await.unwrap();
        assert_eq!(unbind_req.command_id(), CommandId::Unbind);
        write_pdu(
            &mut c,
            &Pdu::unbind_resp(CommandStatus::EsmeRok, unbind_req.sequence_number()),
        )
        .await;
        srv.await.unwrap();
    }

    // 2. Rebind succeeds, then kick with ban=true (by uid) -> rebind rejected
    {
        let (mut c, s) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            s,
            peer_v4(127, 0, 0, 1),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        let mut rbuf = BytesMut::new();
        write_pdu(
            &mut c,
            &bind_pdu(CommandId::BindTransceiver, 1, "bob_sys", "pw"),
        )
        .await;
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRok
        );

        assert_eq!(registry.unbind_user("uid-bob", true), 1);
        assert!(registry.is_banned("uid-bob"));
        let unbind_req = read_pdu(&mut c, &mut rbuf).await.unwrap();
        assert_eq!(unbind_req.command_id(), CommandId::Unbind);
        write_pdu(
            &mut c,
            &Pdu::unbind_resp(CommandStatus::EsmeRok, unbind_req.sequence_number()),
        )
        .await;
        srv.await.unwrap();
    }

    // 3. Rebind while banned by uid -> rejected with ESME_RBINDFAIL
    {
        let (mut c, s) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            s,
            peer_v4(127, 0, 0, 1),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        let mut rbuf = BytesMut::new();
        write_pdu(
            &mut c,
            &bind_pdu(CommandId::BindTransceiver, 1, "bob_sys", "pw"),
        )
        .await;
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRbindfail
        );
        srv.await.unwrap();
    }

    // 4. Ban by system_id directly -> rejected even before authenticate_bind
    registry.unban_user("uid-bob");
    assert!(!registry.is_banned("uid-bob"));
    registry.unbind_user("bob_sys", true);
    {
        let (mut c, s) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            s,
            peer_v4(127, 0, 0, 1),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        let mut rbuf = BytesMut::new();
        write_pdu(
            &mut c,
            &bind_pdu(CommandId::BindTransceiver, 1, "bob_sys", "pw"),
        )
        .await;
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRbindfail
        );
        srv.await.unwrap();
    }

    // 5. Unban system_id -> rebind succeeds again
    registry.unban_user("bob_sys");
    {
        let (mut c, s) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            s,
            peer_v4(127, 0, 0, 1),
            cfg,
            handler,
            registry,
            stats,
            cancel,
            None,
        ));
        let mut rbuf = BytesMut::new();
        write_pdu(
            &mut c,
            &bind_pdu(CommandId::BindTransceiver, 1, "bob_sys", "pw"),
        )
        .await;
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRok
        );
        drop(c);
        srv.await.unwrap();
    }
}
