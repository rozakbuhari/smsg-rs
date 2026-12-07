use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use smsg_core::BindMode;
use smsg_smpp::{
    BindAuthResult, BindRequest, CancelSm, CommandId, CommandStatus, DataSm, DeliverSm, Outbind,
    Pdu, PduBody, PduHeader, QuerySm, SessionInfo, SessionState, SmppCodec, SmppServerConfig,
    SmppServerHandler, SmppServerRegistry, SmppServerStats, SubmitSm, SubmitSmOutcome,
    serve_connection,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct OkHandler;

impl SmppServerHandler for OkHandler {
    async fn authenticate_bind(
        &self,
        req: &BindRequest,
        _mode: BindMode,
        _peer_addr: SocketAddr,
    ) -> BindAuthResult {
        BindAuthResult::Ok {
            uid: req.system_id.clone(),
            max_bindings: None,
        }
    }

    async fn on_submit_sm(&self, _session: &SessionInfo, _pdu: SubmitSm) -> SubmitSmOutcome {
        SubmitSmOutcome::Accepted {
            message_id: CompactString::new("id-1"),
            tlvs: Vec::new(),
        }
    }
}

fn test_peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41000)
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

fn bind_pdu(cmd: CommandId, seq: u32, sys_id: &str) -> Pdu {
    Pdu::bind_request(
        cmd,
        seq,
        BindRequest {
            system_id: CompactString::new(sys_id),
            password: CompactString::new("pw"),
            ..Default::default()
        },
    )
}

fn disallowed_pdus() -> Vec<(&'static str, Pdu)> {
    vec![
        ("deliver_sm", Pdu::deliver_sm(10, DeliverSm::default())),
        (
            "query_sm",
            Pdu::new(
                PduHeader::new(CommandId::QuerySm, CommandStatus::EsmeRok, 11),
                PduBody::QuerySm(QuerySm::default()),
            ),
        ),
        (
            "cancel_sm",
            Pdu::new(
                PduHeader::new(CommandId::CancelSm, CommandStatus::EsmeRok, 12),
                PduBody::CancelSm(CancelSm::default()),
            ),
        ),
        (
            "replace_sm",
            Pdu::new(
                PduHeader::new(CommandId::ReplaceSm, CommandStatus::EsmeRok, 13),
                PduBody::ReplaceSm(Box::default()),
            ),
        ),
        (
            "submit_multi",
            Pdu::new(
                PduHeader::new(CommandId::SubmitMulti, CommandStatus::EsmeRok, 14),
                PduBody::SubmitMulti(Box::default()),
            ),
        ),
        (
            "outbind",
            Pdu::new(
                PduHeader::new(CommandId::Outbind, CommandStatus::EsmeRok, 15),
                PduBody::Outbind(Outbind::default()),
            ),
        ),
        (
            "other_0xDEAD",
            Pdu::new(
                PduHeader::new(CommandId::Other(0xDEAD), CommandStatus::EsmeRok, 16),
                PduBody::Raw(Bytes::from_static(b"abcd")),
            ),
        ),
    ]
}

#[test]
fn session_state_helper_methods() {
    assert!(!SessionState::Open.is_bound());
    assert_eq!(SessionState::Open.bind_mode(), None);
    assert!(SessionState::BoundTx.can_accept_submit());
    assert!(!SessionState::BoundTx.can_send_deliver());
    assert_eq!(
        SessionState::BoundTx.bind_mode(),
        Some(BindMode::Transmitter)
    );
    assert!(!SessionState::BoundRx.can_accept_submit());
    assert!(SessionState::BoundRx.can_send_deliver());
    assert_eq!(SessionState::BoundRx.bind_mode(), Some(BindMode::Receiver));
    assert!(SessionState::BoundTrx.can_accept_submit());
    assert!(SessionState::BoundTrx.can_send_deliver());
    assert_eq!(
        SessionState::BoundTrx.bind_mode(),
        Some(BindMode::Transceiver)
    );
    assert!(!SessionState::UnbindPending.is_bound());
    assert_eq!(SessionState::UnbindPending.bind_mode(), None);
    assert!(!SessionState::UnbindReceived.is_bound());
}

#[tokio::test]
async fn command_whitelist_rejects_disallowed_commands_and_nacks_unsupported_bound_commands() {
    tokio::time::pause();

    let cfg = Arc::new(SmppServerConfig::default());
    let handler = Arc::new(OkHandler);
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    // Test every disallowed/unsupported command in BOTH OPEN and BOUND_TRX states.
    for bind_first in [false, true] {
        for (name, pdu) in disallowed_pdus() {
            let (mut client, server) = tokio::io::duplex(4096);
            let srv = tokio::spawn(serve_connection(
                server,
                test_peer(),
                cfg.clone(),
                handler.clone(),
                registry.clone(),
                stats.clone(),
                cancel.clone(),
                None,
            ));
            let mut rbuf = BytesMut::new();

            if bind_first {
                write_pdu(&mut client, &bind_pdu(CommandId::BindTransceiver, 1, "wl")).await;
                assert_eq!(
                    read_pdu(&mut client, &mut rbuf)
                        .await
                        .unwrap()
                        .command_status(),
                    CommandStatus::EsmeRok
                );
            }

            let expected_seq = pdu.sequence_number();
            let is_unsupported_bound_cmd = bind_first
                && matches!(
                    pdu.command_id(),
                    CommandId::QuerySm
                        | CommandId::CancelSm
                        | CommandId::ReplaceSm
                        | CommandId::SubmitMulti
                );

            write_pdu(&mut client, &pdu).await;
            let resp = read_pdu(&mut client, &mut rbuf)
                .await
                .unwrap_or_else(|| panic!("expected generic_nack for {name} (bound={bind_first})"));
            assert_eq!(resp.command_id(), CommandId::GenericNack, "{name}");
            assert_eq!(resp.sequence_number(), expected_seq, "{name}");

            if is_unsupported_bound_cmd {
                assert_eq!(
                    resp.command_status(),
                    CommandStatus::EsmeRinvcmdid,
                    "{name} in bound state must return ESME_RINVCMDID"
                );
                // Session MUST remain open and healthy after ESME_RINVCMDID.
                write_pdu(&mut client, &Pdu::enquire_link(900)).await;
                let el_resp = read_pdu(&mut client, &mut rbuf)
                    .await
                    .expect("session must stay alive after unsupported bound command");
                assert_eq!(el_resp.command_id(), CommandId::EnquireLinkResp);
                assert_eq!(el_resp.command_status(), CommandStatus::EsmeRok);
                assert_eq!(el_resp.sequence_number(), 900);
                write_pdu(&mut client, &Pdu::unbind(901)).await;
                let _ = read_pdu(&mut client, &mut rbuf).await;
            } else {
                assert_eq!(
                    resp.command_status(),
                    CommandStatus::EsmeRsyserr,
                    "{name} (bound={bind_first})"
                );
                assert!(
                    read_pdu(&mut client, &mut rbuf).await.is_none(),
                    "{name} must disconnect"
                );
            }
            srv.await.unwrap();
        }
    }
    assert_eq!(stats.connected_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.bound_connections_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn pre_bind_open_guards_and_bound_rx_role_guards() {
    tokio::time::pause();

    let cfg = Arc::new(SmppServerConfig::default());
    let handler = Arc::new(OkHandler);
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    // 1. submit_sm in OPEN -> ESME_RINVBNDSTS + disconnect
    {
        let (mut c, s) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            s,
            test_peer(),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        write_pdu(&mut c, &Pdu::submit_sm(1, SubmitSm::default())).await;
        let mut rbuf = BytesMut::new();
        let r = read_pdu(&mut c, &mut rbuf).await.unwrap();
        assert_eq!(r.command_id(), CommandId::SubmitSmResp);
        assert_eq!(r.command_status(), CommandStatus::EsmeRinvbndsts);
        assert!(read_pdu(&mut c, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    // 2. data_sm in OPEN -> ESME_RINVBNDSTS + disconnect
    {
        let (mut c, s) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            s,
            test_peer(),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        write_pdu(&mut c, &Pdu::data_sm(2, DataSm::default())).await;
        let mut rbuf = BytesMut::new();
        let r = read_pdu(&mut c, &mut rbuf).await.unwrap();
        assert_eq!(r.command_id(), CommandId::DataSmResp);
        assert_eq!(r.command_status(), CommandStatus::EsmeRinvbndsts);
        assert!(read_pdu(&mut c, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    // 3. unbind in OPEN -> ESME_RINVBNDSTS + disconnect
    {
        let (mut c, s) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            s,
            test_peer(),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        write_pdu(&mut c, &Pdu::unbind(3)).await;
        let mut rbuf = BytesMut::new();
        let r = read_pdu(&mut c, &mut rbuf).await.unwrap();
        assert_eq!(r.command_id(), CommandId::UnbindResp);
        assert_eq!(r.command_status(), CommandStatus::EsmeRinvbndsts);
        assert!(read_pdu(&mut c, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    // 4. enquire_link in OPEN -> ESME_RINVBNDSTS WITHOUT disconnect, then bind_rx, then submit_sm -> disconnect
    {
        let (mut c, s) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            s,
            test_peer(),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        let mut rbuf = BytesMut::new();
        write_pdu(&mut c, &Pdu::enquire_link(4)).await;
        let r = read_pdu(&mut c, &mut rbuf).await.unwrap();
        assert_eq!(r.command_id(), CommandId::EnquireLinkResp);
        assert_eq!(r.command_status(), CommandStatus::EsmeRinvbndsts);

        // Still open: bind_rx succeeds
        write_pdu(&mut c, &bind_pdu(CommandId::BindReceiver, 5, "rx1")).await;
        let br = read_pdu(&mut c, &mut rbuf).await.unwrap();
        assert_eq!(br.command_id(), CommandId::BindReceiverResp);
        assert_eq!(br.command_status(), CommandStatus::EsmeRok);

        // submit_sm on BOUND_RX -> ESME_RINVBNDSTS + disconnect
        write_pdu(&mut c, &Pdu::submit_sm(6, SubmitSm::default())).await;
        let sr = read_pdu(&mut c, &mut rbuf).await.unwrap();
        assert_eq!(sr.command_id(), CommandId::SubmitSmResp);
        assert_eq!(sr.command_status(), CommandStatus::EsmeRinvbndsts);
        assert!(read_pdu(&mut c, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    // 5. data_sm on BOUND_RX -> ESME_RINVBNDSTS + disconnect
    {
        let (mut c, s) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            s,
            test_peer(),
            cfg,
            handler,
            registry,
            stats.clone(),
            cancel,
            None,
        ));
        let mut rbuf = BytesMut::new();
        write_pdu(&mut c, &bind_pdu(CommandId::BindReceiver, 1, "rx2")).await;
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRok
        );
        write_pdu(&mut c, &Pdu::data_sm(2, DataSm::default())).await;
        let dr = read_pdu(&mut c, &mut rbuf).await.unwrap();
        assert_eq!(dr.command_id(), CommandId::DataSmResp);
        assert_eq!(dr.command_status(), CommandStatus::EsmeRinvbndsts);
        assert!(read_pdu(&mut c, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    assert_eq!(stats.bound_rx_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn bind_to_pre_bind_idle_timeout_closes_cleanly() {
    tokio::time::pause();

    let cfg = Arc::new(SmppServerConfig {
        bind_timeout: Duration::from_secs(30),
        ..Default::default()
    });
    let handler = Arc::new(OkHandler);
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let (mut client, server) = tokio::io::duplex(4096);
    let srv = tokio::spawn(serve_connection(
        server,
        test_peer(),
        cfg,
        handler,
        registry,
        stats.clone(),
        cancel,
        None,
    ));

    // Yield so server task starts and increments connected_count
    tokio::task::yield_now().await;
    assert_eq!(stats.connected_count.load(Ordering::Relaxed), 1);

    // Advance virtual time past bind_to (30s) with zero real-time sleep
    tokio::time::advance(Duration::from_secs(31)).await;

    let mut rbuf = BytesMut::new();
    assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
    srv.await.unwrap();
    assert_eq!(stats.connected_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn pdu_red_to_partial_frame_slowloris_sends_generic_nack_rinvcmdlen_and_closes() {
    tokio::time::pause();

    let cfg = Arc::new(SmppServerConfig {
        bind_timeout: Duration::from_secs(60),
        pdu_read_timeout: Duration::from_secs(10),
        ..Default::default()
    });
    let handler = Arc::new(OkHandler);
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    // Case A: Bare partial frame (header says 32 bytes, only 10 sent)
    {
        let (mut client, server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            server,
            test_peer(),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        // 4-byte length = 32, followed by 6 bytes of header, then stall
        let partial = [0u8, 0, 0, 32, 0, 0, 0, 9, 0, 0];
        client.write_all(&partial).await.unwrap();
        client.flush().await.unwrap();
        tokio::task::yield_now().await;

        tokio::time::advance(Duration::from_secs(11)).await;

        let mut rbuf = BytesMut::new();
        let nack = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(nack.command_id(), CommandId::GenericNack);
        assert_eq!(nack.command_status(), CommandStatus::EsmeRinvcmdlen);
        assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    // Case B: Complete bind PDU immediately followed by trailing partial bytes in same write
    {
        let (mut client, server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            server,
            test_peer(),
            cfg,
            handler,
            registry,
            stats.clone(),
            cancel,
            None,
        ));
        let mut codec = SmppCodec::default();
        let mut wire = BytesMut::new();
        codec
            .encode(&bind_pdu(CommandId::BindTransceiver, 1, "slow"), &mut wire)
            .unwrap();
        // Append 8 bytes of an incomplete 40-byte PDU
        wire.extend_from_slice(&[0, 0, 0, 40, 0, 0, 0, 4]);
        client.write_all(&wire).await.unwrap();
        client.flush().await.unwrap();

        let mut rbuf = BytesMut::new();
        let bind_resp = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(bind_resp.command_status(), CommandStatus::EsmeRok);

        tokio::time::advance(Duration::from_secs(11)).await;

        let nack = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(nack.command_id(), CommandId::GenericNack);
        assert_eq!(nack.command_status(), CommandStatus::EsmeRinvcmdlen);
        assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    assert_eq!(stats.connected_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.bound_trx_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn elink_interval_healthy_reply_and_dead_peer_drop_after_res_to() {
    tokio::time::pause();

    let cfg = Arc::new(SmppServerConfig {
        enquire_link_interval: Duration::from_secs(30),
        response_timeout: Duration::from_secs(15),
        inactivity_timeout: Duration::from_secs(600),
        ..Default::default()
    });
    let handler = Arc::new(OkHandler);
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let (mut client, server) = tokio::io::duplex(4096);
    let srv = tokio::spawn(serve_connection(
        server,
        test_peer(),
        cfg,
        handler,
        registry,
        stats.clone(),
        cancel,
        None,
    ));

    let mut rbuf = BytesMut::new();
    write_pdu(&mut client, &bind_pdu(CommandId::BindTransceiver, 1, "hb")).await;
    assert_eq!(
        read_pdu(&mut client, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );
    assert_eq!(stats.bound_trx_count.load(Ordering::Relaxed), 1);

    // 1st enquire_link: advance 30s, reply enquire_link_resp -> session stays alive!
    tokio::time::advance(Duration::from_secs(30)).await;
    let el1 = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(el1.command_id(), CommandId::EnquireLink);
    write_pdu(
        &mut client,
        &Pdu::enquire_link_resp(CommandStatus::EsmeRok, el1.sequence_number()),
    )
    .await;
    tokio::task::yield_now().await;
    assert_eq!(stats.bound_trx_count.load(Ordering::Relaxed), 1);

    // 2nd enquire_link: advance 30s, DO NOT reply -> after res_to (15s) server drops peer!
    tokio::time::advance(Duration::from_secs(30)).await;
    let el2 = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(el2.command_id(), CommandId::EnquireLink);

    tokio::time::advance(Duration::from_secs(16)).await;
    assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
    srv.await.unwrap();

    assert_eq!(stats.bound_trx_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.bound_connections_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.connected_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn trx_to_inactivity_clean_unbind_and_hanging_esme_force_close_after_bind_to() {
    tokio::time::pause();

    let cfg = Arc::new(SmppServerConfig {
        bind_timeout: Duration::from_secs(20),
        enquire_link_interval: Duration::from_secs(300),
        response_timeout: Duration::from_secs(120),
        inactivity_timeout: Duration::from_secs(60),
        ..Default::default()
    });
    let handler = Arc::new(OkHandler);
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    // Case A: Clean ESME replies unbind_resp on trx_to
    {
        let (mut client, server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            server,
            test_peer(),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        let mut rbuf = BytesMut::new();
        write_pdu(
            &mut client,
            &bind_pdu(CommandId::BindTransceiver, 1, "idle_clean"),
        )
        .await;
        assert_eq!(
            read_pdu(&mut client, &mut rbuf)
                .await
                .unwrap()
                .command_status(),
            CommandStatus::EsmeRok
        );

        tokio::time::advance(Duration::from_secs(61)).await;
        let unbind = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(unbind.command_id(), CommandId::Unbind);

        // Also test UnbindPending handling of unexpected PDU before UnbindResp
        write_pdu(&mut client, &Pdu::submit_sm(99, SubmitSm::default())).await;
        let nack = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(nack.command_id(), CommandId::GenericNack);
        assert_eq!(nack.command_status(), CommandStatus::EsmeRinvbndsts);

        write_pdu(
            &mut client,
            &Pdu::unbind_resp(CommandStatus::EsmeRok, unbind.sequence_number()),
        )
        .await;
        assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    // Case B: Simultaneous Unbind sent by ESME while server is in UnbindPending
    {
        let (mut client, server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            server,
            test_peer(),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        let mut rbuf = BytesMut::new();
        write_pdu(
            &mut client,
            &bind_pdu(CommandId::BindTransceiver, 1, "idle_simul"),
        )
        .await;
        assert_eq!(
            read_pdu(&mut client, &mut rbuf)
                .await
                .unwrap()
                .command_status(),
            CommandStatus::EsmeRok
        );

        tokio::time::advance(Duration::from_secs(61)).await;
        let _unbind = read_pdu(&mut client, &mut rbuf).await.unwrap();

        // ESME sends Unbind instead of UnbindResp -> server replies UnbindResp and closes
        write_pdu(&mut client, &Pdu::unbind(77)).await;
        let ur = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(ur.command_id(), CommandId::UnbindResp);
        assert_eq!(ur.sequence_number(), 77);
        assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    // Case C: Hanging ESME never replies unbind_resp -> force-closed after bind_to (20s), NOT res_to (120s)!
    {
        let (mut client, server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(serve_connection(
            server,
            test_peer(),
            cfg,
            handler,
            registry,
            stats.clone(),
            cancel,
            None,
        ));
        let mut rbuf = BytesMut::new();
        write_pdu(
            &mut client,
            &bind_pdu(CommandId::BindTransceiver, 1, "idle_hang"),
        )
        .await;
        assert_eq!(
            read_pdu(&mut client, &mut rbuf)
                .await
                .unwrap()
                .command_status(),
            CommandStatus::EsmeRok
        );

        tokio::time::advance(Duration::from_secs(61)).await;
        let unbind = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(unbind.command_id(), CommandId::Unbind);

        // Advance past bind_to (20s) — well before response_timeout (120s)
        tokio::time::advance(Duration::from_secs(21)).await;
        assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    assert_eq!(stats.bound_connections_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.connected_count.load(Ordering::Relaxed), 0);
}

struct TraceAllSubscriber;

impl tracing::Subscriber for TraceAllSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
    fn event(&self, _event: &tracing::Event<'_>) {}
    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

#[tokio::test]
async fn deliver_sm_resp_completes_during_unbind_pending_and_tracing_enabled() {
    let _trace_guard = tracing::subscriber::set_default(TraceAllSubscriber);

    let cfg = Arc::new(SmppServerConfig {
        response_timeout: Duration::from_secs(5),
        ..Default::default()
    });
    let handler = Arc::new(OkHandler);
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let (mut client, server) = tokio::io::duplex(8192);
    let srv = tokio::spawn(serve_connection(
        server,
        test_peer(),
        cfg,
        handler,
        registry.clone(),
        stats.clone(),
        cancel.clone(),
        None,
    ));

    let mut rbuf = BytesMut::new();
    write_pdu(&mut client, &bind_pdu(CommandId::BindTransceiver, 1, "up")).await;
    assert_eq!(
        read_pdu(&mut client, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // Start an outbound deliver_sm
    let d_task = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.deliver_to_user("up", DeliverSm::default(), Duration::from_secs(5))
                .await
        })
    };
    let dlr = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(dlr.command_id(), CommandId::DeliverSm);

    // Trigger server Unbind while deliver_sm is still pending
    cancel.cancel();
    let unbind = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(unbind.command_id(), CommandId::Unbind);

    // Reply DeliverSmResp while server is in UnbindPending, then UnbindResp
    write_pdu(
        &mut client,
        &Pdu::deliver_sm_resp(CommandStatus::EsmeRok, dlr.sequence_number(), ""),
    )
    .await;
    assert_eq!(d_task.await.unwrap(), Ok(CommandStatus::EsmeRok));

    write_pdu(
        &mut client,
        &Pdu::unbind_resp(CommandStatus::EsmeRok, unbind.sequence_number()),
    )
    .await;
    assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
    srv.await.unwrap();
    assert_eq!(stats.bound_trx_count.load(Ordering::Relaxed), 0);
}
