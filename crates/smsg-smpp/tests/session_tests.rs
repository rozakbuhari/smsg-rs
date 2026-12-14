use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use smsg_core::{BindMode, Cid, SmppClientConfig, SmppTlsConfig};
use smsg_smpp::{
    AlertNotification, BindAuthResult, BindRequest, CommandId, CommandStatus, DataSm, DeliverError,
    DeliverSm, Outbind, Pdu, PduBody, PduHeader, ReloadableServerTls, SessionInfo, SmppClientError,
    SmppClientSession, SmppCodec, SmppServer, SmppServerConfig, SmppServerHandler,
    SmppServerRegistry, SmppServerStats, SubmitSm, SubmitSmOutcome, Tlv, Window,
    build_client_tls_config, build_client_tls_config_from_ca_pem, parse_server_name,
    serve_connection, tlv_tag,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;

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

fn test_peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000)
}

#[derive(Default)]
struct TestHandler {
    max_bindings: Option<u32>,
    out_of_order_delays: bool,
    throttle_next: AtomicBool,
    submit_count: AtomicUsize,
}

impl SmppServerHandler for TestHandler {
    async fn authenticate_bind(
        &self,
        req: &BindRequest,
        _mode: BindMode,
        _peer_addr: SocketAddr,
    ) -> BindAuthResult {
        if req.password == "secret" {
            BindAuthResult::Ok {
                uid: req.system_id.clone(),
                max_bindings: self.max_bindings,
            }
        } else {
            BindAuthResult::Rejected(CommandStatus::EsmeRinvpaswd)
        }
    }

    async fn on_submit_sm(&self, _session: &SessionInfo, pdu: SubmitSm) -> SubmitSmOutcome {
        let idx = self.submit_count.fetch_add(1, Ordering::Relaxed);
        if self.throttle_next.swap(false, Ordering::AcqRel) {
            return SubmitSmOutcome::Rejected {
                status: CommandStatus::EsmeRthrottled,
                fatal_disconnect: false,
            };
        }
        if self.out_of_order_delays {
            // Deliberately invert completion order: lower payloads sleep longer.
            let ms = (idx % 7) as u64;
            tokio::time::sleep(Duration::from_millis(7 - ms)).await;
        }
        let msg_id = format!("id-{}", String::from_utf8_lossy(&pdu.short_message));
        SubmitSmOutcome::Accepted {
            message_id: CompactString::from(msg_id),
            tlvs: vec![Tlv::u8(tlv_tag::CONGESTION_STATE, 10)],
        }
    }
}

#[tokio::test]
async fn window_o1_operations_collisions_and_timeout_wheel() {
    let mut win: Window<u64> = Window::new(8);
    assert_eq!(win.next_sequence(), 1);
    assert_eq!(win.next_sequence(), 2);

    // Insert keys that collide modulo ring_len (ring_len = 16 -> 1, 17, 33, 49 collide at slot 1)
    for (i, seq) in [1u32, 17, 33, 49].into_iter().enumerate() {
        win.insert(seq, i as u64, Duration::from_secs(10)).unwrap();
    }
    assert_eq!(win.len(), 4);

    // Delete middle colliding keys to exercise backward-shift deletion
    assert_eq!(win.complete(17), Some(1));
    assert_eq!(win.complete(1), Some(0));
    assert_eq!(win.complete(49), Some(3));
    assert_eq!(win.complete(33), Some(2));
    assert!(win.is_empty());

    // Timeout wheel fires without spawning per-PDU timer tasks
    win.insert(99, 999, Duration::from_millis(25)).unwrap();
    let expired = tokio::time::timeout(Duration::from_secs(1), win.next_expired())
        .await
        .expect("should expire")
        .expect("entry");
    assert_eq!(expired, (99, 999));
    assert!(win.is_empty());
}

#[tokio::test]
async fn tls_client_and_reloadable_server_hot_reload() {
    let cert1 = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert2 = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();

    let server_tls = ReloadableServerTls::from_pem(
        cert1.cert.pem().as_bytes(),
        cert1.key_pair.serialize_pem().as_bytes(),
    )
    .unwrap();

    // 1. Handshake with client trusting cert1 CA succeeds
    let client_cfg1 = build_client_tls_config_from_ca_pem(cert1.cert.pem().as_bytes()).unwrap();
    let (c1, s1) = tokio::io::duplex(8192);
    let acceptor1 = server_tls.acceptor();
    let connector1 = TlsConnector::from(client_cfg1);
    let server_name = parse_server_name("localhost").unwrap();

    let (res_s, res_c) = tokio::join!(
        acceptor1.accept(s1),
        connector1.connect(server_name.clone(), c1)
    );
    assert!(res_s.is_ok() && res_c.is_ok());

    // 2. Hot-reload server to cert2
    server_tls
        .reload_from_pem(
            cert2.cert.pem().as_bytes(),
            cert2.key_pair.serialize_pem().as_bytes(),
        )
        .unwrap();

    // 3. Client trusting cert2 succeeds, and danger_accept_invalid_certs succeeds
    let client_cfg2 = build_client_tls_config_from_ca_pem(cert2.cert.pem().as_bytes()).unwrap();
    let (c2, s2) = tokio::io::duplex(8192);
    let acceptor2 = server_tls.acceptor();
    let (res_s2, res_c2) = tokio::join!(
        acceptor2.accept(s2),
        TlsConnector::from(client_cfg2).connect(server_name.clone(), c2)
    );
    assert!(res_s2.is_ok() && res_c2.is_ok());

    let insecure_cfg = build_client_tls_config(&SmppTlsConfig {
        enabled: true,
        danger_accept_invalid_certs: true,
        ..Default::default()
    })
    .unwrap();
    let (c3, s3) = tokio::io::duplex(8192);
    let acceptor3 = server_tls.acceptor();
    let (res_s3, res_c3) = tokio::join!(
        acceptor3.accept(s3),
        TlsConnector::from(insecure_cfg).connect(server_name, c3)
    );
    assert!(res_s3.is_ok() && res_c3.is_ok());
}

#[tokio::test]
async fn server_strict_jasmin_state_machine_and_exact_stats() {
    let cfg = Arc::new(SmppServerConfig::default());
    let handler = Arc::new(TestHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    // Case A: submit_sm in OPEN -> ESME_RINVBNDSTS + close
    {
        let (mut client, server) = tokio::io::duplex(8192);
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
        write_pdu(&mut client, &Pdu::submit_sm(1, SubmitSm::default())).await;
        let mut rbuf = BytesMut::new();
        let resp = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(resp.command_id(), CommandId::SubmitSmResp);
        assert_eq!(resp.command_status(), CommandStatus::EsmeRinvbndsts);
        assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    // Case B: enquire_link in OPEN -> ESME_RINVBNDSTS (no close), then bind_rx, then submit_sm in BOUND_RX -> ESME_RINVBNDSTS + close
    {
        let (mut client, server) = tokio::io::duplex(8192);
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

        write_pdu(&mut client, &Pdu::enquire_link(10)).await;
        let r1 = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(r1.command_id(), CommandId::EnquireLinkResp);
        assert_eq!(r1.command_status(), CommandStatus::EsmeRinvbndsts);

        // Connection is still open: bind_receiver now succeeds
        write_pdu(
            &mut client,
            &Pdu::bind_request(
                CommandId::BindReceiver,
                11,
                BindRequest {
                    system_id: CompactString::new("rx_user"),
                    password: CompactString::new("secret"),
                    ..Default::default()
                },
            ),
        )
        .await;
        let r2 = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(r2.command_id(), CommandId::BindReceiverResp);
        assert_eq!(r2.command_status(), CommandStatus::EsmeRok);
        assert_eq!(stats.bound_rx_count.load(Ordering::Relaxed), 1);

        // Double bind while bound -> ESME_RALYBND
        write_pdu(
            &mut client,
            &Pdu::bind_request(
                CommandId::BindReceiver,
                12,
                BindRequest {
                    system_id: CompactString::new("rx_user"),
                    password: CompactString::new("secret"),
                    ..Default::default()
                },
            ),
        )
        .await;
        let r3 = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(r3.command_status(), CommandStatus::EsmeRalybnd);

        // submit_sm in BOUND_RX -> ESME_RINVBNDSTS + close
        write_pdu(&mut client, &Pdu::submit_sm(13, SubmitSm::default())).await;
        let r4 = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(r4.command_status(), CommandStatus::EsmeRinvbndsts);
        assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
        srv.await.unwrap();
        assert_eq!(stats.bound_rx_count.load(Ordering::Relaxed), 0);
    }

    // Case C: Unbind + TCP close must NEVER double-decrement bound_trx_count
    {
        let (mut client, server) = tokio::io::duplex(8192);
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
            &Pdu::bind_request(
                CommandId::BindTransceiver,
                1,
                BindRequest {
                    system_id: CompactString::new("trx_user"),
                    password: CompactString::new("secret"),
                    ..Default::default()
                },
            ),
        )
        .await;
        let _ = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(stats.bound_trx_count.load(Ordering::Relaxed), 1);

        write_pdu(&mut client, &Pdu::unbind(2)).await;
        let ur = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(ur.command_id(), CommandId::UnbindResp);
        drop(client);
        srv.await.unwrap();

        assert_eq!(stats.bound_trx_count.load(Ordering::Relaxed), 0);
        assert_eq!(stats.bound_connections_count.load(Ordering::Relaxed), 0);
        assert_eq!(stats.connected_count.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn server_512_deep_pipelining_out_of_order_preserves_exact_sequences() {
    let cfg = Arc::new(SmppServerConfig {
        max_inbound_pipeline: 512,
        ..Default::default()
    });
    let handler = Arc::new(TestHandler {
        out_of_order_delays: true,
        ..Default::default()
    });
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let srv = tokio::spawn(serve_connection(
        server,
        test_peer(),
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
        &Pdu::bind_request(
            CommandId::BindTransmitter,
            1,
            BindRequest {
                system_id: CompactString::new("pipe"),
                password: CompactString::new("secret"),
                ..Default::default()
            },
        ),
    )
    .await;
    let bind_resp = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(bind_resp.command_status(), CommandStatus::EsmeRok);

    // Blast 200 submit_sm PDUs without waiting for responses
    let mut codec = SmppCodec::default();
    let mut batch_wire = BytesMut::new();
    for seq in 100u32..300u32 {
        let sm = Pdu::submit_sm(
            seq,
            SubmitSm {
                short_message: Bytes::from(format!("seq-{seq}")),
                ..Default::default()
            },
        );
        codec.encode(&sm, &mut batch_wire).unwrap();
    }
    client.write_all(&batch_wire).await.unwrap();
    client.flush().await.unwrap();

    // Read all 200 responses and verify each sequence_number matches its exact message_id!
    let mut seen: HashMap<u32, String> = HashMap::new();
    for _ in 0..200 {
        let resp = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(resp.command_id(), CommandId::SubmitSmResp);
        assert_eq!(resp.command_status(), CommandStatus::EsmeRok);
        let PduBody::SubmitSmResp(ref body) = resp.body else {
            panic!("expected SubmitSmResp body");
        };
        assert_eq!(
            body.message_id.as_str(),
            format!("id-seq-{}", resp.sequence_number())
        );
        seen.insert(resp.sequence_number(), body.message_id.to_string());
    }
    assert_eq!(seen.len(), 200);

    drop(client);
    srv.await.unwrap();
}

#[tokio::test]
async fn registry_32_concurrent_binds_against_max_bindings_4_allows_strictly_4() {
    let cfg = Arc::new(SmppServerConfig::default());
    let handler = Arc::new(TestHandler {
        max_bindings: Some(4),
        ..Default::default()
    });
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let barrier = Arc::new(tokio::sync::Barrier::new(32));
    let mut handles = Vec::new();
    let mut live_clients = Vec::new();

    for i in 0..32 {
        let (mut client, server) = tokio::io::duplex(4096);
        let c_cfg = cfg.clone();
        let c_handler = handler.clone();
        let c_reg = registry.clone();
        let c_stats = stats.clone();
        let c_cancel = cancel.clone();
        tokio::spawn(serve_connection(
            server,
            test_peer(),
            c_cfg,
            c_handler,
            c_reg,
            c_stats,
            c_cancel,
            None,
        ));

        let b = barrier.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            write_pdu(
                &mut client,
                &Pdu::bind_request(
                    CommandId::BindTransceiver,
                    i + 1,
                    BindRequest {
                        system_id: CompactString::new("capped_user"),
                        password: CompactString::new("secret"),
                        ..Default::default()
                    },
                ),
            )
            .await;
            let mut rbuf = BytesMut::new();
            let resp = read_pdu(&mut client, &mut rbuf).await.unwrap();
            (resp.command_status(), client)
        }));
    }

    let mut ok_count = 0usize;
    let mut fail_count = 0usize;
    for h in handles {
        let (status, client) = h.await.unwrap();
        if status == CommandStatus::EsmeRok {
            ok_count += 1;
            live_clients.push(client);
        } else {
            assert_eq!(status, CommandStatus::EsmeRbindfail);
            fail_count += 1;
        }
    }

    assert_eq!(ok_count, 4);
    assert_eq!(fail_count, 28);
    assert_eq!(registry.active_bind_count("capped_user"), 4);

    cancel.cancel();
    drop(live_clients);
}

#[tokio::test]
async fn registry_round_robin_rx_trx_only_failover_and_live_unbind_user() {
    let cfg = Arc::new(SmppServerConfig {
        response_timeout: Duration::from_millis(120),
        ..Default::default()
    });
    let handler = Arc::new(TestHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    // Bind 1 TX (must NEVER receive deliver_sm), 1 RX, and 1 TRX for "acme".
    let (mut c_tx, s_tx) = tokio::io::duplex(8192);
    let (mut c_rx, s_rx) = tokio::io::duplex(8192);
    let (mut c_trx, s_trx) = tokio::io::duplex(8192);

    let srv_tx = tokio::spawn(serve_connection(
        s_tx,
        test_peer(),
        cfg.clone(),
        handler.clone(),
        registry.clone(),
        stats.clone(),
        cancel.clone(),
        None,
    ));
    let srv_rx = tokio::spawn(serve_connection(
        s_rx,
        test_peer(),
        cfg.clone(),
        handler.clone(),
        registry.clone(),
        stats.clone(),
        cancel.clone(),
        None,
    ));
    let srv_trx = tokio::spawn(serve_connection(
        s_trx,
        test_peer(),
        cfg.clone(),
        handler.clone(),
        registry.clone(),
        stats.clone(),
        cancel.clone(),
        None,
    ));

    let mut b_tx = BytesMut::new();
    let mut b_rx = BytesMut::new();
    let mut b_trx = BytesMut::new();

    for (stream, buf, cmd) in [
        (&mut c_tx, &mut b_tx, CommandId::BindTransmitter),
        (&mut c_rx, &mut b_rx, CommandId::BindReceiver),
        (&mut c_trx, &mut b_trx, CommandId::BindTransceiver),
    ] {
        write_pdu(
            stream,
            &Pdu::bind_request(
                cmd,
                1,
                BindRequest {
                    system_id: CompactString::new("acme"),
                    password: CompactString::new("secret"),
                    ..Default::default()
                },
            ),
        )
        .await;
        assert_eq!(
            read_pdu(stream, buf).await.unwrap().command_status(),
            CommandStatus::EsmeRok
        );
    }

    // Deliver #1 -> goes to RX; Deliver #2 -> goes to TRX (round-robin).
    let d1_task = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.deliver_to_user(
                "acme",
                DeliverSm {
                    short_message: Bytes::from_static(b"dlr-1"),
                    ..Default::default()
                },
                Duration::from_secs(2),
            )
            .await
        })
    };
    let p1 = read_pdu(&mut c_rx, &mut b_rx).await.unwrap();
    assert_eq!(p1.command_id(), CommandId::DeliverSm);
    write_pdu(
        &mut c_rx,
        &Pdu::deliver_sm_resp(CommandStatus::EsmeRok, p1.sequence_number(), ""),
    )
    .await;
    assert_eq!(d1_task.await.unwrap(), Ok(CommandStatus::EsmeRok));

    let d2_task = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.deliver_to_user(
                "acme",
                DeliverSm {
                    short_message: Bytes::from_static(b"dlr-2"),
                    ..Default::default()
                },
                Duration::from_secs(2),
            )
            .await
        })
    };
    let p2 = read_pdu(&mut c_trx, &mut b_trx).await.unwrap();
    assert_eq!(p2.command_id(), CommandId::DeliverSm);
    write_pdu(
        &mut c_trx,
        &Pdu::deliver_sm_resp(CommandStatus::EsmeRok, p2.sequence_number(), ""),
    )
    .await;
    assert_eq!(d2_task.await.unwrap(), Ok(CommandStatus::EsmeRok));

    // Failover test: RX does NOT reply (times out) -> registry automatically fails over to TRX!
    let d3_task = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.deliver_to_user(
                "acme",
                DeliverSm {
                    short_message: Bytes::from_static(b"dlr-3"),
                    ..Default::default()
                },
                Duration::from_millis(80),
            )
            .await
        })
    };
    // RX receives it and ignores it; TRX should receive the failover attempt!
    let _ignored_on_rx = read_pdu(&mut c_rx, &mut b_rx).await.unwrap();
    let p3 = read_pdu(&mut c_trx, &mut b_trx).await.unwrap();
    assert_eq!(p3.command_id(), CommandId::DeliverSm);
    write_pdu(
        &mut c_trx,
        &Pdu::deliver_sm_resp(CommandStatus::EsmeRok, p3.sequence_number(), ""),
    )
    .await;
    assert_eq!(d3_task.await.unwrap(), Ok(CommandStatus::EsmeRok));

    // Live unbind_user("acme", true) kicks all 3 sessions via server Unbind PDU!
    let kicked = registry.unbind_user("acme", true);
    assert_eq!(kicked, 3);
    assert!(registry.is_banned("acme"));

    // TX and TRX reply UnbindResp cleanly; RX hangs and gets force-closed after response_timeout!
    let u_tx = read_pdu(&mut c_tx, &mut b_tx).await.unwrap();
    assert_eq!(u_tx.command_id(), CommandId::Unbind);
    write_pdu(
        &mut c_tx,
        &Pdu::unbind_resp(CommandStatus::EsmeRok, u_tx.sequence_number()),
    )
    .await;

    let u_trx = read_pdu(&mut c_trx, &mut b_trx).await.unwrap();
    assert_eq!(u_trx.command_id(), CommandId::Unbind);
    write_pdu(
        &mut c_trx,
        &Pdu::unbind_resp(CommandStatus::EsmeRok, u_trx.sequence_number()),
    )
    .await;

    let u_rx = read_pdu(&mut c_rx, &mut b_rx).await.unwrap();
    assert_eq!(u_rx.command_id(), CommandId::Unbind);
    // Intentionally do NOT respond on c_rx -> hanging ESME must be force-closed!

    tokio::time::timeout(Duration::from_secs(2), async {
        srv_tx.await.unwrap();
        srv_trx.await.unwrap();
        srv_rx.await.unwrap();
    })
    .await
    .expect("all sessions including hanging RX should close");

    assert_eq!(stats.bound_connections_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn client_and_server_end_to_end_tcp_with_aimd_and_deliver_sm() {
    let listener = SmppServer::<TestHandler>::bind_listener(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
    ))
    .unwrap();
    let addr = listener.local_addr().unwrap();

    let handler = Arc::new(TestHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let server = SmppServer::new(
        SmppServerConfig::default(),
        handler.clone(),
        registry.clone(),
        stats.clone(),
        None,
    );

    let srv_cancel = CancellationToken::new();
    let srv_task = tokio::spawn(server.serve_listener(listener, srv_cancel.clone()));

    let mut client_cfg =
        SmppClientConfig::new(Cid::new("c_e2e").unwrap(), "127.0.0.1", addr.port());
    client_cfg.username = CompactString::new("client1");
    client_cfg.password = CompactString::new("secret");
    client_cfg.max_window = 16;
    client_cfg.submit_throughput = 500.0; // exercises governor GCRA pacing
    client_cfg.reconnect_on_loss = false;
    client_cfg.reconnect_on_failure = false;

    let (mut handle, mut inbound_rx, client_task) = SmppClientSession::spawn(client_cfg, 64);
    handle.wait_until_bound().await.unwrap();

    // 1. Trigger ESME_RTHROTTLED once -> AIMD halves effective_window from 16 to 8
    handler.throttle_next.store(true, Ordering::Release);
    let throttled_resp = handle
        .submit_sm(SubmitSm {
            short_message: Bytes::from_static(b"t1"),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        throttled_resp.command_status(),
        CommandStatus::EsmeRthrottled
    );
    assert_eq!(handle.stats().effective_window.load(Ordering::Relaxed), 8);
    assert_eq!(
        handle.stats().throttled_error_count.load(Ordering::Relaxed),
        1
    );

    // 2. Concurrent batch of submits (exercises write coalescing)
    let mut futs = Vec::new();
    for i in 0..10 {
        let h = handle.clone();
        futs.push(tokio::spawn(async move {
            h.submit_sm(SubmitSm {
                short_message: Bytes::from(format!("m{i}")),
                ..Default::default()
            })
            .await
            .unwrap()
        }));
    }
    for f in futs {
        let resp = f.await.unwrap();
        assert_eq!(resp.command_status(), CommandStatus::EsmeRok);
    }

    // 3. Server pushes deliver_sm -> client receives via inbound_rx and auto-acks ESME_ROK
    let dlr_status = registry
        .deliver_to_user(
            "client1",
            DeliverSm {
                esm_class: 0x04,
                short_message: Bytes::from_static(b"id:m0 stat:DELIVRD"),
                ..Default::default()
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(dlr_status, CommandStatus::EsmeRok);
    let inbound = inbound_rx.recv().await.unwrap();
    assert!(matches!(inbound, smsg_smpp::InboundPdu::DeliverSm { .. }));

    // 4. Graceful unbind & server drain
    handle.unbind().await;
    tokio::time::timeout(Duration::from_secs(2), client_task)
        .await
        .expect("client exits")
        .unwrap();

    srv_cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), srv_task)
        .await
        .expect("server drains")
        .unwrap()
        .unwrap();

    assert_eq!(stats.bound_connections_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn client_rate_limit_pacing_does_not_stall_reads_enquire_link_or_cancel() {
    let mut cfg = SmppClientConfig::new(Cid::new("c_pace").unwrap(), "127.0.0.1", 2775);
    cfg.max_window = 32;
    cfg.submit_throughput = 2.0; // 1 msg every 500ms after burst
    cfg.response_timeout_secs = 5;
    cfg.inactivity_timeout_secs = 10;

    let (mut session, mut handle, mut inbound_rx) = SmppClientSession::new(cfg, 64);
    let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
    let client_task = tokio::spawn(async move { session.run_on_stream(client_io).await });

    let mut sbuf = BytesMut::new();
    let bind_req = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
    assert_eq!(bind_req.command_id(), CommandId::BindTransceiver);
    write_pdu(
        &mut server_io,
        &Pdu::bind_resp(
            CommandId::BindTransceiverResp,
            CommandStatus::EsmeRok,
            bind_req.sequence_number(),
            "sim",
        ),
    )
    .await;
    handle.wait_until_bound().await.unwrap();

    // Queue 8 submits concurrently; with 2 TPS, a sequential-sleep loop would block reads for ~3-4s.
    let mut submit_tasks = Vec::new();
    for i in 0..8 {
        let h = handle.clone();
        submit_tasks.push(tokio::spawn(async move {
            h.submit_sm(SubmitSm {
                short_message: Bytes::from(format!("paced-{i}")),
                ..Default::default()
            })
            .await
        }));
    }

    // Read the initial burst submit(s) so the client is actively waiting on rate-limiter pacing.
    let first_sm =
        tokio::time::timeout(Duration::from_secs(1), read_pdu(&mut server_io, &mut sbuf))
            .await
            .expect("first submit arrives")
            .unwrap();
    assert_eq!(first_sm.command_id(), CommandId::SubmitSm);

    // Send EnquireLink + DeliverSm from the server while submits are being paced -> must respond FAST (<350ms)!
    write_pdu(&mut server_io, &Pdu::enquire_link(500)).await;
    write_pdu(
        &mut server_io,
        &Pdu::deliver_sm(
            501,
            DeliverSm {
                esm_class: 0x04,
                short_message: Bytes::from_static(b"id:x stat:DELIVRD"),
                ..Default::default()
            },
        ),
    )
    .await;

    let mut got_el_resp = false;
    let mut got_dlr_resp = false;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(350);
    while (!got_el_resp || !got_dlr_resp) && tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Some(pdu)) = tokio::time::timeout(rem, read_pdu(&mut server_io, &mut sbuf)).await
        {
            match pdu.command_id() {
                CommandId::EnquireLinkResp if pdu.sequence_number() == 500 => got_el_resp = true,
                CommandId::DeliverSmResp if pdu.sequence_number() == 501 => got_dlr_resp = true,
                _ => {}
            }
        }
    }
    assert!(
        got_el_resp,
        "enquire_link_resp must NOT be stalled by rate-limiter"
    );
    assert!(
        got_dlr_resp,
        "deliver_sm_resp must NOT be stalled by rate-limiter"
    );
    assert!(inbound_rx.try_recv().is_ok());

    // Cancel must abort promptly even while paced submits are still queued!
    handle.shutdown();
    let res = tokio::time::timeout(Duration::from_millis(250), client_task)
        .await
        .expect("cancel must not block on pacing")
        .unwrap();
    assert!(matches!(res, Ok(true)));
    assert_eq!(handle.stats().in_flight.load(Ordering::Relaxed), 0);

    for t in submit_tasks {
        let _ = t.await;
    }
}

#[tokio::test]
async fn client_per_pdu_codec_error_keeps_bind_alive_and_never_leaks_in_flight() {
    let mut cfg = SmppClientConfig::new(Cid::new("c_codec").unwrap(), "127.0.0.1", 2775);
    cfg.max_window = 8;

    let (mut session, mut handle, _inbound_rx) = SmppClientSession::new(cfg, 16);
    let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
    let client_task = tokio::spawn(async move { session.run_on_stream(client_io).await });

    let mut sbuf = BytesMut::new();
    let bind_req = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
    write_pdu(
        &mut server_io,
        &Pdu::bind_resp(
            CommandId::BindTransceiverResp,
            CommandStatus::EsmeRok,
            bind_req.sequence_number(),
            "sim",
        ),
    )
    .await;
    handle.wait_until_bound().await.unwrap();

    // 1. Oversized short_message (255 > 254) fails per-PDU with CodecError, does NOT drop bind.
    let err1 = handle
        .submit_sm(SubmitSm {
            short_message: Bytes::from(vec![b'X'; 255]),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(err1, SmppClientError::Codec(_)));
    assert_eq!(handle.stats().in_flight.load(Ordering::Relaxed), 0);

    // 2. Embedded NUL in source_addr fails per-PDU with CodecError, does NOT drop bind.
    let err2 = handle
        .submit_sm(SubmitSm {
            source_addr: CompactString::new("BAD\0ID"),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(err2, SmppClientError::Codec(_)));
    assert_eq!(handle.stats().in_flight.load(Ordering::Relaxed), 0);

    // 3. Subsequent valid SubmitSm succeeds cleanly on the exact same TCP/duplex bind!
    let ok_task = {
        let h = handle.clone();
        tokio::spawn(async move {
            h.submit_sm(SubmitSm {
                short_message: Bytes::from_static(b"healthy-after-bad-pdu"),
                ..Default::default()
            })
            .await
        })
    };
    let sm = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
    assert_eq!(sm.command_id(), CommandId::SubmitSm);
    write_pdu(
        &mut server_io,
        &Pdu::submit_sm_resp(CommandStatus::EsmeRok, sm.sequence_number(), "ok-1"),
    )
    .await;
    let resp = ok_task.await.unwrap().unwrap();
    assert_eq!(resp.command_status(), CommandStatus::EsmeRok);
    assert_eq!(handle.stats().in_flight.load(Ordering::Relaxed), 0);

    handle.shutdown();
    let _ = client_task.await;
}

#[tokio::test]
async fn client_verifies_response_command_id_alert_notification_bound_tx_and_rmsgqful_aimd() {
    // Part A: Response CommandId verification + AlertNotification (no nack) + ESME_RMSGQFUL AIMD
    {
        let mut cfg = SmppClientConfig::new(Cid::new("c_cmdid").unwrap(), "127.0.0.1", 2775);
        cfg.max_window = 16;

        let (mut session, mut handle, _inbound_rx) = SmppClientSession::new(cfg, 16);
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let client_task = tokio::spawn(async move { session.run_on_stream(client_io).await });

        let mut sbuf = BytesMut::new();
        let bind_req = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        write_pdu(
            &mut server_io,
            &Pdu::bind_resp(
                CommandId::BindTransceiverResp,
                CommandStatus::EsmeRok,
                bind_req.sequence_number(),
                "sim",
            ),
        )
        .await;
        handle.wait_until_bound().await.unwrap();

        // Send AlertNotification from server -> client must NOT send GenericNack!
        write_pdu(
            &mut server_io,
            &Pdu::new(
                PduHeader::new(CommandId::AlertNotification, CommandStatus::EsmeRok, 77),
                PduBody::AlertNotification(AlertNotification::default()),
            ),
        )
        .await;

        // Send SubmitSm -> server first replies spoofed EnquireLinkResp with SAME seq -> client must IGNORE it!
        let sm_task = {
            let h = handle.clone();
            tokio::spawn(async move {
                h.submit_sm(SubmitSm {
                    short_message: Bytes::from_static(b"check-cmdid"),
                    ..Default::default()
                })
                .await
            })
        };
        let sm = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        assert_eq!(sm.command_id(), CommandId::SubmitSm);
        let sm_seq = sm.sequence_number();

        write_pdu(
            &mut server_io,
            &Pdu::enquire_link_resp(CommandStatus::EsmeRok, sm_seq),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !sm_task.is_finished(),
            "EnquireLinkResp must not resolve SubmitSm"
        );
        assert_eq!(handle.stats().in_flight.load(Ordering::Relaxed), 1);

        // Now send real SubmitSmResp with ESME_RMSGQFUL -> resolves SubmitSm AND halves AIMD effective_window!
        write_pdu(
            &mut server_io,
            &Pdu::submit_sm_resp(CommandStatus::EsmeRmsgqful, sm_seq, ""),
        )
        .await;
        let resp = sm_task.await.unwrap().unwrap();
        assert_eq!(resp.command_id(), CommandId::SubmitSmResp);
        assert_eq!(resp.command_status(), CommandStatus::EsmeRmsgqful);
        assert_eq!(handle.stats().effective_window.load(Ordering::Relaxed), 8);
        assert_eq!(
            handle.stats().throttled_error_count.load(Ordering::Relaxed),
            1
        );

        // Send second SubmitSm and reply GenericNack(seq) -> GenericNack IS allowed to resolve pending request.
        let sm_task2 = {
            let h = handle.clone();
            tokio::spawn(async move {
                h.submit_sm(SubmitSm {
                    short_message: Bytes::from_static(b"nack-me"),
                    ..Default::default()
                })
                .await
            })
        };
        let sm2 = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        assert_eq!(sm2.command_id(), CommandId::SubmitSm);
        write_pdu(
            &mut server_io,
            &Pdu::generic_nack(CommandStatus::EsmeRsyserr, sm2.sequence_number()),
        )
        .await;
        let nack_resp = sm_task2.await.unwrap().unwrap();
        assert_eq!(nack_resp.command_id(), CommandId::GenericNack);

        handle.shutdown();
        let _ = client_task.await;
    }

    // Part B: BoundTx rejects inbound DeliverSm and DataSm with ESME_RINVBNDSTS.
    {
        let mut cfg = SmppClientConfig::new(Cid::new("c_tx").unwrap(), "127.0.0.1", 2775);
        cfg.bind_mode = BindMode::Transmitter;
        let (mut session, mut handle, mut inbound_rx) = SmppClientSession::new(cfg, 16);
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let client_task = tokio::spawn(async move { session.run_on_stream(client_io).await });

        let mut sbuf = BytesMut::new();
        let bind_req = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        assert_eq!(bind_req.command_id(), CommandId::BindTransmitter);
        write_pdu(
            &mut server_io,
            &Pdu::bind_resp(
                CommandId::BindTransmitterResp,
                CommandStatus::EsmeRok,
                bind_req.sequence_number(),
                "sim",
            ),
        )
        .await;
        handle.wait_until_bound().await.unwrap();

        write_pdu(&mut server_io, &Pdu::deliver_sm(88, DeliverSm::default())).await;
        let r1 = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        assert_eq!(r1.command_id(), CommandId::DeliverSmResp);
        assert_eq!(r1.command_status(), CommandStatus::EsmeRinvbndsts);

        write_pdu(&mut server_io, &Pdu::data_sm(89, DataSm::default())).await;
        let r2 = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        assert_eq!(r2.command_id(), CommandId::DataSmResp);
        assert_eq!(r2.command_status(), CommandStatus::EsmeRinvbndsts);

        assert!(inbound_rx.try_recv().is_err());

        handle.shutdown();
        let _ = client_task.await;
    }

    // Part C: BoundRx rejects DataSm and RawPdu(SubmitSm) with NotBound(BoundRx).
    {
        let mut cfg = SmppClientConfig::new(Cid::new("c_rx").unwrap(), "127.0.0.1", 2775);
        cfg.bind_mode = BindMode::Receiver;
        let (mut session, mut handle, _inbound_rx) = SmppClientSession::new(cfg, 16);
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let client_task = tokio::spawn(async move { session.run_on_stream(client_io).await });

        let mut sbuf = BytesMut::new();
        let bind_req = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        write_pdu(
            &mut server_io,
            &Pdu::bind_resp(
                CommandId::BindReceiverResp,
                CommandStatus::EsmeRok,
                bind_req.sequence_number(),
                "sim",
            ),
        )
        .await;
        handle.wait_until_bound().await.unwrap();

        let err_data = handle.data_sm(DataSm::default()).await.unwrap_err();
        assert!(matches!(err_data, SmppClientError::NotBound(_)));
        let err_raw = handle
            .send_pdu(Pdu::submit_sm(0, SubmitSm::default()))
            .await
            .unwrap_err();
        assert!(matches!(err_raw, SmppClientError::NotBound(_)));

        handle.shutdown();
        let _ = client_task.await;
    }
}

#[tokio::test]
async fn client_bind_loop_handles_generic_nack_outbind_wrong_resp_and_v50_version() {
    // 1. GenericNack during bind fails immediately (does not wait for bind_timeout).
    {
        let mut cfg = SmppClientConfig::new(Cid::new("c_nack").unwrap(), "127.0.0.1", 2775);
        cfg.bind_timeout_secs = 30;
        let (mut session, _handle, _rx) = SmppClientSession::new(cfg, 16);
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let client_task = tokio::spawn(async move { session.run_on_stream(client_io).await });

        let mut sbuf = BytesMut::new();
        let bind_req = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        write_pdu(
            &mut server_io,
            &Pdu::generic_nack(CommandStatus::EsmeRsyserr, bind_req.sequence_number()),
        )
        .await;

        let res = tokio::time::timeout(Duration::from_secs(1), client_task)
            .await
            .expect("must fail fast on GenericNack")
            .unwrap();
        assert!(matches!(
            res,
            Err(SmppClientError::BindFailed(CommandStatus::EsmeRsyserr))
        ));
    }

    // 2. Wrong bind response command ID for bind_seq returns BindFailed(EsmeRinvcmdid).
    {
        let cfg = SmppClientConfig::new(Cid::new("c_wrong").unwrap(), "127.0.0.1", 2775);
        let (mut session, _handle, _rx) = SmppClientSession::new(cfg, 16);
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let client_task = tokio::spawn(async move { session.run_on_stream(client_io).await });

        let mut sbuf = BytesMut::new();
        let bind_req = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        assert_eq!(bind_req.command_id(), CommandId::BindTransceiver);
        write_pdu(
            &mut server_io,
            &Pdu::bind_resp(
                CommandId::BindTransmitterResp,
                CommandStatus::EsmeRok,
                bind_req.sequence_number(),
                "sim",
            ),
        )
        .await;

        let res = client_task.await.unwrap();
        assert!(matches!(
            res,
            Err(SmppClientError::BindFailed(CommandStatus::EsmeRinvcmdid))
        ));
    }

    // 3. Outbind does NOT send duplicate bind + with_interface_version(0x50) is sent on wire.
    {
        let cfg = SmppClientConfig::new(Cid::new("c_v50").unwrap(), "127.0.0.1", 2775);
        let (session, mut handle, _rx) = SmppClientSession::new(cfg, 16);
        let mut session = session.with_interface_version(0x50);
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let client_task = tokio::spawn(async move { session.run_on_stream(client_io).await });

        let mut sbuf = BytesMut::new();
        let bind_req = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        let PduBody::BindRequest(ref br) = bind_req.body else {
            panic!("expected BindRequest");
        };
        assert_eq!(br.interface_version, 0x50);

        write_pdu(&mut server_io, &Pdu::outbind(99, Outbind::default())).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        write_pdu(
            &mut server_io,
            &Pdu::bind_resp(
                CommandId::BindTransceiverResp,
                CommandStatus::EsmeRok,
                bind_req.sequence_number(),
                "sim",
            ),
        )
        .await;
        handle.wait_until_bound().await.unwrap();

        handle.shutdown();
        let next = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        assert_eq!(next.command_id(), CommandId::Unbind);
        let _ = client_task.await;
    }
}

#[tokio::test]
async fn client_partial_read_deadline_rearms_and_unbind_times_out_when_window_full() {
    tokio::time::pause();

    // 1. Trailing partial PDU bytes after a complete PDU re-arm partial_read_deadline.
    {
        let mut cfg = SmppClientConfig::new(Cid::new("c_partial").unwrap(), "127.0.0.1", 2775);
        cfg.pdu_read_timeout_secs = 5;
        cfg.inactivity_timeout_secs = 300;
        cfg.enquire_link_interval_secs = 300;

        let (mut session, mut handle, _rx) = SmppClientSession::new(cfg, 16);
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let client_task = tokio::spawn(async move { session.run_on_stream(client_io).await });

        let mut sbuf = BytesMut::new();
        let bind_req = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        write_pdu(
            &mut server_io,
            &Pdu::bind_resp(
                CommandId::BindTransceiverResp,
                CommandStatus::EsmeRok,
                bind_req.sequence_number(),
                "sim",
            ),
        )
        .await;
        handle.wait_until_bound().await.unwrap();

        let mut codec = SmppCodec::default();
        let mut wire = BytesMut::new();
        codec.encode(&Pdu::enquire_link(50), &mut wire).unwrap();
        wire.extend_from_slice(&[0, 0, 0, 40, 0, 0, 0, 5]);
        server_io.write_all(&wire).await.unwrap();
        server_io.flush().await.unwrap();

        let el_resp = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        assert_eq!(el_resp.command_id(), CommandId::EnquireLinkResp);

        tokio::time::advance(Duration::from_secs(6)).await;
        let res = client_task.await.unwrap();
        assert!(matches!(res, Ok(false)));
        assert_eq!(handle.stats().in_flight.load(Ordering::Relaxed), 0);
    }

    // 2. ClientCmd::Unbind still honors 5s timeout even when window is completely full.
    {
        let mut cfg = SmppClientConfig::new(Cid::new("c_unbind").unwrap(), "127.0.0.1", 2775);
        cfg.max_window = 2;
        cfg.response_timeout_secs = 120;
        cfg.inactivity_timeout_secs = 300;
        cfg.enquire_link_interval_secs = 300;

        let (mut session, mut handle, _rx) = SmppClientSession::new(cfg, 16);
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let client_task = tokio::spawn(async move { session.run_on_stream(client_io).await });

        let mut sbuf = BytesMut::new();
        let bind_req = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        write_pdu(
            &mut server_io,
            &Pdu::bind_resp(
                CommandId::BindTransceiverResp,
                CommandStatus::EsmeRok,
                bind_req.sequence_number(),
                "sim",
            ),
        )
        .await;
        handle.wait_until_bound().await.unwrap();

        let h1 = handle.clone();
        let h2 = handle.clone();
        let t1 = tokio::spawn(async move { h1.submit_sm(SubmitSm::default()).await });
        let t2 = tokio::spawn(async move { h2.submit_sm(SubmitSm::default()).await });
        let _ = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        let _ = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        assert_eq!(handle.stats().in_flight.load(Ordering::Relaxed), 2);

        handle.unbind().await;
        let unbind_pdu = read_pdu(&mut server_io, &mut sbuf).await.unwrap();
        assert_eq!(unbind_pdu.command_id(), CommandId::Unbind);

        tokio::time::advance(Duration::from_secs(6)).await;
        let res = client_task.await.unwrap();
        assert!(matches!(res, Ok(true)));
        assert_eq!(handle.stats().in_flight.load(Ordering::Relaxed), 0);
        assert!(matches!(t1.await.unwrap(), Err(SmppClientError::Closed)));
        assert!(matches!(t2.await.unwrap(), Err(SmppClientError::Closed)));
    }
}

#[tokio::test]
async fn client_tls_handshake_timeout_and_cancel_do_not_hang() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            sockets.push(s);
        }
    });

    // 1. Shutdown cancels stalled TLS handshake immediately.
    let mut cfg =
        SmppClientConfig::new(Cid::new("c_tls_cancel").unwrap(), "127.0.0.1", addr.port());
    cfg.tls.enabled = true;
    cfg.tls.danger_accept_invalid_certs = true;
    cfg.reconnect_on_failure = false;
    let (session, handle, _rx) = SmppClientSession::new(cfg, 16);
    let session = session.with_connect_timeout(Duration::from_secs(30));
    let task = tokio::spawn(session.run_forever());
    tokio::time::sleep(Duration::from_millis(30)).await;
    handle.shutdown();
    tokio::time::timeout(Duration::from_millis(500), task)
        .await
        .expect("TLS handshake must cancel promptly")
        .unwrap();

    // 2. Stalled TLS handshake times out cleanly via connect_timeout.
    let mut cfg2 = SmppClientConfig::new(Cid::new("c_tls_to").unwrap(), "127.0.0.1", addr.port());
    cfg2.tls.enabled = true;
    cfg2.tls.danger_accept_invalid_certs = true;
    cfg2.reconnect_on_failure = false;
    let (session2, _handle2, _rx2) = SmppClientSession::new(cfg2, 16);
    let session2 = session2.with_connect_timeout(Duration::from_millis(80));
    tokio::time::timeout(Duration::from_secs(2), session2.run_forever())
        .await
        .expect("TLS handshake must time out cleanly");

    accept_task.abort();
}

#[tokio::test]
async fn server_encode_error_never_desyncs_stream_and_deliver_data_sm_plus_cmdid_matching() {
    let cfg = Arc::new(SmppServerConfig {
        max_deliver_window: 16,
        response_timeout: Duration::from_millis(120),
        ..Default::default()
    });
    let handler = Arc::new(TestHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let (mut c_rx, s_rx) = tokio::io::duplex(16 * 1024);
    let srv = tokio::spawn(serve_connection(
        s_rx,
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
        &mut c_rx,
        &Pdu::bind_request(
            CommandId::BindTransceiver,
            1,
            BindRequest {
                system_id: CompactString::new("esme_srv"),
                password: CompactString::new("secret"),
                ..Default::default()
            },
        ),
    )
    .await;
    assert_eq!(
        read_pdu(&mut c_rx, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // 1. Unencodable DeliverSm (> 254 bytes) returns EncodeFailed WITHOUT desyncing stream or leaking window.
    let bad = registry
        .deliver_to_user(
            "esme_srv",
            DeliverSm {
                short_message: Bytes::from(vec![b'Z'; 255]),
                ..Default::default()
            },
            Duration::from_secs(1),
        )
        .await;
    assert!(matches!(bad, Err(DeliverError::EncodeFailed(_))));

    // 2. Unencodable DataSm (embedded NUL) also returns EncodeFailed cleanly.
    let bad_data = registry
        .deliver_data_sm(
            "esme_srv",
            DataSm {
                source_addr: CompactString::new("A\0B"),
                ..Default::default()
            },
            Duration::from_secs(1),
        )
        .await;
    assert!(matches!(bad_data, Err(DeliverError::EncodeFailed(_))));

    // 3. Subsequent valid DeliverSm works on the same stream (zero stream desync!),
    //    AND spoofed EnquireLinkResp with the DeliverSm's seq does NOT drop the DeliverSm oneshot!
    let d_task = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.deliver_to_user(
                "esme_srv",
                DeliverSm {
                    short_message: Bytes::from_static(b"clean-after-err"),
                    ..Default::default()
                },
                Duration::from_secs(2),
            )
            .await
        })
    };
    let d_pdu = read_pdu(&mut c_rx, &mut rbuf).await.unwrap();
    assert_eq!(d_pdu.command_id(), CommandId::DeliverSm);
    write_pdu(
        &mut c_rx,
        &Pdu::enquire_link_resp(CommandStatus::EsmeRok, d_pdu.sequence_number()),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!d_task.is_finished());
    write_pdu(
        &mut c_rx,
        &Pdu::deliver_sm_resp(CommandStatus::EsmeRok, d_pdu.sequence_number(), ""),
    )
    .await;
    assert_eq!(d_task.await.unwrap(), Ok(CommandStatus::EsmeRok));

    // 4. deliver_data_sm sends DataSm PDU and correlates DataSmResp (OK + error status).
    let ds_task = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.deliver_data_sm(
                "esme_srv",
                DataSm {
                    esm_class: 0x04,
                    tlvs: vec![
                        Tlv::c_octet_string(tlv_tag::RECEIPTED_MESSAGE_ID, "M-1"),
                        Tlv::u8(tlv_tag::MESSAGE_STATE, 2),
                    ],
                    ..Default::default()
                },
                Duration::from_secs(2),
            )
            .await
        })
    };
    let ds_pdu = read_pdu(&mut c_rx, &mut rbuf).await.unwrap();
    assert_eq!(ds_pdu.command_id(), CommandId::DataSm);
    write_pdu(
        &mut c_rx,
        &Pdu::data_sm_resp(CommandStatus::EsmeRok, ds_pdu.sequence_number(), ""),
    )
    .await;
    assert_eq!(ds_task.await.unwrap(), Ok(CommandStatus::EsmeRok));

    let ds_err_task = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.deliver_data_sm("esme_srv", DataSm::default(), Duration::from_secs(2))
                .await
        })
    };
    let ds_pdu2 = read_pdu(&mut c_rx, &mut rbuf).await.unwrap();
    write_pdu(
        &mut c_rx,
        &Pdu::data_sm_resp(CommandStatus::EsmeRmsgqful, ds_pdu2.sequence_number(), ""),
    )
    .await;
    assert_eq!(ds_err_task.await.unwrap(), Ok(CommandStatus::EsmeRmsgqful));

    // 5. DataSm in flight while entering UnbindPending -> DataSmResp still completes it,
    //    and wrong UnbindResp seq is ignored!
    let ds_drain_task = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.deliver_data_sm("esme_srv", DataSm::default(), Duration::from_secs(2))
                .await
        })
    };
    let ds_pdu3 = read_pdu(&mut c_rx, &mut rbuf).await.unwrap();
    assert_eq!(ds_pdu3.command_id(), CommandId::DataSm);
    cancel.cancel();
    let unbind_pdu = read_pdu(&mut c_rx, &mut rbuf).await.unwrap();
    assert_eq!(unbind_pdu.command_id(), CommandId::Unbind);

    write_pdu(
        &mut c_rx,
        &Pdu::unbind_resp(CommandStatus::EsmeRok, unbind_pdu.sequence_number() + 99),
    )
    .await;
    write_pdu(
        &mut c_rx,
        &Pdu::data_sm_resp(CommandStatus::EsmeRok, ds_pdu3.sequence_number(), ""),
    )
    .await;
    assert_eq!(ds_drain_task.await.unwrap(), Ok(CommandStatus::EsmeRok));
    write_pdu(
        &mut c_rx,
        &Pdu::unbind_resp(CommandStatus::EsmeRok, unbind_pdu.sequence_number()),
    )
    .await;
    assert!(read_pdu(&mut c_rx, &mut rbuf).await.is_none());
    srv.await.unwrap();
}

#[tokio::test]
async fn client_stalled_peer_write_never_deadlocks_cancel_and_fails_window() {
    use smsg_core::{Cid, SmppClientConfig};

    let (client_stream, mut smsc_stream) = tokio::io::duplex(64);
    let mut cfg = SmppClientConfig::new(Cid::new("stalled_smsc").unwrap(), "127.0.0.1", 2775);
    cfg.max_window = 16;
    cfg.response_timeout_secs = 1;
    cfg.inactivity_timeout_secs = 30;
    cfg.enquire_link_interval_secs = 30;

    let (mut session, mut handle, _inbound_rx) = SmppClientSession::new(cfg, 64);
    let sess_task = tokio::spawn(async move { session.run_on_stream(client_stream).await });

    // Complete initial bind handshake on the mock SMSC side.
    let mut rbuf = BytesMut::new();
    let bind = read_pdu(&mut smsc_stream, &mut rbuf).await.unwrap();
    assert_eq!(bind.command_id(), CommandId::BindTransceiver);
    write_pdu(
        &mut smsc_stream,
        &Pdu::bind_resp(
            CommandId::BindTransceiverResp,
            CommandStatus::EsmeRok,
            bind.sequence_number(),
            "mock",
        ),
    )
    .await;

    // Wait until client reports bound.
    handle.wait_until_bound().await.unwrap();

    // Mock SMSC now stops reading completely (TCP zero-window). Submit large PDUs (> 64 bytes).
    let h1 = handle.clone();
    let sub1 = tokio::spawn(async move {
        h1.submit_sm(SubmitSm {
            short_message: Bytes::from(vec![b'A'; 200]),
            ..Default::default()
        })
        .await
    });
    let h2 = handle.clone();
    let sub2 = tokio::spawn(async move {
        h2.submit_sm(SubmitSm {
            short_message: Bytes::from(vec![b'B'; 200]),
            ..Default::default()
        })
        .await
    });

    // Give client loop time to enqueue and hit duplex backpressure.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Cancel MUST break out promptly even while outbound write is stalled!
    handle.shutdown();
    let res = tokio::time::timeout(Duration::from_secs(2), sess_task)
        .await
        .expect("SmppClientSession::run_on_stream deadlocked on stalled write_all")
        .unwrap();
    assert!(res.is_ok());
    assert!(sub1.await.unwrap().is_err());
    assert!(sub2.await.unwrap().is_err());
    drop(smsc_stream);
}

#[tokio::test(start_paused = true)]
async fn client_stalled_peer_triggers_write_timeout_cleanly() {
    use smsg_core::{Cid, SmppClientConfig};

    let (client_stream, mut smsc_stream) = tokio::io::duplex(64);
    let mut cfg = SmppClientConfig::new(Cid::new("stalled_wto").unwrap(), "127.0.0.1", 2775);
    cfg.max_window = 16;
    cfg.response_timeout_secs = 60;
    cfg.inactivity_timeout_secs = 120;
    cfg.enquire_link_interval_secs = 120;

    let (mut session, mut handle, _inbound_rx) = SmppClientSession::new(cfg, 64);
    let sess_task = tokio::spawn(async move { session.run_on_stream(client_stream).await });

    let mut rbuf = BytesMut::new();
    let bind = read_pdu(&mut smsc_stream, &mut rbuf).await.unwrap();
    write_pdu(
        &mut smsc_stream,
        &Pdu::bind_resp(
            CommandId::BindTransceiverResp,
            CommandStatus::EsmeRok,
            bind.sequence_number(),
            "mock",
        ),
    )
    .await;
    handle.wait_until_bound().await.unwrap();

    // Stop reading and push a 200-byte submit to stall the 64-byte duplex writer.
    let h1 = handle.clone();
    let sub1 = tokio::spawn(async move {
        h1.submit_sm(SubmitSm {
            short_message: Bytes::from(vec![b'W'; 200]),
            ..Default::default()
        })
        .await
    });

    // Let the client task pick up the submit and hit the 64-byte duplex write stall first.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Advance paused tokio clock past the 15s client write_timeout (before 60s response_timeout).
    tokio::time::advance(Duration::from_secs(16)).await;
    let res = tokio::time::timeout(Duration::from_secs(2), sess_task)
        .await
        .expect("client must drop on write_timeout")
        .unwrap();
    assert!(!res.unwrap());
    assert!(sub1.await.unwrap().is_err());
    drop(smsc_stream);
}
