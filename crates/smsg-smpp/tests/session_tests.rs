use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use smsg_core::{BindMode, Cid, SmppClientConfig, SmppTlsConfig};
use smsg_smpp::{
    BindAuthResult, BindRequest, CommandId, CommandStatus, DeliverSm, Pdu, PduBody,
    ReloadableServerTls, SessionInfo, SmppClientSession, SmppCodec, SmppServer, SmppServerConfig,
    SmppServerHandler, SmppServerRegistry, SmppServerStats, SubmitSm, SubmitSmOutcome, Tlv, Window,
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
