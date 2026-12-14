use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use smsg_core::BindMode;
use smsg_smpp::{
    BindAuthResult, BindRequest, CommandId, CommandStatus, Pdu, ReloadableServerTls, SessionInfo,
    SmppCodec, SmppServer, SmppServerConfig, SmppServerHandler, SmppServerRegistry,
    SmppServerStats, SubmitSm, SubmitSmOutcome, build_client_tls_config_from_ca_pem,
    parse_server_name, serve_connection,
};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore};
use tokio_rustls::TlsConnector;
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct AdvHandler {
    submit_gate: Option<Arc<Notify>>,
    in_flight_sem: Option<Arc<Semaphore>>,
}

impl SmppServerHandler for AdvHandler {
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

    async fn on_submit_sm(&self, _session: &SessionInfo, pdu: SubmitSm) -> SubmitSmOutcome {
        if let Some(sem) = &self.in_flight_sem {
            sem.add_permits(1);
        }
        if let Some(gate) = &self.submit_gate {
            gate.notified().await;
        }
        SubmitSmOutcome::Accepted {
            message_id: CompactString::from(format!(
                "ok-{}",
                String::from_utf8_lossy(&pdu.short_message)
            )),
            tlvs: Vec::new(),
        }
    }
}

/// Wrapper around any AsyncRead+AsyncWrite that yields at most 1 byte per `poll_read`.
struct OneByteTrickle<S> {
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for OneByteTrickle<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut one = [0u8; 1];
        let mut sub = ReadBuf::new(&mut one);
        match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(sub.filled());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for OneByteTrickle<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn test_peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44000)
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
    let mut scratch = [0u8; 8192];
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

#[tokio::test]
async fn one_byte_trickle_async_read_and_64_pdu_coalesced_burst() {
    let cfg = Arc::new(SmppServerConfig::default());
    let handler = Arc::new(AdvHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    // Case A: 1-byte-at-a-time trickle into server
    {
        let (mut client, server) = tokio::io::duplex(16 * 1024);
        let trickle_server = OneByteTrickle { inner: server };
        let srv = tokio::spawn(serve_connection(
            trickle_server,
            test_peer(),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        let mut rbuf = BytesMut::new();
        write_pdu(&mut client, &bind_pdu(CommandId::BindTransceiver, 1, "tr")).await;
        assert_eq!(
            read_pdu(&mut client, &mut rbuf)
                .await
                .unwrap()
                .command_status(),
            CommandStatus::EsmeRok
        );
        write_pdu(
            &mut client,
            &Pdu::submit_sm(
                2,
                SubmitSm {
                    short_message: Bytes::from_static(b"trickled"),
                    ..Default::default()
                },
            ),
        )
        .await;
        let resp = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(resp.command_id(), CommandId::SubmitSmResp);
        assert_eq!(resp.command_status(), CommandStatus::EsmeRok);
        assert_eq!(resp.sequence_number(), 2);
        drop(client);
        srv.await.unwrap();
    }

    // Case B: 64-PDU coalesced write buffer in a single write_all
    {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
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
        let mut codec = SmppCodec::default();
        let mut wire = BytesMut::new();
        codec
            .encode(&bind_pdu(CommandId::BindTransceiver, 1, "coal"), &mut wire)
            .unwrap();
        for seq in 2u32..66u32 {
            codec
                .encode(
                    &Pdu::submit_sm(
                        seq,
                        SubmitSm {
                            short_message: Bytes::from(format!("c{seq}")),
                            ..Default::default()
                        },
                    ),
                    &mut wire,
                )
                .unwrap();
        }
        client.write_all(&wire).await.unwrap();
        client.flush().await.unwrap();

        let mut rbuf = BytesMut::new();
        let br = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(br.command_id(), CommandId::BindTransceiverResp);
        assert_eq!(br.command_status(), CommandStatus::EsmeRok);

        let mut ok_count = 0usize;
        for _ in 0..64 {
            let r = read_pdu(&mut client, &mut rbuf).await.unwrap();
            assert_eq!(r.command_id(), CommandId::SubmitSmResp);
            assert_eq!(r.command_status(), CommandStatus::EsmeRok);
            ok_count += 1;
        }
        assert_eq!(ok_count, 64);
        drop(client);
        srv.await.unwrap();
    }
}

#[tokio::test]
async fn bogus_command_length_and_malformed_frames_close_without_oom() {
    let cfg = Arc::new(SmppServerConfig {
        max_frame: 4096,
        ..Default::default()
    });
    let handler = Arc::new(AdvHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    // 1. Bogus command_length: 0, 15, 0xFFFF_FFFF -> generic_nack(ESME_RINVCMDLEN) + close
    for bad_len in [0u32, 15u32, u32::MAX] {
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
        let mut frame = [0u8; 16];
        frame[0..4].copy_from_slice(&bad_len.to_be_bytes());
        frame[4..8].copy_from_slice(&CommandId::BindTransceiver.as_u32().to_be_bytes());
        client.write_all(&frame).await.unwrap();
        client.flush().await.unwrap();

        let mut rbuf = BytesMut::new();
        let nack = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(nack.command_id(), CommandId::GenericNack);
        assert_eq!(nack.command_status(), CommandStatus::EsmeRinvcmdlen);
        assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    // 2. Unterminated COctetString in bind_transceiver -> generic_nack(ESME_RSYSERR) + close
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
        let mut raw = Vec::new();
        raw.extend_from_slice(&24u32.to_be_bytes()); // length = 24
        raw.extend_from_slice(&CommandId::BindTransceiver.as_u32().to_be_bytes());
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw.extend_from_slice(&1u32.to_be_bytes());
        raw.extend_from_slice(b"NO_NUL!!"); // 8 bytes, no NUL terminator!
        client.write_all(&raw).await.unwrap();
        client.flush().await.unwrap();

        let mut rbuf = BytesMut::new();
        let nack = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(nack.command_id(), CommandId::GenericNack);
        assert_eq!(nack.command_status(), CommandStatus::EsmeRsyserr);
        assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }

    // 3. Truncated TLV in submit_sm -> generic_nack(ESME_RSYSERR) + close
    {
        let (mut client, server) = tokio::io::duplex(4096);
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
        write_pdu(&mut client, &bind_pdu(CommandId::BindTransceiver, 1, "bad")).await;
        assert_eq!(
            read_pdu(&mut client, &mut rbuf)
                .await
                .unwrap()
                .command_status(),
            CommandStatus::EsmeRok
        );

        // Encode a valid submit_sm, then append a truncated TLV (tag=0x0424, declared_len=50, only 2 bytes present)
        let mut codec = SmppCodec::default();
        let mut raw = BytesMut::new();
        codec
            .encode(&Pdu::submit_sm(2, SubmitSm::default()), &mut raw)
            .unwrap();
        raw.extend_from_slice(&[0x04, 0x24, 0x00, 50, 0xAA, 0xBB]);
        let new_len = raw.len() as u32;
        raw[0..4].copy_from_slice(&new_len.to_be_bytes());
        client.write_all(&raw).await.unwrap();
        client.flush().await.unwrap();

        let nack = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(nack.command_id(), CommandId::GenericNack);
        assert_eq!(nack.command_status(), CommandStatus::EsmeRsyserr);
        assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
        srv.await.unwrap();
    }
}

#[tokio::test]
async fn max_unauthenticated_conns_flood_cap_does_not_starve_bound_esmes() {
    let listener = SmppServer::<AdvHandler>::bind_listener(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
    ))
    .unwrap();
    let addr = listener.local_addr().unwrap();

    let cfg = SmppServerConfig {
        max_unauthenticated_conns: 2,
        bind_timeout: Duration::from_secs(10),
        ..Default::default()
    };
    let handler = Arc::new(AdvHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let server = SmppServer::new(cfg, handler, registry.clone(), stats.clone(), None);
    assert!(Arc::ptr_eq(server.registry(), &registry));
    assert!(Arc::ptr_eq(server.stats(), &stats));

    let cancel = CancellationToken::new();
    let srv_task = tokio::spawn(server.serve_listener(listener, cancel.clone()));

    // First bind a legitimate ESME — once bound, it releases its unauthenticated permit!
    let mut bound = TcpStream::connect(addr).await.unwrap();
    let mut bound_buf = BytesMut::new();
    write_pdu(
        &mut bound,
        &bind_pdu(CommandId::BindTransceiver, 1, "legit"),
    )
    .await;
    assert_eq!(
        read_pdu(&mut bound, &mut bound_buf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // Open 2 idle unauthenticated sockets (fills cap = 2)
    let _idle1 = TcpStream::connect(addr).await.unwrap();
    let _idle2 = TcpStream::connect(addr).await.unwrap();
    // Give server loop a brief moment to accept both
    for _ in 0..50 {
        if stats.connected_count.load(Ordering::Relaxed) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // 3rd unauthenticated socket must be rejected immediately
    let mut excess = TcpStream::connect(addr).await.unwrap();
    let mut tmp = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), excess.read(&mut tmp))
        .await
        .expect("excess socket should close")
        .unwrap();
    assert_eq!(n, 0);
    assert!(stats.unauthenticated_rejected_count.load(Ordering::Relaxed) >= 1);

    // Bound ESME is NOT starved and still processes submit_sm!
    write_pdu(&mut bound, &Pdu::submit_sm(2, SubmitSm::default())).await;
    let resp = read_pdu(&mut bound, &mut bound_buf).await.unwrap();
    assert_eq!(resp.command_id(), CommandId::SubmitSmResp);
    assert_eq!(resp.command_status(), CommandStatus::EsmeRok);

    cancel.cancel();
    drop(_idle1);
    drop(_idle2);
    drop(bound);
    srv_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn tls_bind_plaintext_rejection_and_hot_reload_without_dropping_existing_sessions() {
    let cert1 = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert2 = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();

    let server_tls = ReloadableServerTls::from_pem(
        cert1.cert.pem().as_bytes(),
        cert1.key_pair.serialize_pem().as_bytes(),
    )
    .unwrap();

    let listener = SmppServer::<AdvHandler>::bind_listener(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
    ))
    .unwrap();
    let addr = listener.local_addr().unwrap();

    let cfg = SmppServerConfig {
        bind_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let server = SmppServer::new(
        cfg,
        Arc::new(AdvHandler::default()),
        Arc::new(SmppServerRegistry::new()),
        Arc::new(SmppServerStats::new()),
        Some(server_tls.clone()),
    );

    let cancel = CancellationToken::new();
    let srv_task = tokio::spawn(server.serve_listener(listener, cancel.clone()));

    // 1. Valid TLS bind with cert1 succeeds
    let client_cfg1 = build_client_tls_config_from_ca_pem(cert1.cert.pem().as_bytes()).unwrap();
    let tcp1 = TcpStream::connect(addr).await.unwrap();
    let mut tls1 = TlsConnector::from(client_cfg1)
        .connect(parse_server_name("localhost").unwrap(), tcp1)
        .await
        .unwrap();
    let mut b1 = BytesMut::new();
    write_pdu(&mut tls1, &bind_pdu(CommandId::BindTransceiver, 1, "tls1")).await;
    assert_eq!(
        read_pdu(&mut tls1, &mut b1).await.unwrap().command_status(),
        CommandStatus::EsmeRok
    );

    // 2. Plaintext bytes on TLS listener are cleanly rejected (TLS alert + close)
    let mut plain = TcpStream::connect(addr).await.unwrap();
    plain.write_all(b"NOT_TLS_CLIENT_HELLO\r\n").await.unwrap();
    plain.flush().await.unwrap();
    let mut trash = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(2), plain.read_to_end(&mut trash)).await;
    assert!(
        res.is_ok(),
        "TLS listener must close plaintext peer cleanly"
    );

    // 3. Hot-reload server TLS to cert2
    server_tls
        .reload_from_pem(
            cert2.cert.pem().as_bytes(),
            cert2.key_pair.serialize_pem().as_bytes(),
        )
        .unwrap();

    // 4. Existing TLS session (tls1) is NOT dropped and still handles submit_sm!
    write_pdu(
        &mut tls1,
        &Pdu::submit_sm(
            2,
            SubmitSm {
                short_message: Bytes::from_static(b"after-reload"),
                ..Default::default()
            },
        ),
    )
    .await;
    let r1 = read_pdu(&mut tls1, &mut b1).await.unwrap();
    assert_eq!(r1.command_id(), CommandId::SubmitSmResp);
    assert_eq!(r1.command_status(), CommandStatus::EsmeRok);

    // 5. New TLS bind with cert2 succeeds!
    let client_cfg2 = build_client_tls_config_from_ca_pem(cert2.cert.pem().as_bytes()).unwrap();
    let tcp2 = TcpStream::connect(addr).await.unwrap();
    let mut tls2 = TlsConnector::from(client_cfg2)
        .connect(parse_server_name("localhost").unwrap(), tcp2)
        .await
        .unwrap();
    let mut b2 = BytesMut::new();
    write_pdu(&mut tls2, &bind_pdu(CommandId::BindTransceiver, 1, "tls2")).await;
    assert_eq!(
        read_pdu(&mut tls2, &mut b2).await.unwrap().command_status(),
        CommandStatus::EsmeRok
    );

    cancel.cancel();
    drop(tls1);
    drop(tls2);
    srv_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn graceful_cancellation_drain_finishes_in_flight_submits_sends_unbind_and_exits() {
    let listener = SmppServer::<AdvHandler>::bind_listener(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
    ))
    .unwrap();
    let addr = listener.local_addr().unwrap();

    let submit_gate = Arc::new(Notify::new());
    let in_flight_sem = Arc::new(Semaphore::new(0));
    let handler = Arc::new(AdvHandler {
        submit_gate: Some(submit_gate.clone()),
        in_flight_sem: Some(in_flight_sem.clone()),
    });
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cfg = SmppServerConfig {
        drain_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let server = SmppServer::new(cfg, handler, registry, stats.clone(), None);

    let cancel = CancellationToken::new();
    let srv_task = tokio::spawn(server.serve_listener(listener, cancel.clone()));

    // Bind 4 ESMEs and start an in-flight submit_sm on each
    let mut clients = Vec::new();
    for i in 0..4u32 {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let mut rbuf = BytesMut::new();
        write_pdu(
            &mut tcp,
            &bind_pdu(CommandId::BindTransceiver, 1, &format!("drain-{i}")),
        )
        .await;
        assert_eq!(
            read_pdu(&mut tcp, &mut rbuf)
                .await
                .unwrap()
                .command_status(),
            CommandStatus::EsmeRok
        );
        write_pdu(
            &mut tcp,
            &Pdu::submit_sm(
                100 + i,
                SubmitSm {
                    short_message: Bytes::from(format!("inflight-{i}")),
                    ..Default::default()
                },
            ),
        )
        .await;
        clients.push((i, tcp, rbuf));
    }

    // Wait until all 4 handlers have entered on_submit_sm
    let _permits = in_flight_sem.acquire_many(4).await.unwrap();

    // Trigger graceful SIGTERM drain
    cancel.cancel();

    // Wait briefly for listener to drop, then verify new TCP connections are refused
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "listener must stop accepting new connections during drain"
    );

    // While draining (in-flight submit still pending), new submit_sm and data_sm are rejected with ESME_RSYSERR
    {
        let (_, c0, b0) = &mut clients[0];
        write_pdu(c0, &Pdu::submit_sm(901, SubmitSm::default())).await;
        write_pdu(c0, &Pdu::data_sm(902, smsg_smpp::DataSm::default())).await;
        let rej1 = read_pdu(c0, b0).await.unwrap();
        assert_eq!(rej1.sequence_number(), 901);
        assert_eq!(rej1.command_status(), CommandStatus::EsmeRsyserr);
        let rej2 = read_pdu(c0, b0).await.unwrap();
        assert_eq!(rej2.sequence_number(), 902);
        assert_eq!(rej2.command_status(), CommandStatus::EsmeRsyserr);
    }

    // Release in-flight submit handlers
    submit_gate.notify_waiters();

    // Every ESME must receive its in-flight SubmitSmResp FIRST, THEN server Unbind, then reply UnbindResp
    for (i, mut tcp, mut rbuf) in clients {
        let sm_resp = read_pdu(&mut tcp, &mut rbuf).await.unwrap();
        assert_eq!(sm_resp.command_id(), CommandId::SubmitSmResp);
        assert_eq!(sm_resp.command_status(), CommandStatus::EsmeRok);
        assert_eq!(sm_resp.sequence_number(), 100 + i);

        let unbind = read_pdu(&mut tcp, &mut rbuf).await.unwrap();
        assert_eq!(unbind.command_id(), CommandId::Unbind);
        write_pdu(
            &mut tcp,
            &Pdu::unbind_resp(CommandStatus::EsmeRok, unbind.sequence_number()),
        )
        .await;
        assert!(read_pdu(&mut tcp, &mut rbuf).await.is_none());
    }

    tokio::time::timeout(Duration::from_secs(3), srv_task)
        .await
        .expect("server must exit cleanly")
        .unwrap()
        .unwrap();

    assert_eq!(stats.bound_connections_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.connected_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.submit_sm_count.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn server_listen_ipv6_tls_handshake_timeout_and_drain_timeout_abort() {
    // 1. IPv6 bind_listener + SmppServer::listen
    let v6_addr = SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0);
    let v6_listener = SmppServer::<AdvHandler>::bind_listener(v6_addr).unwrap();
    drop(v6_listener);

    let listen_cancel = CancellationToken::new();
    let listen_srv = SmppServer::new(
        SmppServerConfig {
            drain_timeout: Duration::from_millis(50),
            ..Default::default()
        },
        Arc::new(AdvHandler::default()),
        Arc::new(SmppServerRegistry::new()),
        Arc::new(SmppServerStats::new()),
        None,
    );
    let listen_task = tokio::spawn(listen_srv.listen(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        listen_cancel.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(15)).await;
    listen_cancel.cancel();
    listen_task.await.unwrap().unwrap();

    // 2. TLS handshake timeout (client connects and never sends ClientHello)
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server_tls = ReloadableServerTls::from_pem(
        cert.cert.pem().as_bytes(),
        cert.key_pair.serialize_pem().as_bytes(),
    )
    .unwrap();
    let tls_listener = SmppServer::<AdvHandler>::bind_listener(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
    ))
    .unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let tls_cancel = CancellationToken::new();
    let tls_srv = SmppServer::new(
        SmppServerConfig {
            bind_timeout: Duration::from_millis(50),
            ..Default::default()
        },
        Arc::new(AdvHandler::default()),
        Arc::new(SmppServerRegistry::new()),
        Arc::new(SmppServerStats::new()),
        Some(server_tls),
    );
    let tls_task = tokio::spawn(tls_srv.serve_listener(tls_listener, tls_cancel.clone()));
    let mut silent = TcpStream::connect(tls_addr).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), silent.read(&mut buf))
        .await
        .expect("TLS handshake timeout should close silent peer")
        .unwrap();
    assert_eq!(n, 0);
    tls_cancel.cancel();
    tls_task.await.unwrap().unwrap();

    // 3. Drain timeout aborts hanging bound client that never replies to Unbind
    let drain_listener = SmppServer::<AdvHandler>::bind_listener(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
    ))
    .unwrap();
    let drain_addr = drain_listener.local_addr().unwrap();
    let drain_cancel = CancellationToken::new();
    let drain_srv = SmppServer::new(
        SmppServerConfig {
            drain_timeout: Duration::from_millis(60),
            response_timeout: Duration::from_secs(30),
            ..Default::default()
        },
        Arc::new(AdvHandler::default()),
        Arc::new(SmppServerRegistry::new()),
        Arc::new(SmppServerStats::new()),
        None,
    );
    let drain_task = tokio::spawn(drain_srv.serve_listener(drain_listener, drain_cancel.clone()));
    let mut hanging = TcpStream::connect(drain_addr).await.unwrap();
    let mut hbuf = BytesMut::new();
    write_pdu(
        &mut hanging,
        &bind_pdu(CommandId::BindTransceiver, 1, "hang"),
    )
    .await;
    assert_eq!(
        read_pdu(&mut hanging, &mut hbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );
    drain_cancel.cancel();
    let unbind = read_pdu(&mut hanging, &mut hbuf).await.unwrap();
    assert_eq!(unbind.command_id(), CommandId::Unbind);
    // Do NOT reply UnbindResp -> server hits drain_timeout and aborts cleanly
    tokio::time::timeout(Duration::from_secs(2), drain_task)
        .await
        .expect("drain_timeout must abort hanging sessions")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn client_tls_loads_native_certs_and_server_reloads_from_disk_files() {
    use smsg_core::SmppTlsConfig;
    use smsg_smpp::build_client_tls_config;

    // 1. Default system CA store loads cleanly via rustls-native-certs without hardcoded paths.
    let default_client_cfg = build_client_tls_config(&SmppTlsConfig {
        enabled: true,
        ca_path: None,
        cert_path: None,
        key_path: None,
        danger_accept_invalid_certs: false,
    })
    .expect("native CA client TLS config must build");
    let _ = default_client_cfg;

    // 2. ReloadableServerTls::from_files + reload_from_files swaps certs on disk live.
    let dir = std::env::temp_dir().join(format!("smsg-smpp-tls-reload-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");

    let cert1 = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert2 = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(&cert_path, cert1.cert.pem()).unwrap();
    std::fs::write(&key_path, cert1.key_pair.serialize_pem()).unwrap();

    let server_tls = ReloadableServerTls::from_files(&cert_path, &key_path).unwrap();
    let listener = SmppServer::<AdvHandler>::bind_listener(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
    ))
    .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = SmppServer::new(
        SmppServerConfig {
            bind_timeout: Duration::from_secs(2),
            ..Default::default()
        },
        Arc::new(AdvHandler::default()),
        Arc::new(SmppServerRegistry::new()),
        Arc::new(SmppServerStats::new()),
        Some(server_tls.clone()),
    );
    let cancel = CancellationToken::new();
    let srv_task = tokio::spawn(server.serve_listener(listener, cancel.clone()));

    // Initial connection succeeds with cert1 CA, fails with cert2 CA.
    let c1 = build_client_tls_config_from_ca_pem(cert1.cert.pem().as_bytes()).unwrap();
    let c2 = build_client_tls_config_from_ca_pem(cert2.cert.pem().as_bytes()).unwrap();

    let tcp1 = TcpStream::connect(addr).await.unwrap();
    let mut tls1 = TlsConnector::from(c1.clone())
        .connect(parse_server_name("localhost").unwrap(), tcp1)
        .await
        .expect("cert1 handshake before reload");
    let mut b1 = BytesMut::new();
    write_pdu(&mut tls1, &bind_pdu(CommandId::BindTransceiver, 1, "u1")).await;
    assert_eq!(
        read_pdu(&mut tls1, &mut b1).await.unwrap().command_status(),
        CommandStatus::EsmeRok
    );

    // Swap cert/key files on disk and reload from files.
    std::fs::write(&cert_path, cert2.cert.pem()).unwrap();
    std::fs::write(&key_path, cert2.key_pair.serialize_pem()).unwrap();
    server_tls.reload_from_files(&cert_path, &key_path).unwrap();

    // New connection trusting cert2 succeeds; new connection trusting only cert1 fails.
    let tcp2 = TcpStream::connect(addr).await.unwrap();
    let mut tls2 = TlsConnector::from(c2)
        .connect(parse_server_name("localhost").unwrap(), tcp2)
        .await
        .expect("cert2 handshake after reload");
    let mut b2 = BytesMut::new();
    write_pdu(&mut tls2, &bind_pdu(CommandId::BindTransceiver, 2, "u2")).await;
    assert_eq!(
        read_pdu(&mut tls2, &mut b2).await.unwrap().command_status(),
        CommandStatus::EsmeRok
    );

    let tcp_old = TcpStream::connect(addr).await.unwrap();
    assert!(
        TlsConnector::from(c1)
            .connect(parse_server_name("localhost").unwrap(), tcp_old)
            .await
            .is_err(),
        "new connection trusting only old cert1 must fail after reload"
    );

    // Corrupt cert on disk returns error and preserves cert2.
    std::fs::write(&cert_path, b"not a valid pem").unwrap();
    assert!(server_tls.reload_from_files(&cert_path, &key_path).is_err());

    cancel.cancel();
    drop(tls1);
    drop(tls2);
    srv_task.await.unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn pre_bind_stalled_reader_enquire_link_flood_closes_and_releases_unauth_permit() {
    use tokio::sync::Semaphore;

    // Tiny 32-byte duplex buffer simulates TCP zero-window when client stops reading.
    let (mut client, server) = tokio::io::duplex(32);
    let sem = Arc::new(Semaphore::new(1));
    let permit = sem.clone().try_acquire_owned().expect("1 permit");

    let cfg = Arc::new(SmppServerConfig {
        bind_timeout: Duration::from_millis(200),
        write_timeout: Duration::from_millis(150),
        ..Default::default()
    });
    let srv = tokio::spawn(serve_connection(
        server,
        test_peer(),
        cfg,
        Arc::new(AdvHandler::default()),
        Arc::new(SmppServerRegistry::new()),
        Arc::new(SmppServerStats::new()),
        CancellationToken::new(),
        Some(permit),
    ));

    // Flood pre-bind enquire_link PDUs without reading any responses back.
    let mut codec = SmppCodec::default();
    let mut wire = BytesMut::new();
    for seq in 1..=10u32 {
        codec.encode(&Pdu::enquire_link(seq), &mut wire).unwrap();
    }
    let _ = tokio::time::timeout(Duration::from_millis(300), client.write_all(&wire)).await;

    // Server MUST NOT deadlock on write_all; it must disconnect and release the unauth permit.
    tokio::time::timeout(Duration::from_secs(2), srv)
        .await
        .expect("serve_connection deadlocked on stalled pre-bind writer")
        .unwrap();
    assert_eq!(
        sem.available_permits(),
        1,
        "unauth_permit must be released after disconnect"
    );
    drop(client);
}

#[tokio::test]
async fn bound_session_stalled_reader_hits_write_timeout_and_closes() {
    let (mut client, server) = tokio::io::duplex(64);
    let registry = Arc::new(SmppServerRegistry::new());
    let cfg = Arc::new(SmppServerConfig {
        write_timeout: Duration::from_millis(150),
        response_timeout: Duration::from_secs(10),
        inactivity_timeout: Duration::from_secs(30),
        enquire_link_interval: Duration::from_secs(30),
        ..Default::default()
    });
    let srv = tokio::spawn(serve_connection(
        server,
        test_peer(),
        cfg,
        Arc::new(AdvHandler::default()),
        registry.clone(),
        Arc::new(SmppServerStats::new()),
        CancellationToken::new(),
        None,
    ));

    let mut rbuf = BytesMut::new();
    write_pdu(
        &mut client,
        &bind_pdu(CommandId::BindReceiver, 1, "stalled"),
    )
    .await;
    let br = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(br.command_status(), CommandStatus::EsmeRok);

    // Stop reading on client and push deliver_sm PDUs larger than the 64-byte duplex buffer.
    let reg = registry.clone();
    let deliver_task = tokio::spawn(async move {
        let mut last = Ok(CommandStatus::EsmeRok);
        for _ in 0..4 {
            last = reg
                .deliver_to_user(
                    "stalled",
                    smsg_smpp::DeliverSm {
                        short_message: bytes::Bytes::from(vec![b'X'; 128]),
                        ..Default::default()
                    },
                    Duration::from_secs(2),
                )
                .await;
            if last.is_err() {
                break;
            }
        }
        last
    });

    tokio::time::timeout(Duration::from_secs(2), srv)
        .await
        .expect("bound session deadlocked on stalled outbound write")
        .unwrap();
    assert!(deliver_task.await.unwrap().is_err());
    drop(client);
}

#[tokio::test]
async fn pre_bind_enquire_link_allows_four_and_closes_on_fifth() {
    let (mut client, server) = tokio::io::duplex(4096);
    let cfg = Arc::new(SmppServerConfig::default());
    let srv = tokio::spawn(serve_connection(
        server,
        test_peer(),
        cfg,
        Arc::new(AdvHandler::default()),
        Arc::new(SmppServerRegistry::new()),
        Arc::new(SmppServerStats::new()),
        CancellationToken::new(),
        None,
    ));

    let mut rbuf = BytesMut::new();
    for seq in 1..=5u32 {
        write_pdu(&mut client, &Pdu::enquire_link(seq)).await;
        let resp = read_pdu(&mut client, &mut rbuf)
            .await
            .expect("enquire_link_resp");
        assert_eq!(resp.command_id(), CommandId::EnquireLinkResp);
        assert_eq!(resp.command_status(), CommandStatus::EsmeRinvbndsts);
        assert_eq!(resp.sequence_number(), seq);
    }

    // After the 5th pre-bind enquire_link, the server closes the connection.
    assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
    srv.await.unwrap();
}

#[tokio::test]
async fn tls_stalled_reader_respects_bind_timeout_without_blocking_flush() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let server_tls =
        smsg_smpp::build_server_tls_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
            .expect("server tls");
    let client_tls = build_client_tls_config_from_ca_pem(cert_pem.as_bytes()).expect("client tls");

    let (client_io, server_io) = tokio::io::duplex(4096);
    let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
    let connector = TlsConnector::from(client_tls);

    let (tls_server, mut tls_client) =
        tokio::try_join!(async { acceptor.accept(server_io).await }, async {
            connector
                .connect(parse_server_name("localhost").unwrap(), client_io)
                .await
        })
        .expect("TLS handshake over duplex");

    // bind_timeout (150ms) << write_timeout (10s): if TLS flush blocked synchronously, this would take 10s!
    let cfg = Arc::new(SmppServerConfig {
        bind_timeout: Duration::from_millis(150),
        write_timeout: Duration::from_secs(10),
        ..Default::default()
    });
    let srv = tokio::spawn(serve_connection(
        tls_server,
        test_peer(),
        cfg,
        Arc::new(AdvHandler::default()),
        Arc::new(SmppServerRegistry::new()),
        Arc::new(SmppServerStats::new()),
        CancellationToken::new(),
        None,
    ));

    // Send 1 pre-bind enquire_link and stop reading (TLS record buffered inside rustls/duplex).
    write_pdu(&mut tls_client, &Pdu::enquire_link(1)).await;

    tokio::time::timeout(Duration::from_secs(2), srv)
        .await
        .expect("TLS session froze in flush() instead of firing bind_timeout")
        .unwrap();
    drop(tls_client);
}
