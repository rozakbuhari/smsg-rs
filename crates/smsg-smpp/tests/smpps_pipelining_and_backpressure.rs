use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use smsg_core::BindMode;
use smsg_smpp::{
    BindAuthResult, BindRequest, CommandId, CommandStatus, DataSm, DeliverError, DeliverSm, Pdu,
    PduBody, SessionInfo, SmppCodec, SmppServerConfig, SmppServerHandler, SmppServerRegistry,
    SmppServerStats, SubmitSm, SubmitSmOutcome, serve_connection,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;

struct PipelineHandler {
    randomized_delays: bool,
    hold_submits: Option<Arc<Notify>>,
    fatal_reject: AtomicBool,
}

impl Default for PipelineHandler {
    fn default() -> Self {
        Self {
            randomized_delays: false,
            hold_submits: None,
            fatal_reject: AtomicBool::new(false),
        }
    }
}

impl SmppServerHandler for PipelineHandler {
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
        if self.fatal_reject.load(Ordering::Acquire) {
            return SubmitSmOutcome::Rejected {
                status: CommandStatus::EsmeRsyserr,
                fatal_disconnect: true,
            };
        }
        if let Some(gate) = &self.hold_submits {
            gate.notified().await;
        }
        if self.randomized_delays {
            // Deterministic pseudo-random delay derived from payload bytes so completions arrive out-of-order.
            let hash = pdu
                .short_message
                .iter()
                .fold(0u64, |acc, &b| acc.wrapping_mul(31).wrapping_add(b as u64));
            let delay_ms = (hash % 17) + 1;
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        let payload = String::from_utf8_lossy(&pdu.short_message);
        SubmitSmOutcome::Accepted {
            message_id: CompactString::from(format!("mid-{payload}")),
            tlvs: Vec::new(),
        }
    }

    async fn on_data_sm(&self, _session: &SessionInfo, _pdu: DataSm) -> SubmitSmOutcome {
        if let Some(gate) = &self.hold_submits {
            gate.notified().await;
        }
        SubmitSmOutcome::Accepted {
            message_id: CompactString::new("data-ok"),
            tlvs: Vec::new(),
        }
    }
}

fn test_peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42000)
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
async fn pipelined_512_submit_sms_out_of_order_match_exact_sequences() {
    let cfg = Arc::new(SmppServerConfig {
        max_inbound_pipeline: 512,
        ..Default::default()
    });
    let handler = Arc::new(PipelineHandler {
        randomized_delays: true,
        ..Default::default()
    });
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let (mut client, server) = tokio::io::duplex(512 * 1024);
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
        &bind_pdu(CommandId::BindTransceiver, 1, "p512"),
    )
    .await;
    assert_eq!(
        read_pdu(&mut client, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // Send 512 submit_sm PDUs in a single coalesced burst
    let mut codec = SmppCodec::default();
    let mut burst = BytesMut::with_capacity(512 * 64);
    for seq in 1000u32..1512u32 {
        let pdu = Pdu::submit_sm(
            seq,
            SubmitSm {
                short_message: Bytes::from(format!("s{seq}")),
                ..Default::default()
            },
        );
        codec.encode(&pdu, &mut burst).unwrap();
    }
    client.write_all(&burst).await.unwrap();
    client.flush().await.unwrap();

    let mut seen: HashMap<u32, String> = HashMap::with_capacity(512);
    let mut out_of_order = 0usize;
    let mut prev_seq = 0u32;
    for _ in 0..512 {
        let resp = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(resp.command_id(), CommandId::SubmitSmResp);
        assert_eq!(resp.command_status(), CommandStatus::EsmeRok);
        let seq = resp.sequence_number();
        if seq < prev_seq {
            out_of_order += 1;
        }
        prev_seq = seq;
        let PduBody::SubmitSmResp(body) = resp.body else {
            panic!("expected SubmitSmResp body");
        };
        assert_eq!(body.message_id.as_str(), format!("mid-s{seq}"));
        assert!(seen.insert(seq, body.message_id.to_string()).is_none());
    }
    assert_eq!(seen.len(), 512);
    assert!(out_of_order > 0, "expected out-of-order completions");
    assert_eq!(stats.submit_sm_count.load(Ordering::Relaxed), 512);

    drop(client);
    srv.await.unwrap();
}

#[tokio::test]
async fn inbound_pipeline_overflow_returns_rmsgqful_and_fatal_reject_disconnects() {
    let gate = Arc::new(Notify::new());
    let cfg = Arc::new(SmppServerConfig {
        max_inbound_pipeline: 2,
        ..Default::default()
    });
    let handler = Arc::new(PipelineHandler {
        randomized_delays: false,
        hold_submits: Some(gate.clone()),
        fatal_reject: AtomicBool::new(false),
    });
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let (mut client, server) = tokio::io::duplex(16 * 1024);
    let srv = tokio::spawn(serve_connection(
        server,
        test_peer(),
        cfg,
        handler.clone(),
        registry,
        stats.clone(),
        cancel,
        None,
    ));

    let mut rbuf = BytesMut::new();
    write_pdu(&mut client, &bind_pdu(CommandId::BindTransceiver, 1, "ovf")).await;
    assert_eq!(
        read_pdu(&mut client, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // Fill the 2-slot pipeline, then overflow with submit_sm (#3) and data_sm (#4)
    let mut codec = SmppCodec::default();
    let mut wire = BytesMut::new();
    codec
        .encode(&Pdu::submit_sm(10, SubmitSm::default()), &mut wire)
        .unwrap();
    codec
        .encode(&Pdu::submit_sm(11, SubmitSm::default()), &mut wire)
        .unwrap();
    codec
        .encode(&Pdu::submit_sm(12, SubmitSm::default()), &mut wire)
        .unwrap();
    codec
        .encode(&Pdu::data_sm(13, DataSm::default()), &mut wire)
        .unwrap();
    client.write_all(&wire).await.unwrap();
    client.flush().await.unwrap();

    // Immediately get RMSGQFUL for seq 12 and 13
    let r12 = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(r12.sequence_number(), 12);
    assert_eq!(r12.command_status(), CommandStatus::EsmeRmsgqful);

    let r13 = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(r13.sequence_number(), 13);
    assert_eq!(r13.command_id(), CommandId::DataSmResp);
    assert_eq!(r13.command_status(), CommandStatus::EsmeRmsgqful);

    // Release held submits -> seq 10 & 11 succeed
    gate.notify_waiters();
    let mut ok_seqs = Vec::new();
    for _ in 0..2 {
        let r = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(r.command_status(), CommandStatus::EsmeRok);
        ok_seqs.push(r.sequence_number());
    }
    ok_seqs.sort();
    assert_eq!(ok_seqs, vec![10, 11]);

    // Fatal disconnect rejection closes session cleanly
    handler.fatal_reject.store(true, Ordering::Release);
    write_pdu(&mut client, &Pdu::submit_sm(14, SubmitSm::default())).await;
    let r14 = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(r14.sequence_number(), 14);
    assert_eq!(r14.command_status(), CommandStatus::EsmeRsyserr);
    assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
    srv.await.unwrap();
}

#[tokio::test]
async fn deliver_sm_stall_timeout_fails_over_to_healthy_sibling_and_window_full() {
    let cfg = Arc::new(SmppServerConfig {
        max_deliver_window: 16,
        ..Default::default()
    });
    let handler = Arc::new(PipelineHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    // No bound receiver yet -> NoBoundReceiver
    let no_rx = registry
        .deliver_to_user("dlr_user", DeliverSm::default(), Duration::from_millis(50))
        .await;
    assert!(matches!(no_rx, Err(DeliverError::NoBoundReceiver(_))));

    // Bind 2 receivers: rx_stalled and rx_healthy
    let (mut c_stalled, s_stalled) = tokio::io::duplex(16 * 1024);
    let (mut c_healthy, s_healthy) = tokio::io::duplex(16 * 1024);

    let srv1 = tokio::spawn(serve_connection(
        s_stalled,
        test_peer(),
        cfg.clone(),
        handler.clone(),
        registry.clone(),
        stats.clone(),
        cancel.clone(),
        None,
    ));
    let srv2 = tokio::spawn(serve_connection(
        s_healthy,
        test_peer(),
        cfg,
        handler,
        registry.clone(),
        stats.clone(),
        cancel.clone(),
        None,
    ));

    let mut b1 = BytesMut::new();
    let mut b2 = BytesMut::new();
    write_pdu(
        &mut c_stalled,
        &bind_pdu(CommandId::BindReceiver, 1, "dlr_user"),
    )
    .await;
    assert_eq!(
        read_pdu(&mut c_stalled, &mut b1)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );
    write_pdu(
        &mut c_healthy,
        &bind_pdu(CommandId::BindTransceiver, 1, "dlr_user"),
    )
    .await;
    assert_eq!(
        read_pdu(&mut c_healthy, &mut b2)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // Trigger delivery: rr_cursor starts at 0 -> hits c_stalled first, which ignores it -> times out -> fails over to c_healthy!
    let deliver_fut = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.deliver_to_user(
                "dlr_user",
                DeliverSm {
                    short_message: Bytes::from_static(b"failover-dlr"),
                    ..Default::default()
                },
                Duration::from_millis(80),
            )
            .await
        })
    };

    let ignored = read_pdu(&mut c_stalled, &mut b1).await.unwrap();
    assert_eq!(ignored.command_id(), CommandId::DeliverSm);
    // Do NOT reply on c_stalled!

    let failover = read_pdu(&mut c_healthy, &mut b2).await.unwrap();
    assert_eq!(failover.command_id(), CommandId::DeliverSm);
    write_pdu(
        &mut c_healthy,
        &Pdu::deliver_sm_resp(CommandStatus::EsmeRok, failover.sequence_number(), ""),
    )
    .await;

    assert_eq!(deliver_fut.await.unwrap(), Ok(CommandStatus::EsmeRok));
    assert!(stats.deliver_sm_error_count.load(Ordering::Relaxed) >= 1);
    assert_eq!(stats.deliver_sm_count.load(Ordering::Relaxed), 1);

    drop(c_stalled);
    drop(c_healthy);
    srv1.await.unwrap();
    srv2.await.unwrap();
}

#[tokio::test]
async fn deliver_sm_window_full_and_session_closed_cleanup() {
    let cfg = Arc::new(SmppServerConfig {
        max_deliver_window: 16,
        ..Default::default()
    });
    let handler = Arc::new(PipelineHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(serve_connection(
        server,
        test_peer(),
        cfg,
        handler,
        registry.clone(),
        stats,
        cancel,
        None,
    ));

    let mut rbuf = BytesMut::new();
    write_pdu(&mut client, &bind_pdu(CommandId::BindReceiver, 1, "wf")).await;
    assert_eq!(
        read_pdu(&mut client, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // Fill all 16 outbound window slots without acking
    let mut pending = Vec::new();
    for _ in 0..16 {
        let reg = registry.clone();
        pending.push(tokio::spawn(async move {
            reg.deliver_to_user("wf", DeliverSm::default(), Duration::from_secs(5))
                .await
        }));
    }
    for _ in 0..16 {
        let p = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(p.command_id(), CommandId::DeliverSm);
    }

    // 17th delivery must fail with DeliverError::WindowFull
    let overflow = registry
        .deliver_to_user("wf", DeliverSm::default(), Duration::from_secs(1))
        .await;
    assert_eq!(overflow, Err(DeliverError::WindowFull));

    // Abruptly drop client -> all 16 in-flight deliveries fail with DeliverError::SessionClosed
    drop(client);
    srv.await.unwrap();
    for h in pending {
        assert_eq!(h.await.unwrap(), Err(DeliverError::SessionClosed));
    }
}

#[tokio::test]
async fn deliver_sm_rmsgqful_and_generic_nack_seq_gt_0_are_retryable_while_seq_0_terminates() {
    let cfg = Arc::new(SmppServerConfig::default());
    let handler = Arc::new(PipelineHandler::default());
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
        cancel,
        None,
    ));

    let mut rbuf = BytesMut::new();
    write_pdu(
        &mut client,
        &bind_pdu(CommandId::BindTransceiver, 1, "esme"),
    )
    .await;
    assert_eq!(
        read_pdu(&mut client, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // 1. ESME returns ESME_RMSGQFUL on deliver_sm -> surfaced to caller, session stays alive
    let d1 = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.deliver_to_user("esme", DeliverSm::default(), Duration::from_secs(2))
                .await
        })
    };
    let p1 = read_pdu(&mut client, &mut rbuf).await.unwrap();
    write_pdu(
        &mut client,
        &Pdu::deliver_sm_resp(CommandStatus::EsmeRmsgqful, p1.sequence_number(), ""),
    )
    .await;
    assert_eq!(d1.await.unwrap(), Ok(CommandStatus::EsmeRmsgqful));

    // 2. ESME returns generic_nack(seq) on deliver_sm -> surfaced to caller, session stays alive
    let d2 = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.deliver_to_user("esme", DeliverSm::default(), Duration::from_secs(2))
                .await
        })
    };
    let p2 = read_pdu(&mut client, &mut rbuf).await.unwrap();
    write_pdu(
        &mut client,
        &Pdu::generic_nack(CommandStatus::EsmeRinvcmdid, p2.sequence_number()),
    )
    .await;
    assert_eq!(d2.await.unwrap(), Ok(CommandStatus::EsmeRinvcmdid));

    // Verify session is STILL alive after both retryable errors
    write_pdu(&mut client, &Pdu::enquire_link(50)).await;
    let elr = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(elr.command_id(), CommandId::EnquireLinkResp);
    assert_eq!(elr.command_status(), CommandStatus::EsmeRok);

    // 3. ESME sends generic_nack(seq=0) -> session treated as corrupt and terminated cleanly
    write_pdu(
        &mut client,
        &Pdu::generic_nack(CommandStatus::EsmeRsyserr, 0),
    )
    .await;
    assert!(read_pdu(&mut client, &mut rbuf).await.is_none());
    srv.await.unwrap();

    assert_eq!(stats.bound_trx_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.connected_count.load(Ordering::Relaxed), 0);
}
