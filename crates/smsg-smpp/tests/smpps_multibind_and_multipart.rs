use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use parking_lot::Mutex;
use smsg_core::BindMode;
use smsg_smpp::{
    BindAuthResult, BindRequest, CommandId, CommandStatus, DataSm, DeliverSm, Pdu, PduBody,
    SessionInfo, SmppCodec, SmppServerConfig, SmppServerHandler, SmppServerRegistry,
    SmppServerStats, SubmitSm, SubmitSmOutcome, Tlv, find_tlv, serve_connection, tlv_tag,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct CaptureHandler {
    captured_submits: Mutex<Vec<SubmitSm>>,
    captured_data: Mutex<Vec<DataSm>>,
}

impl SmppServerHandler for CaptureHandler {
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
        let idx = {
            let mut g = self.captured_submits.lock();
            g.push(pdu);
            g.len()
        };
        SubmitSmOutcome::Accepted {
            message_id: CompactString::from(format!("sm-{idx}")),
            tlvs: Vec::new(),
        }
    }

    async fn on_data_sm(&self, _session: &SessionInfo, pdu: DataSm) -> SubmitSmOutcome {
        let idx = {
            let mut g = self.captured_data.lock();
            g.push(pdu);
            g.len()
        };
        SubmitSmOutcome::Accepted {
            message_id: CompactString::from(format!("ds-{idx}")),
            tlvs: vec![Tlv::u8(tlv_tag::DELIVERY_FAILURE_REASON, 0)],
        }
    }
}

fn test_peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43000)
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
async fn multibind_2tx_2rx_2trx_distributes_1000_deliveries_evenly_across_rx_trx_only_and_survives_midburst_drop()
 {
    let cfg = Arc::new(SmppServerConfig::default());
    let handler = Arc::new(CaptureHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let modes = [
        CommandId::BindTransmitter,
        CommandId::BindTransmitter,
        CommandId::BindReceiver,
        CommandId::BindReceiver,
        CommandId::BindTransceiver,
        CommandId::BindTransceiver,
    ];

    let counts: Vec<Arc<AtomicUsize>> = (0..6).map(|_| Arc::new(AtomicUsize::new(0))).collect();
    let mut srv_tasks = Vec::new();
    let mut responder_tasks = Vec::new();
    let mut rx_drop_handles: Vec<tokio::sync::oneshot::Sender<()>> = Vec::new();

    for (idx, cmd) in modes.into_iter().enumerate() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        srv_tasks.push(tokio::spawn(serve_connection(
            server,
            test_peer(),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        )));

        let mut rbuf = BytesMut::new();
        write_pdu(&mut client, &bind_pdu(cmd, 1, "multi_sys")).await;
        let br = read_pdu(&mut client, &mut rbuf).await.unwrap();
        assert_eq!(br.command_status(), CommandStatus::EsmeRok);

        let counter = counts[idx].clone();
        let (drop_tx, mut drop_rx) = tokio::sync::oneshot::channel::<()>();
        if idx == 2 || idx == 3 {
            // Save kill triggers for the 2 RX sessions
            rx_drop_handles.push(drop_tx);
        } else {
            // Keep drop_tx alive inside task via forget-like move? No, just keep in vec.
            std::mem::forget(drop_tx);
        }

        responder_tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut drop_rx => {
                        // Abrupt drop (simulating TCP RST)
                        drop(client);
                        break;
                    }
                    pdu = read_pdu(&mut client, &mut rbuf) => {
                        let Some(pdu) = pdu else { break; };
                        if pdu.command_id() == CommandId::DeliverSm {
                            counter.fetch_add(1, Ordering::Relaxed);
                            write_pdu(
                                &mut client,
                                &Pdu::deliver_sm_resp(CommandStatus::EsmeRok, pdu.sequence_number(), ""),
                            )
                            .await;
                        } else if pdu.command_id() == CommandId::Unbind {
                            write_pdu(
                                &mut client,
                                &Pdu::unbind_resp(CommandStatus::EsmeRok, pdu.sequence_number()),
                            )
                            .await;
                            break;
                        }
                    }
                }
            }
        }));
    }

    assert_eq!(registry.active_bind_count("multi_sys"), 6);
    assert_eq!(stats.bound_tx_count.load(Ordering::Relaxed), 2);
    assert_eq!(stats.bound_rx_count.load(Ordering::Relaxed), 2);
    assert_eq!(stats.bound_trx_count.load(Ordering::Relaxed), 2);

    // Phase 1: 1,000 deliver_sm calls -> MUST distribute evenly across ONLY the 4 RX+TRX sessions (250 each, 0 to TX!)
    for i in 0..1000u32 {
        let st = registry
            .deliver_to_user(
                "multi_sys",
                DeliverSm {
                    short_message: Bytes::from(format!("m-{i}")),
                    ..Default::default()
                },
                Duration::from_secs(2),
            )
            .await
            .expect("deliver must succeed");
        assert_eq!(st, CommandStatus::EsmeRok);
    }

    assert_eq!(counts[0].load(Ordering::Relaxed), 0, "TX-0 must get 0");
    assert_eq!(counts[1].load(Ordering::Relaxed), 0, "TX-1 must get 0");
    assert_eq!(counts[2].load(Ordering::Relaxed), 250, "RX-0 must get 250");
    assert_eq!(counts[3].load(Ordering::Relaxed), 250, "RX-1 must get 250");
    assert_eq!(counts[4].load(Ordering::Relaxed), 250, "TRX-0 must get 250");
    assert_eq!(counts[5].load(Ordering::Relaxed), 250, "TRX-1 must get 250");

    // Phase 2: Mid-burst abrupt drop of both RX sessions -> zero lost deliveries, remaining 2 TRX pick up all traffic!
    let mut deliver_futs = Vec::new();
    for i in 0..100u32 {
        if i == 20 {
            for kill in rx_drop_handles.drain(..) {
                let _ = kill.send(());
            }
        }
        let reg = registry.clone();
        deliver_futs.push(tokio::spawn(async move {
            reg.deliver_to_user(
                "multi_sys",
                DeliverSm {
                    short_message: Bytes::from(format!("burst-{i}")),
                    ..Default::default()
                },
                Duration::from_secs(2),
            )
            .await
        }));
    }

    for f in deliver_futs {
        let res = f.await.unwrap();
        assert_eq!(res, Ok(CommandStatus::EsmeRok), "zero lost deliveries");
    }

    // TX sessions still 0; TRX sessions picked up the surviving traffic
    assert_eq!(counts[0].load(Ordering::Relaxed), 0);
    assert_eq!(counts[1].load(Ordering::Relaxed), 0);
    assert!(counts[4].load(Ordering::Relaxed) > 250);
    assert!(counts[5].load(Ordering::Relaxed) > 250);

    cancel.cancel();
    for t in responder_tasks {
        let _ = t.await;
    }
    for s in srv_tasks {
        s.await.unwrap();
    }
    assert_eq!(stats.bound_connections_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn multipart_sar_udh8_udh16_message_payload_vendor_tlvs_and_data_sm_preserved() {
    let cfg = Arc::new(SmppServerConfig::default());
    let handler = Arc::new(CaptureHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(serve_connection(
        server,
        test_peer(),
        cfg,
        handler.clone(),
        registry.clone(),
        stats.clone(),
        cancel,
        None,
    ));

    let mut rbuf = BytesMut::new();
    write_pdu(&mut client, &bind_pdu(CommandId::BindTransceiver, 1, "mp")).await;
    assert_eq!(
        read_pdu(&mut client, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // 1. SAR TLVs multipart + custom vendor TLVs (0x1400..0x3FFF)
    let sar_sm = SubmitSm {
        short_message: Bytes::from_static(b"part-1-sar"),
        tlvs: vec![
            Tlv::u16(tlv_tag::SAR_MSG_REF_NUM, 0x1234),
            Tlv::u8(tlv_tag::SAR_TOTAL_SEGMENTS, 3),
            Tlv::u8(tlv_tag::SAR_SEGMENT_SEQNUM, 1),
            Tlv::new(0x1400, Bytes::from_static(b"vendor-low")),
            Tlv::new(0x3FFF, Bytes::from_static(b"vendor-high")),
        ],
        ..Default::default()
    };
    write_pdu(&mut client, &Pdu::submit_sm(10, sar_sm)).await;
    assert_eq!(
        read_pdu(&mut client, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // 2. 8-bit UDH multipart (05 00 03 ref total seq)
    let mut udh8 = vec![0x05, 0x00, 0x03, 0xAB, 0x02, 0x01];
    udh8.extend_from_slice(b"part-1-udh8");
    let udh8_sm = SubmitSm {
        esm_class: 0x40,
        short_message: Bytes::from(udh8.clone()),
        ..Default::default()
    };
    write_pdu(&mut client, &Pdu::submit_sm(11, udh8_sm)).await;
    assert_eq!(
        read_pdu(&mut client, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // 3. 16-bit UDH multipart (06 08 04 ref_hi ref_lo total seq)
    let mut udh16 = vec![0x06, 0x08, 0x04, 0xBE, 0xEF, 0x02, 0x02];
    udh16.extend_from_slice(b"part-2-udh16");
    let udh16_sm = SubmitSm {
        esm_class: 0x40,
        short_message: Bytes::from(udh16.clone()),
        ..Default::default()
    };
    write_pdu(&mut client, &Pdu::submit_sm(12, udh16_sm)).await;
    assert_eq!(
        read_pdu(&mut client, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // 4. message_payload TLV (0x0424) with empty short_message (>255 bytes)
    let long_payload = Bytes::from(vec![b'X'; 400]);
    let mp_sm = SubmitSm {
        short_message: Bytes::new(),
        tlvs: vec![
            Tlv::new(tlv_tag::MESSAGE_PAYLOAD, long_payload.clone()),
            Tlv::new(0x2222, Bytes::from_static(b"custom-mid")),
        ],
        ..Default::default()
    };
    write_pdu(&mut client, &Pdu::submit_sm(13, mp_sm)).await;
    assert_eq!(
        read_pdu(&mut client, &mut rbuf)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // 5. Inbound data_sm with message_payload + vendor TLV
    let ds = DataSm {
        source_addr: CompactString::new("12345"),
        destination_addr: CompactString::new("67890"),
        tlvs: vec![
            Tlv::new(
                tlv_tag::MESSAGE_PAYLOAD,
                Bytes::from_static(b"data-sm-body"),
            ),
            Tlv::new(0x1555, Bytes::from_static(b"vendor-data")),
        ],
        ..Default::default()
    };
    write_pdu(&mut client, &Pdu::data_sm(14, ds)).await;
    let ds_resp = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(ds_resp.command_id(), CommandId::DataSmResp);
    assert_eq!(ds_resp.command_status(), CommandStatus::EsmeRok);
    let PduBody::DataSmResp(ds_body) = ds_resp.body else {
        panic!("expected DataSmResp");
    };
    assert_eq!(ds_body.message_id.as_str(), "ds-1");
    assert_eq!(
        find_tlv(&ds_body.tlvs, tlv_tag::DELIVERY_FAILURE_REASON).and_then(|t| t.as_u8()),
        Some(0)
    );

    // 6. Outbound deliver_sm carrying message_payload + vendor TLV
    let deliver_task = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.deliver_to_user(
                "mp",
                DeliverSm {
                    esm_class: 0x04,
                    short_message: Bytes::new(),
                    tlvs: vec![
                        Tlv::new(tlv_tag::MESSAGE_PAYLOAD, Bytes::from_static(b"dlr-payload")),
                        Tlv::new(0x1600, Bytes::from_static(b"vendor-dlr")),
                    ],
                    ..Default::default()
                },
                Duration::from_secs(2),
            )
            .await
        })
    };
    let dlr = read_pdu(&mut client, &mut rbuf).await.unwrap();
    assert_eq!(dlr.command_id(), CommandId::DeliverSm);
    let PduBody::DeliverSm(ref dlr_body) = dlr.body else {
        panic!("expected DeliverSm");
    };
    assert_eq!(
        find_tlv(&dlr_body.tlvs, tlv_tag::MESSAGE_PAYLOAD).map(|t| t.value.as_ref()),
        Some(b"dlr-payload".as_slice())
    );
    assert_eq!(
        find_tlv(&dlr_body.tlvs, 0x1600).map(|t| t.value.as_ref()),
        Some(b"vendor-dlr".as_slice())
    );
    write_pdu(
        &mut client,
        &Pdu::deliver_sm_resp(CommandStatus::EsmeRok, dlr.sequence_number(), ""),
    )
    .await;
    assert_eq!(deliver_task.await.unwrap(), Ok(CommandStatus::EsmeRok));

    // Verify all 4 captured SubmitSm and 1 captured DataSm preserved exact bytes & TLVs
    {
        let subs = handler.captured_submits.lock();
        assert_eq!(subs.len(), 4);
        assert_eq!(
            find_tlv(&subs[0].tlvs, tlv_tag::SAR_MSG_REF_NUM).and_then(|t| t.as_u16()),
            Some(0x1234)
        );
        assert_eq!(
            find_tlv(&subs[0].tlvs, tlv_tag::SAR_TOTAL_SEGMENTS).and_then(|t| t.as_u8()),
            Some(3)
        );
        assert_eq!(
            find_tlv(&subs[0].tlvs, tlv_tag::SAR_SEGMENT_SEQNUM).and_then(|t| t.as_u8()),
            Some(1)
        );
        assert_eq!(
            find_tlv(&subs[0].tlvs, 0x1400).map(|t| t.value.as_ref()),
            Some(b"vendor-low".as_slice())
        );
        assert_eq!(
            find_tlv(&subs[0].tlvs, 0x3FFF).map(|t| t.value.as_ref()),
            Some(b"vendor-high".as_slice())
        );

        assert_eq!(subs[1].esm_class, 0x40);
        assert_eq!(subs[1].short_message.as_ref(), udh8.as_slice());

        assert_eq!(subs[2].esm_class, 0x40);
        assert_eq!(subs[2].short_message.as_ref(), udh16.as_slice());

        assert!(subs[3].short_message.is_empty());
        assert_eq!(
            find_tlv(&subs[3].tlvs, tlv_tag::MESSAGE_PAYLOAD).map(|t| t.value.clone()),
            Some(long_payload)
        );
        assert_eq!(
            find_tlv(&subs[3].tlvs, 0x2222).map(|t| t.value.as_ref()),
            Some(b"custom-mid".as_slice())
        );

        let datas = handler.captured_data.lock();
        assert_eq!(datas.len(), 1);
        assert_eq!(
            find_tlv(&datas[0].tlvs, tlv_tag::MESSAGE_PAYLOAD).map(|t| t.value.as_ref()),
            Some(b"data-sm-body".as_slice())
        );
        assert_eq!(
            find_tlv(&datas[0].tlvs, 0x1555).map(|t| t.value.as_ref()),
            Some(b"vendor-data".as_slice())
        );
    }

    assert_eq!(stats.data_sm_request_count.load(Ordering::Relaxed), 1);
    assert_eq!(stats.data_sm_count.load(Ordering::Relaxed), 1);

    drop(client);
    srv.await.unwrap();
}

#[tokio::test]
async fn deliver_to_user_fails_over_from_stalled_rx_to_healthy_sibling() {
    let cfg = Arc::new(SmppServerConfig {
        write_timeout: Duration::from_millis(200),
        response_timeout: Duration::from_millis(250),
        ..Default::default()
    });
    let handler = Arc::new(CaptureHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    // RX-1: tiny 64-byte duplex buffer whose client stops reading right after bind.
    let (mut stalled_client, stalled_srv) = tokio::io::duplex(64);
    let srv_stalled = tokio::spawn(serve_connection(
        stalled_srv,
        test_peer(),
        cfg.clone(),
        handler.clone(),
        registry.clone(),
        stats.clone(),
        cancel.clone(),
        None,
    ));
    let mut rbuf1 = BytesMut::new();
    write_pdu(
        &mut stalled_client,
        &bind_pdu(CommandId::BindReceiver, 1, "failover_sys"),
    )
    .await;
    assert_eq!(
        read_pdu(&mut stalled_client, &mut rbuf1)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    // RX-2: healthy sibling receiver that ACKs every deliver_sm.
    let (mut healthy_client, healthy_srv) = tokio::io::duplex(16 * 1024);
    let srv_healthy = tokio::spawn(serve_connection(
        healthy_srv,
        test_peer(),
        cfg.clone(),
        handler.clone(),
        registry.clone(),
        stats.clone(),
        cancel.clone(),
        None,
    ));
    let mut rbuf2 = BytesMut::new();
    write_pdu(
        &mut healthy_client,
        &bind_pdu(CommandId::BindReceiver, 2, "failover_sys"),
    )
    .await;
    assert_eq!(
        read_pdu(&mut healthy_client, &mut rbuf2)
            .await
            .unwrap()
            .command_status(),
        CommandStatus::EsmeRok
    );

    let healthy_count = Arc::new(AtomicUsize::new(0));
    let healthy_count_bg = healthy_count.clone();
    let responder = tokio::spawn(async move {
        let mut buf = BytesMut::new();
        while let Some(pdu) = read_pdu(&mut healthy_client, &mut buf).await {
            match pdu.command_id() {
                CommandId::DeliverSm => {
                    healthy_count_bg.fetch_add(1, Ordering::Relaxed);
                    write_pdu(
                        &mut healthy_client,
                        &Pdu::deliver_sm_resp(CommandStatus::EsmeRok, pdu.sequence_number(), ""),
                    )
                    .await;
                }
                CommandId::Unbind => {
                    write_pdu(
                        &mut healthy_client,
                        &Pdu::unbind_resp(CommandStatus::EsmeRok, pdu.sequence_number()),
                    )
                    .await;
                    break;
                }
                _ => {}
            }
        }
    });

    // Deliver 4 messages with payloads > 64 bytes: any message routed first to stalled RX-1
    // MUST fail over cleanly to healthy RX-2 without deadlocking.
    for i in 0..4u32 {
        let st = tokio::time::timeout(
            Duration::from_secs(2),
            registry.deliver_to_user(
                "failover_sys",
                DeliverSm {
                    short_message: Bytes::from(vec![b'A' + (i as u8); 128]),
                    ..Default::default()
                },
                Duration::from_millis(400),
            ),
        )
        .await
        .expect("deliver_to_user deadlocked instead of failing over")
        .expect("deliver_to_user must succeed on healthy sibling");
        assert_eq!(st, CommandStatus::EsmeRok);
    }
    assert_eq!(healthy_count.load(Ordering::Relaxed), 4);

    cancel.cancel();
    drop(stalled_client);
    let _ = responder.await;
    srv_stalled.await.unwrap();
    srv_healthy.await.unwrap();
}
