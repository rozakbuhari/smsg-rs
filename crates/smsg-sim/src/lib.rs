//! High-speed SMSC simulator, pipelined ESME SMPP load generator, HTTP load
//! generator, and webhook sink for end-to-end testing and benchmarking of `smsg`.

pub mod esme;
pub mod grpc_load;
pub mod http_load;
pub mod smsc;
pub mod web;
pub mod webhook_sink;

pub use esme::{
    EsmeBindMode, EsmeLoadConfig, EsmeLoadError, EsmeLoadReport, EsmeStreamEvent, EsmeTickSnapshot,
    MessageEncodingInfo, inspect_message_encoding, run_esme_load, run_esme_load_with_observer,
};
pub use grpc_load::{GrpcLoadConfig, GrpcLoadError, GrpcLoadReport, run_grpc_load};
pub use http_load::{HttpLoadConfig, HttpLoadError, HttpLoadReport, run_http_load};
pub use smsc::{
    DlrIdMode, SmscSimConfig, SmscSimError, SmscSimulator, SmscStats, SmscStatsSnapshot,
};
pub use web::{LoadTestWebConfig, LoadTestWebServer, StartLoadTestRequest};
pub use webhook_sink::{SinkStats, WebhookSink};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::Duration;

    use axum::http::StatusCode;
    use bytes::{Bytes, BytesMut};
    use compact_str::CompactString;
    use smallvec::smallvec;
    use smsg_smpp::{
        BindRequest, CommandId, CommandStatus, Pdu, PduBody, PduHeader, SmppCodec, SubmitSm, Tlv,
        tlv_tag,
    };
    use smsg_sms::parse_dlr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_util::codec::{Decoder, Encoder};

    #[tokio::test]
    async fn smsc_esme_loopback_roundtrip_with_dlrs() {
        let smsc = SmscSimulator::start(SmscSimConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            dlr_enabled: true,
            ..Default::default()
        })
        .await
        .expect("start smsc");

        let report = run_esme_load(EsmeLoadConfig {
            target: smsc.local_addr(),
            system_id: "loadgen".to_owned(),
            password: "secret".to_owned(),
            binds: 2,
            window: 64,
            rate: 0,
            duration: Duration::from_millis(200),
            request_dlr: true,
            source_addr: "TEST".to_owned(),
            dest_addr: "62811111111".to_owned(),
            message: "ping".to_owned(),
            ..Default::default()
        })
        .await
        .expect("run esme load");

        let sim_stats = smsc.stats().snapshot();
        assert_eq!(sim_stats.binds, 2);
        assert!(
            report.total_sent > 100,
            "expected high loopback throughput, got {}",
            report.total_sent
        );
        assert_eq!(report.total_ok, report.total_sent);
        assert_eq!(report.total_err, 0);
        assert!(report.dlrs_received > 0, "expected DLRs to be received");
        assert!(report.throughput_mps > 0.0);
        assert!(report.p99_ms >= report.p95_ms);
        assert!(report.p95_ms >= report.p50_ms);
        assert_eq!(sim_stats.submits_ok, report.total_ok);
        assert!(sim_stats.dlrs_sent >= report.dlrs_received);

        smsc.shutdown();
    }

    #[tokio::test]
    async fn smsc_dlr_before_resp_and_id_modes_and_mo_injection() {
        let smsc = SmscSimulator::start(SmscSimConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            dlr_enabled: true,
            dlr_before_resp_prob: 1.0,
            dlr_id_mode: DlrIdMode::RespHexDlrDec,
            ..Default::default()
        })
        .await
        .expect("start smsc");

        let mut stream = TcpStream::connect(smsc.local_addr())
            .await
            .expect("connect");
        let mut codec = SmppCodec::default();
        let mut out = BytesMut::new();
        let mut inp = BytesMut::with_capacity(4096);

        // Bind transceiver
        codec
            .encode(
                &Pdu {
                    header: PduHeader::new(CommandId::BindTransceiver, CommandStatus::EsmeRok, 1),
                    body: PduBody::BindRequest(BindRequest {
                        system_id: CompactString::const_new("esme"),
                        ..Default::default()
                    }),
                },
                &mut out,
            )
            .unwrap();
        stream.write_all(&out).await.unwrap();
        out.clear();

        let bind_resp = read_next_pdu(&mut stream, &mut codec, &mut inp).await;
        assert_eq!(bind_resp.header.command_id, CommandId::BindTransceiverResp);

        // Submit SM requesting DLR
        codec
            .encode(
                &Pdu {
                    header: PduHeader::new(CommandId::SubmitSm, CommandStatus::EsmeRok, 2),
                    body: PduBody::SubmitSm(Box::new(SubmitSm {
                        source_addr: CompactString::const_new("SENDER"),
                        destination_addr: CompactString::const_new("628999"),
                        registered_delivery: 1,
                        short_message: Bytes::from_static(b"hello"),
                        ..Default::default()
                    })),
                },
                &mut out,
            )
            .unwrap();
        stream.write_all(&out).await.unwrap();
        out.clear();

        // With dlr_before_resp_prob = 1.0, DeliverSm MUST arrive before SubmitSmResp!
        let first = read_next_pdu(&mut stream, &mut codec, &mut inp).await;
        let second = read_next_pdu(&mut stream, &mut codec, &mut inp).await;
        assert_eq!(first.header.command_id, CommandId::DeliverSm);
        assert_eq!(second.header.command_id, CommandId::SubmitSmResp);

        let PduBody::DeliverSm(deliver) = first.body else {
            panic!("expected DeliverSm");
        };
        let PduBody::SubmitSmResp(resp) = second.body else {
            panic!("expected SubmitSmResp");
        };
        let parsed = parse_dlr(&deliver.short_message, None, None, None).expect("parse DLR");
        let resp_num = u64::from_str_radix(&resp.message_id, 16).expect("resp hex");
        let dlr_num: u64 = parsed.id.parse().expect("dlr dec");
        assert_eq!(resp_num, dlr_num);

        // Inject out-of-order 2-part MO (part 2 before part 1)
        let sent = smsc
            .send_mo(
                "628999",
                "1234",
                vec![
                    (
                        Bytes::from_static(b"world"),
                        0x00,
                        smallvec![
                            Tlv::u16(tlv_tag::SAR_MSG_REF_NUM, 7),
                            Tlv::u8(tlv_tag::SAR_TOTAL_SEGMENTS, 2),
                            Tlv::u8(tlv_tag::SAR_SEGMENT_SEQNUM, 2),
                        ],
                    ),
                    (
                        Bytes::from_static(b"hello "),
                        0x00,
                        smallvec![
                            Tlv::u16(tlv_tag::SAR_MSG_REF_NUM, 7),
                            Tlv::u8(tlv_tag::SAR_TOTAL_SEGMENTS, 2),
                            Tlv::u8(tlv_tag::SAR_SEGMENT_SEQNUM, 1),
                        ],
                    ),
                ],
            )
            .await
            .expect("send_mo");
        assert_eq!(sent, 2);

        let mo1 = read_next_pdu(&mut stream, &mut codec, &mut inp).await;
        let mo2 = read_next_pdu(&mut stream, &mut codec, &mut inp).await;
        let PduBody::DeliverSm(m1) = mo1.body else {
            panic!("expected DeliverSm");
        };
        let PduBody::DeliverSm(m2) = mo2.body else {
            panic!("expected DeliverSm");
        };
        assert_eq!(m1.short_message.as_ref(), b"world");
        assert_eq!(m2.short_message.as_ref(), b"hello ");
        assert_eq!(smsc.stats().snapshot().mos_sent, 2);

        smsc.shutdown();
    }

    #[tokio::test]
    async fn webhook_sink_tracks_duplicates_mo_and_custom_status() {
        let sink = WebhookSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("start webhook sink");
        let base = sink.base_url();
        let client = reqwest::Client::new();

        // First DLR via GET /dlr
        let r1 = client
            .get(format!("{base}/dlr?id=msg-1&message_status=DELIVRD"))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(r1.text().await.unwrap(), "ACK/Jasmin");

        // Duplicate DLR via POST /callback
        let r2 = client
            .post(format!("{base}/callback"))
            .body("id=msg-1&message_status=DELIVRD")
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(r2.text().await.unwrap(), "ACK/Jasmin");

        // Second distinct DLR via POST /dlr JSON
        let r3 = client
            .post(format!("{base}/dlr"))
            .json(&serde_json::json!({ "id": "msg-2", "stat": "UNDELIV" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);

        // MO via POST /mo
        let r4 = client
            .post(format!("{base}/mo"))
            .body("from=628111&to=1234&content=HI")
            .send()
            .await
            .unwrap();
        assert_eq!(r4.status(), StatusCode::OK);

        let stats = sink.stats();
        assert_eq!(stats.total_dlr, 3);
        assert_eq!(stats.unique_dlr_keys, 2);
        assert_eq!(stats.duplicate_dlr, 1);
        assert_eq!(stats.total_mo, 1);
        assert_eq!(stats.mo_payloads, vec!["from=628111&to=1234&content=HI"]);

        // Switch to 503 for retry testing
        sink.set_response_status(StatusCode::SERVICE_UNAVAILABLE);
        let r5 = client
            .get(format!("{base}/dlr?id=msg-3&message_status=DELIVRD"))
            .send()
            .await
            .unwrap();
        assert_eq!(r5.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Reset back to 200 and run a short HTTP load test against /callback
        sink.set_response_status(StatusCode::OK);
        let http_report = run_http_load(HttpLoadConfig {
            url: format!("{base}/callback?id=bench&stat=DELIVRD"),
            concurrency: 4,
            duration: Duration::from_millis(500),
        })
        .await
        .expect("run http load");
        assert!(
            http_report.total_ok >= 10,
            "expected >= 10 ok requests, got {}",
            http_report.total_ok
        );
        assert_eq!(http_report.total_err, 0);
        assert!(http_report.rps > 0.0);

        sink.shutdown();
    }

    #[tokio::test]
    async fn smsc_enforces_max_submits_and_error_injection() {
        let smsc = SmscSimulator::start(SmscSimConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            dlr_enabled: false,
            max_submits: Some(10),
            ..Default::default()
        })
        .await
        .expect("start smsc");

        let report = run_esme_load(EsmeLoadConfig {
            target: smsc.local_addr(),
            binds: 1,
            window: 16,
            rate: 0,
            duration: Duration::from_millis(80),
            request_dlr: false,
            ..Default::default()
        })
        .await
        .expect("run esme load");

        assert_eq!(report.total_ok, 10);
        assert!(
            report.total_err > 0,
            "expected throttled errors past max_submits"
        );
        assert_eq!(smsc.stats().snapshot().submits_ok, 10);

        smsc.shutdown();
    }

    #[tokio::test]
    async fn smsc_enforces_max_binds_and_releases_on_unbind() {
        let smsc = SmscSimulator::start(SmscSimConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_binds: Some(1),
            ..Default::default()
        })
        .await
        .expect("start smsc");

        let mut codec = SmppCodec::default();

        // 1. First bind succeeds.
        let mut s1 = TcpStream::connect(smsc.local_addr()).await.unwrap();
        let mut out1 = BytesMut::new();
        let mut inp1 = BytesMut::with_capacity(1024);
        codec
            .encode(
                &Pdu::bind_request(
                    CommandId::BindTransceiver,
                    1,
                    BindRequest {
                        system_id: CompactString::const_new("node1"),
                        ..Default::default()
                    },
                ),
                &mut out1,
            )
            .unwrap();
        s1.write_all(&out1).await.unwrap();
        out1.clear();
        let resp1 = read_next_pdu(&mut s1, &mut codec, &mut inp1).await;
        assert_eq!(resp1.header.command_id, CommandId::BindTransceiverResp);
        assert_eq!(resp1.header.command_status, CommandStatus::EsmeRok);

        // 2. Second concurrent bind is rejected with EsmeRalybnd and socket closed.
        let mut s2 = TcpStream::connect(smsc.local_addr()).await.unwrap();
        let mut out2 = BytesMut::new();
        let mut inp2 = BytesMut::with_capacity(1024);
        codec
            .encode(
                &Pdu::bind_request(
                    CommandId::BindTransceiver,
                    2,
                    BindRequest {
                        system_id: CompactString::const_new("node2"),
                        ..Default::default()
                    },
                ),
                &mut out2,
            )
            .unwrap();
        s2.write_all(&out2).await.unwrap();
        let resp2 = read_next_pdu(&mut s2, &mut codec, &mut inp2).await;
        assert_eq!(resp2.header.command_id, CommandId::BindTransceiverResp);
        assert_eq!(resp2.header.command_status, CommandStatus::EsmeRalybnd);
        assert_eq!(smsc.stats().snapshot().ralybnd_count, 1);

        // Server should close the rejected extra socket.
        let mut eof_buf = [0u8; 16];
        let n = s2.read(&mut eof_buf).await.unwrap();
        assert_eq!(n, 0, "expected rejected socket to be closed");

        // 3. First client unbinds cleanly.
        codec.encode(&Pdu::unbind(3), &mut out1).unwrap();
        s1.write_all(&out1).await.unwrap();
        let unbind_resp = read_next_pdu(&mut s1, &mut codec, &mut inp1).await;
        assert_eq!(unbind_resp.header.command_id, CommandId::UnbindResp);
        assert_eq!(unbind_resp.header.command_status, CommandStatus::EsmeRok);

        // 4. New bind now succeeds!
        let mut s3 = TcpStream::connect(smsc.local_addr()).await.unwrap();
        let mut out3 = BytesMut::new();
        let mut inp3 = BytesMut::with_capacity(1024);
        codec
            .encode(
                &Pdu::bind_request(
                    CommandId::BindTransceiver,
                    4,
                    BindRequest {
                        system_id: CompactString::const_new("node3"),
                        ..Default::default()
                    },
                ),
                &mut out3,
            )
            .unwrap();
        s3.write_all(&out3).await.unwrap();
        let resp3 = read_next_pdu(&mut s3, &mut codec, &mut inp3).await;
        assert_eq!(resp3.header.command_id, CommandId::BindTransceiverResp);
        assert_eq!(resp3.header.command_status, CommandStatus::EsmeRok);
        assert_eq!(smsc.stats().snapshot().ralybnd_count, 1);

        smsc.shutdown();
    }

    #[tokio::test]
    async fn smsc_rejects_pre_bind_and_rx_only_submit_sm_with_rinvbndsts() {
        let smsc = SmscSimulator::start(SmscSimConfig::default())
            .await
            .expect("start smsc");

        let mut codec = SmppCodec::default();
        let mut stream = TcpStream::connect(smsc.local_addr()).await.unwrap();
        let mut out = BytesMut::new();
        let mut inp = BytesMut::with_capacity(1024);

        // 1. SubmitSm BEFORE any Bind must be rejected with ESME_RINVBNDSTS.
        codec
            .encode(&Pdu::submit_sm(1, SubmitSm::default()), &mut out)
            .unwrap();
        stream.write_all(&out).await.unwrap();
        out.clear();
        let r1 = read_next_pdu(&mut stream, &mut codec, &mut inp).await;
        assert_eq!(r1.header.command_id, CommandId::SubmitSmResp);
        assert_eq!(r1.header.command_status, CommandStatus::EsmeRinvbndsts);
        assert_eq!(smsc.stats().snapshot().submits_received, 0);

        // 2. BindReceiver (RX-only) then SubmitSm -> rejected with ESME_RINVBNDSTS.
        codec
            .encode(
                &Pdu::bind_request(
                    CommandId::BindReceiver,
                    2,
                    BindRequest {
                        system_id: CompactString::const_new("rx_only"),
                        ..Default::default()
                    },
                ),
                &mut out,
            )
            .unwrap();
        stream.write_all(&out).await.unwrap();
        out.clear();
        let br = read_next_pdu(&mut stream, &mut codec, &mut inp).await;
        assert_eq!(br.header.command_status, CommandStatus::EsmeRok);

        codec
            .encode(&Pdu::submit_sm(3, SubmitSm::default()), &mut out)
            .unwrap();
        stream.write_all(&out).await.unwrap();
        out.clear();
        let r2 = read_next_pdu(&mut stream, &mut codec, &mut inp).await;
        assert_eq!(r2.header.command_id, CommandId::SubmitSmResp);
        assert_eq!(r2.header.command_status, CommandStatus::EsmeRinvbndsts);
        assert_eq!(smsc.stats().snapshot().submits_received, 0);

        smsc.shutdown();
    }

    #[tokio::test]
    async fn esme_loadgen_exits_on_codec_error_and_encodes_gsm7_and_ucs2() {
        use tokio::net::TcpListener;

        // 1. Server sends BindResp OK followed by a malformed PDU (command_length = 4 < 16) ->
        //    esme loadgen reader MUST exit cleanly instead of looping infinitely!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = std::sync::Arc::new(parking_lot::Mutex::new(None::<(u8, Bytes)>));
        let cap_clone = captured.clone();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut codec = SmppCodec::default();
            let mut rbuf = BytesMut::with_capacity(4096);
            let mut wbuf = BytesMut::new();
            let bind = read_next_pdu(&mut sock, &mut codec, &mut rbuf).await;
            codec
                .encode(
                    &Pdu::bind_resp(
                        CommandId::BindTransceiverResp,
                        CommandStatus::EsmeRok,
                        bind.sequence_number(),
                        "bad-srv",
                    ),
                    &mut wbuf,
                )
                .unwrap();
            sock.write_all(&wbuf).await.unwrap();
            let sm = read_next_pdu(&mut sock, &mut codec, &mut rbuf).await;
            if let PduBody::SubmitSm(body) = sm.body {
                *cap_clone.lock() = Some((body.data_coding, body.short_message));
            }
            // Send corrupt frame with command_length = 4 -> triggers CodecError::InvalidCommandLength
            sock.write_all(&4u32.to_be_bytes()).await.unwrap();
            let _ = sock.flush().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let report = tokio::time::timeout(
            Duration::from_secs(5),
            run_esme_load(EsmeLoadConfig {
                target: addr,
                binds: 1,
                window: 4,
                rate: 100,
                duration: Duration::from_millis(80),
                message: "Hi 🚀".to_owned(), // non-GSM-7 -> must use data_coding=8 UTF-16BE
                ..Default::default()
            }),
        )
        .await
        .expect("esme loadgen must not hang on CodecError")
        .expect("esme loadgen completes");
        assert!(report.total_sent >= 1);

        let (dc, sm) = captured.lock().clone().expect("captured submit_sm");
        assert_eq!(dc, 8);
        assert_eq!(smsg_sms::decode_text(&sm, 8), "Hi 🚀");
        let _ = srv.await;
    }

    #[tokio::test]
    async fn esme_load_max_messages_ranges_status_counts_and_dlr_latency() {
        let smsc = SmscSimulator::start(SmscSimConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            dlr_enabled: true,
            ..Default::default()
        })
        .await
        .expect("start smsc");

        let (obs_tx, mut obs_rx) = tokio::sync::mpsc::channel(256);
        let report = run_esme_load_with_observer(
            EsmeLoadConfig {
                target: smsc.local_addr(),
                binds: 3,
                window: 16,
                rate: 0,
                duration: Duration::ZERO,
                max_messages: Some(25),
                request_dlr: true,
                source_addr: "447000000000".to_owned(),
                source_addr_ton: 1,
                source_addr_npi: 1,
                source_addr_range: 5,
                dest_addr: "628120000000".to_owned(),
                dest_addr_ton: 1,
                dest_addr_npi: 1,
                dest_addr_range: 10,
                interface_version: 0x50,
                ..Default::default()
            },
            tokio_util::sync::CancellationToken::new(),
            Some(obs_tx),
        )
        .await
        .expect("run esme load");

        assert_eq!(report.total_sent, 25);
        assert_eq!(report.total_ok, 25);
        assert_eq!(report.total_err, 0);
        assert_eq!(report.binds_connected, 3);
        assert_eq!(report.binds_failed, 0);
        assert!(!report.aborted);
        assert_eq!(report.status_counts.get("ESME_ROK"), Some(&25));
        assert!(report.dlrs_received > 0);
        assert!(report.dlr_p50_ms.is_some());

        let mut saw_completed = false;
        let mut saw_log = false;
        while let Ok(ev) = obs_rx.try_recv() {
            match ev {
                EsmeStreamEvent::Completed(r) => {
                    assert_eq!(r.total_ok, 25);
                    saw_completed = true;
                }
                EsmeStreamEvent::Log { .. } => saw_log = true,
                _ => {}
            }
        }
        assert!(saw_completed);
        assert!(saw_log);
        smsc.shutdown();
    }

    #[tokio::test]
    async fn esme_load_tracks_error_status_and_cancellation() {
        let smsc = SmscSimulator::start(SmscSimConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            dlr_enabled: false,
            error_rate: 1.0,
            error_status: CommandStatus::EsmeRthrottled,
            ..Default::default()
        })
        .await
        .expect("start smsc");

        let cancel = tokio_util::sync::CancellationToken::new();
        let cancel_clone = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            cancel_clone.cancel();
        });

        let report = run_esme_load_with_observer(
            EsmeLoadConfig {
                target: smsc.local_addr(),
                binds: 1,
                window: 8,
                rate: 500,
                duration: Duration::from_secs(10),
                ..Default::default()
            },
            cancel,
            None,
        )
        .await
        .expect("run esme load with abort");

        assert!(report.aborted);
        assert!(report.total_err > 0);
        assert_eq!(
            report.status_counts.get("ESME_RTHROTTLED").copied(),
            Some(report.total_err)
        );
        smsc.shutdown();
    }

    #[tokio::test]
    async fn loadtest_web_server_runs_and_aborts_end_to_end() {
        let smsc = SmscSimulator::start(SmscSimConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            dlr_enabled: true,
            ..Default::default()
        })
        .await
        .expect("start smsc");

        let web = LoadTestWebServer::start(LoadTestWebConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            default_host: "127.0.0.1".to_owned(),
            default_port: smsc.local_addr().port(),
            default_system_id: "bench".to_owned(),
            default_password: "benchpw".to_owned(),
        })
        .await
        .expect("start loadtest web server");

        let client = reqwest::Client::new();
        let base = web.base_url();

        // 1. HTML UI loads cleanly
        let index = client.get(&base).send().await.unwrap();
        assert_eq!(index.status(), StatusCode::OK);
        let html = index.text().await.unwrap();
        assert!(html.contains("smsg-rs SMPP Load Test"));

        // 2. Inspect message encoding endpoint
        let insp: MessageEncodingInfo = client
            .post(format!("{base}/api/inspect-message"))
            .json(&serde_json::json!({ "message": "Hello 🚀" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(insp.data_coding, 8);
        assert_eq!(insp.charset, "UCS-2");

        // 3. Start exact-count test via POST /api/start
        let start_resp = client
            .post(format!("{base}/api/start"))
            .json(&serde_json::json!({
                "host": "127.0.0.1",
                "port": smsc.local_addr().port(),
                "system_id": "bench",
                "password": "benchpw",
                "binds": 2,
                "window": 16,
                "tps": 0,
                "max_messages": 30,
                "duration_secs": 0,
                "registered_delivery": 1,
                "dest_addr": "628120000000",
                "dest_range": 10,
                "message": "web test"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(start_resp.status(), StatusCode::OK);

        // Wait for completion via GET /api/state
        let mut completed_report = None;
        for _ in 0..50 {
            let st: serde_json::Value = client
                .get(format!("{base}/api/state"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if !st["running"].as_bool().unwrap_or(true) && st["last_report"].is_object() {
                completed_report = Some(st["last_report"].clone());
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let rep = completed_report.expect("web load test should complete");
        assert_eq!(rep["total_sent"].as_u64(), Some(30));
        assert_eq!(rep["total_ok"].as_u64(), Some(30));
        assert_eq!(rep["aborted"].as_bool(), Some(false));

        // 4. Start long-running test and abort it cleanly
        let long_start = client
            .post(format!("{base}/api/start"))
            .json(&serde_json::json!({
                "host": "127.0.0.1",
                "port": smsc.local_addr().port(),
                "binds": 1,
                "window": 8,
                "tps": 50,
                "duration_secs": 30,
                "message": "abort test"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(long_start.status(), StatusCode::OK);

        tokio::time::sleep(Duration::from_millis(120)).await;
        let abort_resp = client
            .post(format!("{base}/api/abort"))
            .send()
            .await
            .unwrap();
        assert_eq!(abort_resp.status(), StatusCode::OK);

        let mut aborted_flag = false;
        for _ in 0..50 {
            let st: serde_json::Value = client
                .get(format!("{base}/api/state"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if !st["running"].as_bool().unwrap_or(true) && st["last_report"].is_object() {
                aborted_flag = st["last_report"]["aborted"].as_bool().unwrap_or(false);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(aborted_flag, "aborted test must mark report.aborted = true");

        web.shutdown().await;
        smsc.shutdown();
    }

    #[tokio::test]
    async fn esme_load_drains_delayed_dlrs_before_unbind() {
        let smsc = SmscSimulator::start(SmscSimConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            dlr_enabled: true,
            dlr_delay: Duration::from_millis(80),
            ..Default::default()
        })
        .await
        .expect("start smsc");

        let report = run_esme_load(EsmeLoadConfig {
            target: smsc.local_addr(),
            binds: 2,
            window: 16,
            rate: 0,
            duration: Duration::ZERO,
            max_messages: Some(20),
            request_dlr: true,
            dlr_drain_timeout: Duration::from_secs(2),
            ..Default::default()
        })
        .await
        .expect("run esme load with delayed DLRs");

        assert_eq!(report.total_sent, 20);
        assert_eq!(report.total_ok, 20);
        assert_eq!(report.total_err, 0);
        assert_eq!(
            report.dlrs_received, 20,
            "all 20 delayed DLRs should be drained before unbind"
        );
        assert!(report.dlr_p50_ms.is_some_and(|ms| ms >= 60.0));
        smsc.shutdown();
    }

    async fn read_next_pdu(
        stream: &mut TcpStream,
        codec: &mut SmppCodec,
        buf: &mut BytesMut,
    ) -> Pdu {
        loop {
            if let Some(pdu) = codec.decode(buf).expect("decode") {
                return pdu;
            }
            let n = stream.read_buf(buf).await.expect("read");
            assert!(n > 0, "unexpected EOF");
        }
    }
}
