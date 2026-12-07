//! End-to-end real-world carrier interoperability tests through `SmppServer` -> `GatewayEngine`
//! -> upstream carrier TCP SMSC:
//! 1. SMPP v5.0 bind negotiation (`interface_version = 0x50`) + v5.0 & vendor TLVs passthrough
//! 2. USSD MT & MO session preservation (`service_type = "USSD"`, `ussd_service_op`, `its_session_info`)
//! 3. Flash SMS (Class 0 `0x10` GSM-7, `0x18` UCS-2) & WAP Push SI (`esm_class = 0x40`, WDP UDH + WBXML)
//! 4. Vendor `deliver_sm` DLR quirks: TLV-only receipt (empty body), `message_payload` receipt with
//!    12-digit dates & mixed-case keys, and `RespHexDlrDec` hex<->dec ID conversion.

mod common;

use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use parking_lot::Mutex;
use smsg_core::{DlrMsgIdBase, MoConnectorRef, Money};
use smsg_engine::{EngineConfig, GatewayEngine};
use smsg_router::{MoRoute, MoRouteKind, MtRoute, MtRouteKind};
use smsg_smpp::{
    BillingIdentification, BindRequest, BindResp, CommandId, CommandStatus, DeliverSm, Pdu,
    PduBody, PduHeader, SmppCodec, SubmitSm, SubmitSmResp, Tlv, UssdServiceOp, WapPushUdh,
    find_tlv, tlv_tag,
};
use smsg_sms::{ESM_CLASS_DELIVERY_RECEIPT, ESM_CLASS_UDHI, parse_dlr};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_util::codec::{Decoder, Encoder};

#[derive(Clone, Copy)]
enum CarrierDlrQuirk {
    None,
    /// Empty `short_message`; DLR carried solely via `receipted_message_id` + `message_state` TLVs.
    TlvOnly,
    /// Empty `short_message`; DLR text carried in `message_payload` TLV (`0x0424`) with 12-digit dates & mixed case.
    MessagePayloadQuirky,
    /// `submit_sm_resp` returns hex ID (e.g. `1A2B`), while `deliver_sm` reports decimal ID (`6699`).
    RespHexDlrDec,
}

/// Custom in-process raw carrier SMSC that records every received `SubmitSm` verbatim,
/// can inject carrier-specific quirky DLRs, and can inject inbound USSD/MO `DeliverSm` PDUs.
struct QuirkyCarrierSmsc {
    addr: SocketAddr,
    received_binds: Arc<Mutex<Vec<BindRequest>>>,
    received_submits: Arc<Mutex<Vec<SubmitSm>>>,
    mo_tx: mpsc::UnboundedSender<DeliverSm>,
    task: tokio::task::JoinHandle<()>,
}

impl QuirkyCarrierSmsc {
    async fn start(dlr_mode: CarrierDlrQuirk) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind smsc");
        let addr = listener.local_addr().expect("smsc addr");
        let received_binds = Arc::new(Mutex::new(Vec::new()));
        let recorded_binds = received_binds.clone();
        let received_submits = Arc::new(Mutex::new(Vec::new()));
        let recorded = received_submits.clone();
        let (mo_tx, mut mo_rx) = mpsc::unbounded_channel::<DeliverSm>();

        let task = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let _ = stream.set_nodelay(true);
            let mut codec = SmppCodec::default();
            let mut rbuf = BytesMut::with_capacity(8192);
            let mut wbuf = BytesMut::with_capacity(4096);
            let mut next_id: u32 = 0x1A2B;
            let mut server_seq: u32 = 1000;

            let send_pdu = |codec: &mut SmppCodec, wbuf: &mut BytesMut, pdu: &Pdu| {
                wbuf.clear();
                codec.encode(pdu, wbuf).expect("encode carrier pdu");
                wbuf.clone().freeze()
            };

            loop {
                tokio::select! {
                    maybe_mo = mo_rx.recv() => {
                        let Some(deliver) = maybe_mo else { break; };
                        server_seq += 1;
                        let frame = send_pdu(&mut codec, &mut wbuf, &Pdu {
                            header: PduHeader::new(CommandId::DeliverSm, CommandStatus::EsmeRok, server_seq),
                            body: PduBody::DeliverSm(Box::new(deliver)),
                        });
                        if stream.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                    read_res = stream.read_buf(&mut rbuf) => {
                        let Ok(n) = read_res else { break; };
                        if n == 0 { break; }
                        while let Ok(Some(pdu)) = codec.decode(&mut rbuf) {
                            match pdu.header.command_id {
                                CommandId::BindTransceiver | CommandId::BindTransmitter | CommandId::BindReceiver => {
                                    if let PduBody::BindRequest(ref bind_req) = pdu.body {
                                        recorded_binds.lock().push(bind_req.clone());
                                    }
                                    let resp_cmd = match pdu.header.command_id {
                                        CommandId::BindTransceiver => CommandId::BindTransceiverResp,
                                        CommandId::BindTransmitter => CommandId::BindTransmitterResp,
                                        _ => CommandId::BindReceiverResp,
                                    };
                                    let frame = send_pdu(&mut codec, &mut wbuf, &Pdu {
                                        header: PduHeader::new(resp_cmd, CommandStatus::EsmeRok, pdu.header.sequence_number),
                                        body: PduBody::BindResp(BindResp {
                                            system_id: CompactString::const_new("QUIRKY-SMSC"),
                                            tlvs: vec![Tlv::u8(tlv_tag::SC_INTERFACE_VERSION, 0x50)],
                                        }),
                                    });
                                    let _ = stream.write_all(&frame).await;
                                }
                                CommandId::EnquireLink => {
                                    let frame = send_pdu(&mut codec, &mut wbuf, &Pdu {
                                        header: PduHeader::new(CommandId::EnquireLinkResp, CommandStatus::EsmeRok, pdu.header.sequence_number),
                                        body: PduBody::Empty,
                                    });
                                    let _ = stream.write_all(&frame).await;
                                }
                                CommandId::Unbind => {
                                    let frame = send_pdu(&mut codec, &mut wbuf, &Pdu {
                                        header: PduHeader::new(CommandId::UnbindResp, CommandStatus::EsmeRok, pdu.header.sequence_number),
                                        body: PduBody::Empty,
                                    });
                                    let _ = stream.write_all(&frame).await;
                                    return;
                                }
                                CommandId::SubmitSm => {
                                    let PduBody::SubmitSm(sm) = pdu.body else { continue; };
                                    recorded.lock().push((*sm).clone());
                                    let num_id = next_id;
                                    next_id += 1;
                                    let resp_id = match dlr_mode {
                                        CarrierDlrQuirk::RespHexDlrDec => format!("{num_id:X}"),
                                        _ => format!("SM-{num_id}"),
                                    };

                                    let frame = send_pdu(&mut codec, &mut wbuf, &Pdu {
                                        header: PduHeader::new(CommandId::SubmitSmResp, CommandStatus::EsmeRok, pdu.header.sequence_number),
                                        body: PduBody::SubmitSmResp(SubmitSmResp {
                                            message_id: CompactString::new(&resp_id),
                                            tlvs: vec![Tlv::u8(tlv_tag::CONGESTION_STATE, 15)],
                                        }),
                                    });
                                    let _ = stream.write_all(&frame).await;

                                    if sm.registered_delivery != 0 && !matches!(dlr_mode, CarrierDlrQuirk::None) {
                                        server_seq += 1;
                                        let dlr_deliver = match dlr_mode {
                                            CarrierDlrQuirk::None => unreachable!(),
                                            CarrierDlrQuirk::TlvOnly => DeliverSm {
                                                esm_class: ESM_CLASS_DELIVERY_RECEIPT,
                                                source_addr: sm.destination_addr.clone(),
                                                destination_addr: sm.source_addr.clone(),
                                                short_message: Bytes::new(),
                                                tlvs: vec![
                                                    Tlv::c_octet_string(tlv_tag::RECEIPTED_MESSAGE_ID, resp_id.as_bytes()),
                                                    Tlv::u8(tlv_tag::MESSAGE_STATE, 2), // DELIVRD
                                                    Tlv::octet_string(tlv_tag::NETWORK_ERROR_CODE, Bytes::from_static(&[0x03, 0x00])),
                                                ],
                                                ..Default::default()
                                            },
                                            CarrierDlrQuirk::MessagePayloadQuirky => {
                                                let body = format!(
                                                    "ID:{resp_id} sub:001 dlvrd:001 Submit Date:261205143055 Done Date:261205143110 STAT:DELIVERED err:000"
                                                );
                                                DeliverSm {
                                                    esm_class: ESM_CLASS_DELIVERY_RECEIPT,
                                                    source_addr: sm.destination_addr.clone(),
                                                    destination_addr: sm.source_addr.clone(),
                                                    short_message: Bytes::new(),
                                                    tlvs: vec![Tlv::octet_string(
                                                        tlv_tag::MESSAGE_PAYLOAD,
                                                        Bytes::from(body),
                                                    )],
                                                    ..Default::default()
                                                }
                                            }
                                            CarrierDlrQuirk::RespHexDlrDec => {
                                                // Decimal representation of hex `resp_id`
                                                let dec_id = num_id.to_string();
                                                let body = format!(
                                                    "id:{dec_id} sub:001 dlvrd:001 submit date:2612051430 done date:2612051431 stat:DELIVRD err:000 text:ok"
                                                );
                                                DeliverSm {
                                                    esm_class: ESM_CLASS_DELIVERY_RECEIPT,
                                                    source_addr: sm.destination_addr.clone(),
                                                    destination_addr: sm.source_addr.clone(),
                                                    short_message: Bytes::from(body),
                                                    ..Default::default()
                                                }
                                            }
                                        };
                                        let dlr_frame = send_pdu(&mut codec, &mut wbuf, &Pdu {
                                            header: PduHeader::new(CommandId::DeliverSm, CommandStatus::EsmeRok, server_seq),
                                            body: PduBody::DeliverSm(Box::new(dlr_deliver)),
                                        });
                                        let _ = stream.write_all(&dlr_frame).await;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        });

        Self {
            addr,
            received_binds,
            received_submits,
            mo_tx,
            task,
        }
    }

    fn binds(&self) -> Vec<BindRequest> {
        self.received_binds.lock().clone()
    }

    fn shutdown(self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn e2e_smpp_v50_tlvs_ussd_flash_and_wap_push() {
    let dir = tempdir().unwrap();
    let carrier = QuirkyCarrierSmsc::start(CarrierDlrQuirk::None).await;
    let engine = GatewayEngine::open(dir.path(), EngineConfig::default())
        .await
        .expect("open engine");

    common::upsert_group_and_user(&engine, "g1", "u1", "esme_v5", "pw", |_| {}).await;
    let cid = common::upsert_smpp_connector(&engine, "carrier_v5", carrier.addr, |c| {
        c.binds = 1;
    })
    .await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::ZERO,
        },
    )
    .await;
    common::upsert_mo_route(
        &engine,
        &MoRoute {
            order: 0,
            filters: vec![],
            kind: MoRouteKind::Default(MoConnectorRef::Smpps(CompactString::const_new("esme_v5"))),
        },
    )
    .await;
    engine.reload_snapshot().await.expect("reload");

    common::wait_until(Duration::from_secs(5), || {
        engine.connectors.can_submit(&cid)
    })
    .await;

    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;

    // Verify SMPP v5.0 interface_version = 0x50 bind negotiation on SmppServer!
    {
        let mut raw_stream = TcpStream::connect(smpps_addr).await.expect("connect");
        let mut codec = SmppCodec::default();
        let mut wbuf = BytesMut::new();
        let mut rbuf = BytesMut::with_capacity(4096);
        codec
            .encode(
                &Pdu {
                    header: PduHeader::new(CommandId::BindTransceiver, CommandStatus::EsmeRok, 1),
                    body: PduBody::BindRequest(BindRequest {
                        system_id: CompactString::const_new("esme_v5"),
                        password: CompactString::const_new("pw"),
                        interface_version: 0x50,
                        ..Default::default()
                    }),
                },
                &mut wbuf,
            )
            .unwrap();
        raw_stream.write_all(&wbuf).await.unwrap();
        let resp = loop {
            if let Some(p) = codec.decode(&mut rbuf).unwrap() {
                break p;
            }
            assert!(raw_stream.read_buf(&mut rbuf).await.unwrap() > 0);
        };
        assert_eq!(resp.header.command_status, CommandStatus::EsmeRok);
        match resp.body {
            PduBody::BindResp(br) => {
                assert_eq!(
                    find_tlv(&br.tlvs, tlv_tag::SC_INTERFACE_VERSION).and_then(Tlv::as_u8),
                    Some(0x50),
                    "SmppServer must negotiate sc_interface_version = 0x50 for v5.0 binds"
                );
            }
            other => panic!("unexpected bind resp: {other:?}"),
        }
    }

    let mut esme = common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_v5", "pw").await;

    // 1. SMPP v5.0 TLVs + vendor TLV passthrough
    let billing = BillingIdentification::new(0x02, Bytes::from_static(b"ACCT-77"));
    let (st, _) = esme
        .submit_sm(SubmitSm {
            source_addr: CompactString::const_new("V5APP"),
            destination_addr: CompactString::const_new("628100000001"),
            short_message: Bytes::from_static(b"v5 payload"),
            tlvs: vec![
                billing.to_tlv(),
                Tlv::u8(tlv_tag::DEST_ADDR_NP_RESOLUTION, 0x01),
                Tlv::c_octet_string(0x1400, b"VENDOR_META"),
            ],
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);

    // 2. USSD MT passthrough
    let (st, _) = esme
        .submit_sm(SubmitSm {
            service_type: CompactString::const_new("USSD"),
            source_addr: CompactString::const_new("*888#"),
            destination_addr: CompactString::const_new("628100000002"),
            short_message: Bytes::from_static(b"Select 1 or 2"),
            tlvs: vec![
                UssdServiceOp::PssrInd.to_tlv(),
                Tlv::octet_string(tlv_tag::ITS_SESSION_INFO, Bytes::from_static(&[0x11, 0x00])),
            ],
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);

    // 3. Flash SMS (Class 0: 0x10 GSM-7 and 0x18 UCS-2)
    let (st, _) = esme
        .submit_sm(SubmitSm {
            source_addr: CompactString::const_new("ALERT"),
            destination_addr: CompactString::const_new("628100000003"),
            data_coding: 0x10,
            short_message: Bytes::from_static(b"Flash GSM7"),
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);

    let ucs2_flash: Vec<u8> = "Flash🔥"
        .encode_utf16()
        .flat_map(u16::to_be_bytes)
        .collect();
    let (st, _) = esme
        .submit_sm(SubmitSm {
            source_addr: CompactString::const_new("ALERT"),
            destination_addr: CompactString::const_new("628100000004"),
            data_coding: 0x18,
            short_message: Bytes::from(ucs2_flash.clone()),
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);

    // 4. WAP Push SI (esm_class = 0x40, data_coding = 0xF5, WDP UDH + WBXML)
    let wap_bytes = WapPushUdh::standard().build_payload(b"\x01\x06\x01\xAE\x02\x05\x6A\x00");
    let (st, _) = esme
        .submit_sm(SubmitSm {
            source_addr: CompactString::const_new("WAPPUSH"),
            destination_addr: CompactString::const_new("628100000005"),
            esm_class: ESM_CLASS_UDHI,
            data_coding: 0xF5,
            short_message: wap_bytes.clone(),
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);

    common::wait_until(Duration::from_secs(5), || {
        carrier.received_submits.lock().len() == 5
    })
    .await;

    let received = carrier.received_submits.lock().clone();
    let find_by_dst = |dst: &str| {
        received
            .iter()
            .find(|s| s.destination_addr.as_str() == dst)
            .unwrap_or_else(|| panic!("missing submit for {dst}"))
    };

    // Assert v5.0 & vendor TLVs arrived intact
    let m1 = find_by_dst("628100000001");
    assert_eq!(
        find_tlv(&m1.tlvs, tlv_tag::BILLING_IDENTIFICATION)
            .and_then(BillingIdentification::from_tlv),
        Some(billing)
    );
    assert_eq!(
        find_tlv(&m1.tlvs, tlv_tag::DEST_ADDR_NP_RESOLUTION).and_then(Tlv::as_u8),
        Some(1)
    );
    assert_eq!(
        find_tlv(&m1.tlvs, 0x1400).map(Tlv::as_c_str_lossy),
        Some("VENDOR_META".to_owned())
    );

    // Assert USSD MT arrived intact
    let m2 = find_by_dst("628100000002");
    assert_eq!(m2.service_type.as_str(), "USSD");
    assert_eq!(
        find_tlv(&m2.tlvs, tlv_tag::USSD_SERVICE_OP).and_then(UssdServiceOp::from_tlv),
        Some(UssdServiceOp::PssrInd)
    );
    assert_eq!(
        find_tlv(&m2.tlvs, tlv_tag::ITS_SESSION_INFO).map(|t| t.value.as_ref()),
        Some(&[0x11, 0x00][..])
    );

    // Assert Flash GSM-7 & Flash UCS-2 preserved
    let m3 = find_by_dst("628100000003");
    assert_eq!(m3.data_coding, 0x10);
    assert_eq!(m3.short_message.as_ref(), b"Flash GSM7");

    let m4 = find_by_dst("628100000004");
    assert_eq!(m4.data_coding, 0x18);
    assert_eq!(m4.short_message.as_ref(), ucs2_flash.as_slice());

    // Assert WAP Push SI preserved byte-for-byte
    let m5 = find_by_dst("628100000005");
    assert_eq!(m5.esm_class, ESM_CLASS_UDHI);
    assert_eq!(m5.data_coding, 0xF5);
    assert_eq!(m5.short_message, wap_bytes);

    // 5. Inbound USSD MO from carrier -> Engine -> ESME with service_type & USSD TLVs preserved
    carrier
        .mo_tx
        .send(DeliverSm {
            service_type: CompactString::const_new("USSD"),
            source_addr: CompactString::const_new("628100000002"),
            destination_addr: CompactString::const_new("*888#"),
            short_message: Bytes::from_static(b"1"),
            tlvs: vec![
                UssdServiceOp::PssrResp.to_tlv(),
                Tlv::octet_string(tlv_tag::ITS_SESSION_INFO, Bytes::from_static(&[0x11, 0x01])),
            ],
            ..Default::default()
        })
        .expect("send ussd mo");

    let mo = esme.recv_deliver_sm(Duration::from_secs(5)).await;
    assert_eq!(mo.service_type.as_str(), "USSD");
    assert_eq!(mo.short_message.as_ref(), b"1");
    assert_eq!(
        find_tlv(&mo.tlvs, tlv_tag::USSD_SERVICE_OP).and_then(UssdServiceOp::from_tlv),
        Some(UssdServiceOp::PssrResp)
    );
    assert_eq!(
        find_tlv(&mo.tlvs, tlv_tag::ITS_SESSION_INFO).map(|t| t.value.as_ref()),
        Some(&[0x11, 0x01][..])
    );

    smpps_cancel.cancel();
    engine.shutdown().await;
    carrier.shutdown();
}

async fn run_quirky_dlr_e2e(mode: CarrierDlrQuirk, dlr_msgid_base: DlrMsgIdBase) {
    let dir = tempdir().unwrap();
    let carrier = QuirkyCarrierSmsc::start(mode).await;
    let engine = GatewayEngine::open(dir.path(), EngineConfig::default())
        .await
        .expect("open engine");

    common::upsert_group_and_user(&engine, "g1", "u1", "esme_dlr", "pw", |_| {}).await;
    let cid = common::upsert_smpp_connector(&engine, "carrier_dlr", carrier.addr, |c| {
        c.binds = 1;
        c.dlr_msgid_base = dlr_msgid_base;
    })
    .await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::ZERO,
        },
    )
    .await;
    engine.reload_snapshot().await.expect("reload");

    common::wait_until(Duration::from_secs(5), || {
        engine.connectors.can_submit(&cid)
    })
    .await;

    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;
    let mut esme = common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_dlr", "pw").await;

    let (st, msg_id) = esme
        .submit_sm(SubmitSm {
            source_addr: CompactString::const_new("ACME"),
            destination_addr: CompactString::const_new("6285550001"),
            registered_delivery: 1,
            short_message: Bytes::from_static(b"quirky dlr test"),
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);
    assert!(!msg_id.is_empty());

    let dlr = esme.recv_deliver_sm(Duration::from_secs(5)).await;
    assert!(dlr.is_delivery_receipt(), "expected correlated DLR receipt");
    let receipted_id = find_tlv(&dlr.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID)
        .map(Tlv::as_c_str_lossy)
        .unwrap_or_default();
    let parsed = parse_dlr(&dlr.short_message, None, None, None).expect("parse correlated DLR");
    assert_eq!(parsed.stat.as_str(), "DELIVRD");
    assert_eq!(
        if !receipted_id.is_empty() {
            receipted_id
        } else {
            parsed.id.to_string()
        },
        msg_id.as_str()
    );

    smpps_cancel.cancel();
    engine.shutdown().await;
    carrier.shutdown();
}

#[tokio::test]
async fn e2e_vendor_tlv_only_dlr_correlates_to_esme() {
    run_quirky_dlr_e2e(CarrierDlrQuirk::TlvOnly, DlrMsgIdBase::Same).await;
}

#[tokio::test]
async fn e2e_vendor_message_payload_quirky_dlr_correlates_to_esme() {
    run_quirky_dlr_e2e(CarrierDlrQuirk::MessagePayloadQuirky, DlrMsgIdBase::Same).await;
}

#[tokio::test]
async fn e2e_vendor_resp_hex_dlr_dec_base_conversion_correlates_to_esme() {
    run_quirky_dlr_e2e(CarrierDlrQuirk::RespHexDlrDec, DlrMsgIdBase::RespHexDlrDec).await;
}

#[tokio::test]
async fn e2e_upstream_smpp_client_negotiates_v50_and_defaults_to_v34() {
    let dir = tempdir().unwrap();
    let carrier_v5 = QuirkyCarrierSmsc::start(CarrierDlrQuirk::None).await;
    let carrier_v34 = QuirkyCarrierSmsc::start(CarrierDlrQuirk::None).await;

    let engine = GatewayEngine::open(dir.path(), EngineConfig::default())
        .await
        .unwrap();

    // 1. Upstream connector explicitly configured for SMPP v5.0 (0x50).
    let cid_v5 = common::upsert_smpp_connector(&engine, "smsc_v50", carrier_v5.addr, |c| {
        c.binds = 1;
        c.interface_version = Some(0x50);
    })
    .await;

    // 2. Upstream connector with interface_version omitted (None) -> defaults to SMPP v3.4 (0x34).
    let cid_v34 = common::upsert_smpp_connector(&engine, "smsc_v34", carrier_v34.addr, |c| {
        c.binds = 1;
        assert_eq!(c.interface_version, None);
    })
    .await;

    engine.reload_snapshot().await.unwrap();

    common::wait_until(Duration::from_secs(5), || {
        engine.connectors.can_submit(&cid_v5) && engine.connectors.can_submit(&cid_v34)
    })
    .await;

    let binds_v5 = carrier_v5.binds();
    assert_eq!(binds_v5.len(), 1);
    assert_eq!(
        binds_v5[0].interface_version, 0x50,
        "upstream connector configured with interface_version = Some(0x50) must bind as SMPP v5.0"
    );

    let binds_v34 = carrier_v34.binds();
    assert_eq!(binds_v34.len(), 1);
    assert_eq!(
        binds_v34[0].interface_version, 0x34,
        "upstream connector with interface_version omitted must default to SMPP v3.4 (0x34)"
    );

    engine.shutdown().await;
    carrier_v5.shutdown();
    carrier_v34.shutdown();
}
