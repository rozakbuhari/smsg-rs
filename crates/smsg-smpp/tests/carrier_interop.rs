//! Real-world SMPP v5.0 & carrier interoperability tests covering:
//! - SMPP v5.0 TLV catalog (`0x0600..=0x0613`) and vendor-specific range (`0x1400..=0x3FFF`)
//! - Typed v5.0 helpers (`UssdServiceOp`, `CongestionState`, `BillingIdentification`, `WapPushUdh`)
//! - Flash SMS (Class 0: `0x10`, `0x18`, `0xF0`) & WAP Push SI (`0x04`/`0xF5`, WDP UDH + WBXML)
//! - Vendor-specific `deliver_sm` DLR quirks (TLV-only, `message_payload`, 12-digit dates,
//!   mixed-case keys, missing `text:`, 1/2/3/4-byte `network_error_code`, trailing NULs)

use bytes::{BufMut, Bytes, BytesMut};
use compact_str::CompactString;
use smsg_smpp::{
    BillingIdentification, BindRequest, BindResp, CommandId, CommandStatus, CongestionState,
    DeliverSm, NetworkErrorCode, Pdu, PduBody, PduHeader, SmppCodec, SubmitSm, SubmitSmResp, Tlv,
    UssdServiceOp, WapPushUdh, find_tlv, is_vendor_specific, tlv_tag,
};
use smsg_sms::{
    ESM_CLASS_DELIVERY_RECEIPT, ESM_CLASS_UDHI, is_binary_coding, is_final_dlr_state,
    is_flash_coding, normalize_dlr_stat, parse_dlr,
};
use tokio_util::codec::{Decoder, Encoder};

fn roundtrip(pdu: &Pdu) -> Pdu {
    let mut codec = SmppCodec::default();
    let mut buf = BytesMut::new();
    codec.encode(pdu, &mut buf).expect("encode PDU");
    let decoded = codec
        .decode(&mut buf)
        .expect("decode PDU")
        .expect("complete PDU");
    assert!(buf.is_empty(), "trailing bytes after decode");
    decoded
}

#[test]
fn smpp_v50_bind_and_tlvs_roundtrip() {
    // 1. SMPP v5.0 bind_transceiver (interface_version = 0x50) + bind_transceiver_resp
    let bind = Pdu {
        header: PduHeader::new(CommandId::BindTransceiver, CommandStatus::EsmeRok, 1),
        body: PduBody::BindRequest(BindRequest {
            system_id: CompactString::const_new("carrier_v5"),
            password: CompactString::const_new("s3cr3t"),
            system_type: CompactString::const_new("V5"),
            interface_version: 0x50,
            addr_ton: 0,
            addr_npi: 0,
            address_range: CompactString::default(),
        }),
    };
    let dec_bind = roundtrip(&bind);
    match dec_bind.body {
        PduBody::BindRequest(req) => {
            assert_eq!(req.interface_version, 0x50);
            assert_eq!(req.system_id.as_str(), "carrier_v5");
        }
        other => panic!("unexpected body: {other:?}"),
    }

    let bind_resp = Pdu {
        header: PduHeader::new(CommandId::BindTransceiverResp, CommandStatus::EsmeRok, 1),
        body: PduBody::BindResp(BindResp {
            system_id: CompactString::const_new("smsg-v5"),
            tlvs: vec![Tlv::u8(tlv_tag::SC_INTERFACE_VERSION, 0x50)],
        }),
    };
    let dec_resp = roundtrip(&bind_resp);
    match dec_resp.body {
        PduBody::BindResp(r) => {
            let ver = find_tlv(&r.tlvs, tlv_tag::SC_INTERFACE_VERSION).and_then(Tlv::as_u8);
            assert_eq!(ver, Some(0x50));
        }
        other => panic!("unexpected body: {other:?}"),
    }

    // 2. SubmitSm carrying SMPP v5.0 TLVs + vendor-specific TLVs (0x1400..=0x3FFF)
    let billing = BillingIdentification::new(0x01, Bytes::from_static(b"INV-2026-001"));
    assert!(is_vendor_specific(0x1400));
    assert!(is_vendor_specific(0x3FFF));
    assert!(!is_vendor_specific(tlv_tag::BILLING_IDENTIFICATION));

    let submit = Pdu {
        header: PduHeader::new(CommandId::SubmitSm, CommandStatus::EsmeRok, 2),
        body: PduBody::SubmitSm(Box::new(SubmitSm {
            source_addr: CompactString::const_new("ACME"),
            destination_addr: CompactString::const_new("628123456789"),
            short_message: Bytes::from_static(b"SMPP v5.0 test"),
            tlvs: vec![
                billing.to_tlv(),
                Tlv::u8(tlv_tag::BROADCAST_CHANNEL_INDICATOR, 0x00),
                Tlv::u8(tlv_tag::BROADCAST_MESSAGE_CLASS, 0x01),
                Tlv::octet_string(tlv_tag::SOURCE_NETWORK_ID, Bytes::from_static(b"51010")),
                Tlv::octet_string(tlv_tag::DEST_NETWORK_ID, Bytes::from_static(b"51011")),
                Tlv::octet_string(tlv_tag::SOURCE_NODE_ID, Bytes::from_static(b"NODE01")),
                Tlv::octet_string(tlv_tag::DEST_NODE_ID, Bytes::from_static(b"NODE02")),
                Tlv::u8(tlv_tag::DEST_ADDR_NP_RESOLUTION, 0x01),
                Tlv::octet_string(
                    tlv_tag::DEST_ADDR_NP_INFORMATION,
                    Bytes::from_static(b"RN1234"),
                ),
                Tlv::u16(tlv_tag::DEST_ADDR_NP_COUNTRY, 0x0360),
                Tlv::c_octet_string(0x1400, b"PE_ID_999"),
                Tlv::octet_string(0x2105, Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF])),
            ],
            ..Default::default()
        })),
    };
    let dec_submit = roundtrip(&submit);
    match dec_submit.body {
        PduBody::SubmitSm(sm) => {
            let parsed_billing = find_tlv(&sm.tlvs, tlv_tag::BILLING_IDENTIFICATION)
                .and_then(BillingIdentification::from_tlv)
                .expect("billing_identification");
            assert_eq!(parsed_billing, billing);
            assert_eq!(
                find_tlv(&sm.tlvs, tlv_tag::DEST_ADDR_NP_RESOLUTION).and_then(Tlv::as_u8),
                Some(1)
            );
            assert_eq!(
                find_tlv(&sm.tlvs, tlv_tag::DEST_ADDR_NP_COUNTRY).and_then(Tlv::as_u16),
                Some(0x0360)
            );
            assert_eq!(
                find_tlv(&sm.tlvs, 0x1400).map(Tlv::as_c_str_lossy),
                Some("PE_ID_999".to_owned())
            );
        }
        other => panic!("unexpected body: {other:?}"),
    }

    // 3. SubmitSmResp with SMPP v5.0 congestion_state + additional_status_info_text
    let cong = CongestionState::new(85);
    assert!(cong.is_congested());
    assert!(!cong.is_optimum());
    assert!(CongestionState::new(40).is_optimum());
    assert!(CongestionState::new(0).is_idle());

    let submit_resp = Pdu {
        header: PduHeader::new(CommandId::SubmitSmResp, CommandStatus::EsmeRok, 2),
        body: PduBody::SubmitSmResp(SubmitSmResp {
            message_id: CompactString::const_new("MSG5001"),
            tlvs: vec![
                cong.to_tlv(),
                Tlv::c_octet_string(tlv_tag::ADDITIONAL_STATUS_INFO_TEXT, b"near capacity"),
            ],
        }),
    };
    let dec_sr = roundtrip(&submit_resp);
    match dec_sr.body {
        PduBody::SubmitSmResp(sr) => {
            let parsed_cong = find_tlv(&sr.tlvs, tlv_tag::CONGESTION_STATE)
                .and_then(CongestionState::from_tlv)
                .expect("congestion_state");
            assert_eq!(parsed_cong.value, 85);
            assert!(parsed_cong.is_congested());
            assert_eq!(
                find_tlv(&sr.tlvs, tlv_tag::ADDITIONAL_STATUS_INFO_TEXT).map(Tlv::as_c_str_lossy),
                Some("near capacity".to_owned())
            );
        }
        other => panic!("unexpected body: {other:?}"),
    }
}

#[test]
fn ussd_flash_and_wap_push_pdu_encoding() {
    // 1. USSD SubmitSm + DeliverSm with UssdServiceOp + its_session_info
    let ussd_op = UssdServiceOp::UssrReq;
    let ussd_pdu = Pdu {
        header: PduHeader::new(CommandId::SubmitSm, CommandStatus::EsmeRok, 10),
        body: PduBody::SubmitSm(Box::new(SubmitSm {
            service_type: CompactString::const_new("USSD"),
            source_addr: CompactString::const_new("*123#"),
            destination_addr: CompactString::const_new("628111222333"),
            short_message: Bytes::from_static(b"1. Check Balance\n2. Buy Package"),
            tlvs: vec![
                ussd_op.to_tlv(),
                Tlv::octet_string(tlv_tag::ITS_SESSION_INFO, Bytes::from_static(&[0x42, 0x01])),
            ],
            ..Default::default()
        })),
    };
    let dec_ussd = roundtrip(&ussd_pdu);
    match dec_ussd.body {
        PduBody::SubmitSm(sm) => {
            assert_eq!(sm.service_type.as_str(), "USSD");
            let op = find_tlv(&sm.tlvs, tlv_tag::USSD_SERVICE_OP)
                .and_then(UssdServiceOp::from_tlv)
                .expect("ussd_service_op");
            assert_eq!(op, UssdServiceOp::UssrReq);
            assert_eq!(
                find_tlv(&sm.tlvs, tlv_tag::ITS_SESSION_INFO).map(|t| t.value.as_ref()),
                Some(&[0x42, 0x01][..])
            );
        }
        other => panic!("unexpected body: {other:?}"),
    }

    // 2. Flash SMS (Class 0: 0x10 GSM-7, 0x18 UCS-2, 0xF0 GSM-7)
    assert!(is_flash_coding(0x10));
    assert!(is_flash_coding(0x18));
    assert!(is_flash_coding(0xF0));
    assert!(!is_flash_coding(0x00));
    assert!(!is_flash_coding(0x08));

    // 3. WAP Push SI (esm_class = 0x40 UDHI, data_coding = 0x04 / 0xF5, WDP UDH + WBXML)
    assert!(is_binary_coding(0x04));
    assert!(is_binary_coding(0xF5));
    let wbxml =
        b"\x01\x06\x01\xAE\x02\x05\x6A\x00\x45\xC6\x0C\x03example.com\x00\x01\x03Check\x00\x01\x01";
    let wap_payload = WapPushUdh::standard().build_payload(wbxml);
    assert_eq!(&wap_payload[..7], &WapPushUdh::STANDARD_BYTES);
    assert_eq!(&wap_payload[7..], wbxml);

    let wap_pdu = Pdu {
        header: PduHeader::new(CommandId::SubmitSm, CommandStatus::EsmeRok, 11),
        body: PduBody::SubmitSm(Box::new(SubmitSm {
            source_addr: CompactString::const_new("WAP"),
            destination_addr: CompactString::const_new("628111222334"),
            esm_class: ESM_CLASS_UDHI,
            data_coding: 0xF5,
            short_message: wap_payload.clone(),
            ..Default::default()
        })),
    };
    let dec_wap = roundtrip(&wap_pdu);
    match dec_wap.body {
        PduBody::SubmitSm(sm) => {
            assert_eq!(sm.esm_class, ESM_CLASS_UDHI);
            assert_eq!(sm.data_coding, 0xF5);
            assert_eq!(sm.short_message, wap_payload);
        }
        other => panic!("unexpected body: {other:?}"),
    }
}

#[test]
fn vendor_deliver_sm_dlr_quirks_and_lenient_decoding() {
    // 1. TLV-only DLR (empty short_message + empty message_payload, only 0x001E + 0x0427)
    let tlv_only =
        parse_dlr(b"", None, Some("CARRIER-9988"), Some(2)).expect("TLV-only DLR should parse");
    assert_eq!(tlv_only.id.as_str(), "CARRIER-9988");
    assert_eq!(tlv_only.stat.as_str(), "DELIVRD");
    assert!(is_final_dlr_state(&tlv_only.stat));

    // 2. Mixed-case keys, 12-digit YYMMDDHHMMSS dates, missing text: field, DELIVERED alias
    let quirky_body = b"ID:00001234 sub:001 dlvrd:001 Submit Date:261205143055 Done Date:261205143112 STAT:DELIVERED err:000";
    let parsed = parse_dlr(quirky_body, None, None, None).expect("quirky DLR should parse");
    assert_eq!(parsed.id.as_str(), "00001234");
    assert_eq!(parsed.submit_date.as_str(), "261205143055");
    assert_eq!(parsed.done_date.as_str(), "261205143112");
    assert_eq!(parsed.stat.as_str(), "DELIVRD");
    assert!(is_final_dlr_state(&parsed.stat));
    assert_eq!(normalize_dlr_stat("delivered").as_str(), "DELIVRD");

    // 3. DLR carried in message_payload TLV (0x0424) with empty short_message
    let dlr_deliver = Pdu {
        header: PduHeader::new(CommandId::DeliverSm, CommandStatus::EsmeRok, 20),
        body: PduBody::DeliverSm(Box::new(DeliverSm {
            esm_class: ESM_CLASS_DELIVERY_RECEIPT,
            source_addr: CompactString::const_new("628111222333"),
            destination_addr: CompactString::const_new("ACME"),
            short_message: Bytes::new(),
            tlvs: vec![
                Tlv::octet_string(
                    tlv_tag::MESSAGE_PAYLOAD,
                    Bytes::from_static(
                        b"id:PAY-42 sub:001 dlvrd:001 submit date:2612051400 done date:2612051401 stat:DELIVRD err:000",
                    ),
                ),
                Tlv::octet_string(tlv_tag::NETWORK_ERROR_CODE, Bytes::from_static(&[0x03, 0x00, 0x1B])),
            ],
            ..Default::default()
        })),
    };
    let dec_dlr = roundtrip(&dlr_deliver);
    match dec_dlr.body {
        PduBody::DeliverSm(d) => {
            assert!(d.is_delivery_receipt());
            let parsed_mp = parse_dlr(d.effective_message_bytes(), None, None, None)
                .expect("message_payload DLR should parse");
            assert_eq!(parsed_mp.id.as_str(), "PAY-42");
            assert_eq!(parsed_mp.stat.as_str(), "DELIVRD");

            // Variable-length network_error_code (1, 2, 3, 4 bytes)
            for raw in [
                &[0x03][..],
                &[0x03, 0x01][..],
                &[0x03, 0x00, 0x1B][..],
                &[0x03, 0x00, 0x1B, 0xFF][..],
            ] {
                let nec = NetworkErrorCode::from_tlv(&Tlv::octet_string(
                    tlv_tag::NETWORK_ERROR_CODE,
                    Bytes::copy_from_slice(raw),
                ))
                .expect("network_error_code");
                assert_eq!(nec.network_type(), Some(0x03));
                if raw.len() >= 3 {
                    assert_eq!(nec.error_code_u16(), Some(0x001B));
                } else {
                    assert_eq!(nec.error_code_u16(), None);
                }
            }
        }
        other => panic!("unexpected body: {other:?}"),
    }

    // 4. Lenient decode of carrier submit_sm_resp with extra trailing NULs
    let mut raw = BytesMut::new();
    let msg_id = b"CARRIER-ID\0\0"; // non-standard extra trailing NUL
    let total_len = 16u32 + msg_id.len() as u32;
    raw.put_u32(total_len);
    raw.put_u32(u32::from(CommandId::SubmitSmResp));
    raw.put_u32(u32::from(CommandStatus::EsmeRok));
    raw.put_u32(99);
    raw.put_slice(msg_id);
    let mut codec = SmppCodec::default();
    let pdu = codec
        .decode(&mut raw)
        .expect("lenient decode")
        .expect("pdu");
    match pdu.body {
        PduBody::SubmitSmResp(sr) => assert_eq!(sr.message_id.as_str(), "CARRIER-ID"),
        other => panic!("unexpected body: {other:?}"),
    }
}
