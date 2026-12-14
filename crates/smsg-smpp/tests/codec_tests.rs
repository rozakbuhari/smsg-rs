use bytes::{BufMut, Bytes, BytesMut};
use chrono::{TimeZone, Utc};
use compact_str::CompactString;
use proptest::prelude::*;
use rusmpp::decode::DecodeWithLength as RusmppDecodeWithLength;
use rusmpp::encode::{Encode as RusmppEncode, Length as RusmppLength};
use smsg_core::{CustomTlv, TlvRule, TlvValueType};
use smsg_smpp::{
    BindRequest, BindResp, CancelSm, CodecError, CommandId, CommandStatus, DataSm, DeliverSm,
    DestinationAddress, Outbind, Pdu, PduBody, PduHeader, QuerySm, QuerySmResp, ReplaceSm,
    SmppCodec, SmppTime, SubmitMulti, SubmitMultiResp, SubmitSm, SubmitSmResp, Tlv, TlvError,
    UnsuccessSme, tlv_tag, validate_tlvs,
};
use std::time::Duration;
use tokio_util::codec::Decoder;

#[test]
fn rejects_invalid_command_length_on_4_byte_prefix_before_allocating() {
    let mut codec = SmppCodec::new(4096);

    for bad_len in [0u32, 1, 15, 4097, u32::MAX] {
        let mut buf = BytesMut::from(&bad_len.to_be_bytes()[..]);
        let err = codec.decode(&mut buf).unwrap_err();
        assert!(
            matches!(err, CodecError::InvalidCommandLength { length, max_frame: 4096 } if length == bad_len),
            "expected InvalidCommandLength for {bad_len}, got {err:?}"
        );
    }
}

#[test]
fn carrier_rule_1_consumes_trailing_padding_bytes() {
    let mut codec = SmppCodec::default();
    let pdu = Pdu::submit_sm_resp(CommandStatus::EsmeRok, 7, "MSG-123");
    let mut raw = BytesMut::from(codec.encode_to_bytes(&pdu).unwrap().as_ref());

    // Append 3 trailing padding bytes and update command_length.
    raw.extend_from_slice(&[0x00, 0x00, 0x00]);
    let new_len = raw.len() as u32;
    raw[0..4].copy_from_slice(&new_len.to_be_bytes());

    let decoded = codec.decode(&mut raw).unwrap().unwrap();
    assert!(raw.is_empty());
    assert_eq!(decoded, pdu);

    // Also test 6 trailing NUL padding bytes (>= 4 bytes).
    let mut raw2 = BytesMut::from(codec.encode_to_bytes(&pdu).unwrap().as_ref());
    raw2.extend_from_slice(&[0x00; 6]);
    let new_len2 = raw2.len() as u32;
    raw2[0..4].copy_from_slice(&new_len2.to_be_bytes());

    let decoded2 = codec.decode(&mut raw2).unwrap().unwrap();
    assert!(raw2.is_empty());
    assert_eq!(decoded2, pdu);
}

#[test]
fn carrier_rule_2_no_body_on_error_outbound_and_lenient_inbound() {
    let mut codec = SmppCodec::default();

    // Outbound bind_*_resp with non-OK status must emit 16-byte header only even if body is populated.
    let bind_err = Pdu::new(
        PduHeader::new(
            CommandId::BindTransceiverResp,
            CommandStatus::EsmeRinvpaswd,
            11,
        ),
        PduBody::BindResp(BindResp {
            system_id: CompactString::new("should-be-omitted"),
            tlvs: vec![Tlv::u8(tlv_tag::SC_INTERFACE_VERSION, 0x34)],
        }),
    );
    let wire = codec.encode_to_bytes(&bind_err).unwrap();
    assert_eq!(wire.len(), 16);

    // Outbound submit_sm_resp with non-OK status must emit 16-byte header only.
    let submit_err = Pdu::new(
        PduHeader::new(CommandId::SubmitSmResp, CommandStatus::EsmeRthrottled, 12),
        PduBody::SubmitSmResp(SubmitSmResp {
            message_id: CompactString::new("ignored"),
            tlvs: vec![],
        }),
    );
    let wire2 = codec.encode_to_bytes(&submit_err).unwrap();
    assert_eq!(wire2.len(), 16);

    // Inbound accepts non-OK submit_sm_resp WITHOUT body (16 bytes).
    let decoded_no_body = codec.decode_from_bytes(&wire2).unwrap().unwrap();
    assert_eq!(
        decoded_no_body.command_status(),
        CommandStatus::EsmeRthrottled
    );
    assert_eq!(decoded_no_body.body, PduBody::Empty);

    // Inbound also accepts non-OK submit_sm_resp WITH body (e.g. NUL message_id + congestion TLV).
    let mut with_body = BytesMut::new();
    with_body.put_u32(16 + 1 + 5);
    with_body.put_u32(CommandId::SUBMIT_SM_RESP);
    with_body.put_u32(CommandStatus::ESME_RTHROTTLED);
    with_body.put_u32(13);
    with_body.put_u8(0); // empty message_id
    with_body.put_u16(tlv_tag::CONGESTION_STATE);
    with_body.put_u16(1);
    with_body.put_u8(95);

    let decoded_with_body = codec.decode(&mut with_body).unwrap().unwrap();
    assert_eq!(
        decoded_with_body.command_status(),
        CommandStatus::EsmeRthrottled
    );
    assert_eq!(decoded_with_body.congestion_state(), Some(95));
}

#[test]
fn carrier_rule_3_full_unsigned_u32_sequence_numbers() {
    let mut codec = SmppCodec::default();
    for seq in [1u32, 0x7FFF_FFFF, 0x8000_0000, u32::MAX - 1, u32::MAX] {
        let pdu = Pdu::enquire_link(seq);
        let wire = codec.encode_to_bytes(&pdu).unwrap();
        let decoded = codec.decode_from_bytes(&wire).unwrap().unwrap();
        assert_eq!(decoded.sequence_number(), seq);
    }
}

#[test]
fn carrier_rule_4_preserves_unknown_command_id_and_status() {
    let mut codec = SmppCodec::default();
    let pdu = Pdu::new(
        PduHeader::new(
            CommandId::Other(0x0001_0099),
            CommandStatus::Other(0x0000_0444),
            55,
        ),
        PduBody::Raw(Bytes::from_static(b"vendor-payload")),
    );
    let wire = codec.encode_to_bytes(&pdu).unwrap();
    let decoded = codec.decode_from_bytes(&wire).unwrap().unwrap();
    assert_eq!(decoded, pdu);
}

#[test]
fn carrier_rule_5_6_7_8_deliver_sm_tlvs_network_error_subaddr_and_message_payload() {
    let mut codec = SmppCodec::default();
    let deliver = Pdu::deliver_sm(
        100,
        DeliverSm {
            source_addr: CompactString::new("628111"),
            destination_addr: CompactString::new("SMSG"),
            esm_class: 0x04,
            short_message: Bytes::new(), // empty -> fallback to message_payload TLV (rule #8)
            tlvs: vec![
                // Rule #5: optional TLVs on deliver_sm (0x000E, 0x0006, 0x0426)
                Tlv::u8(tlv_tag::SOURCE_NETWORK_TYPE, 1),
                Tlv::u8(tlv_tag::DEST_NETWORK_TYPE, 2),
                Tlv::u8(tlv_tag::MORE_MESSAGES_TO_SEND, 1),
                // Rule #6: variable-length network_error_code (5 bytes instead of standard 3)
                Tlv::new(
                    tlv_tag::NETWORK_ERROR_CODE,
                    Bytes::from_static(&[3, 0, 1, 0xAA, 0xBB]),
                ),
                // Rule #7: unknown subaddress type tag preserved raw
                Tlv::new(
                    tlv_tag::SOURCE_SUBADDRESS,
                    Bytes::from_static(&[0xFE, 0x11, 0x22]),
                ),
                // Rule #8: message_payload TLV
                Tlv::octet_string(
                    tlv_tag::MESSAGE_PAYLOAD,
                    Bytes::from_static(b"long payload body"),
                ),
                Tlv::c_octet_string(tlv_tag::RECEIPTED_MESSAGE_ID, "abc-999"),
                Tlv::u8(tlv_tag::MESSAGE_STATE, 2),
            ],
            ..Default::default()
        },
    );

    let wire = codec.encode_to_bytes(&deliver).unwrap();
    let decoded = codec.decode_from_bytes(&wire).unwrap().unwrap();
    assert_eq!(decoded, deliver);
    assert_eq!(
        decoded.effective_message_bytes(),
        Some(&b"long payload body"[..])
    );
    assert_eq!(decoded.receipted_message_id().as_deref(), Some("abc-999"));
    assert_eq!(decoded.message_state(), Some(2));
    let nec = decoded.network_error_code().unwrap();
    assert_eq!(nec.raw.as_ref(), &[3, 0, 1, 0xAA, 0xBB]);
    assert_eq!(nec.network_type(), Some(3));
    assert_eq!(nec.error_code_u16(), Some(1));
    assert_eq!(
        decoded
            .find_tlv(tlv_tag::SOURCE_SUBADDRESS)
            .unwrap()
            .value
            .as_ref(),
        &[0xFE, 0x11, 0x22]
    );
}

#[test]
fn carrier_rule_9_generic_nack_seq_zero_vs_nonzero() {
    let mut codec = SmppCodec::default();
    let session_nack = Pdu::generic_nack(CommandStatus::EsmeRinvcmdlen, 0);
    let seq_nack = Pdu::generic_nack(CommandStatus::EsmeRinvcmdid, 77);

    let w0 = codec.encode_to_bytes(&session_nack).unwrap();
    let d0 = codec.decode_from_bytes(&w0).unwrap().unwrap();
    let w1 = codec.encode_to_bytes(&seq_nack).unwrap();
    let d1 = codec.decode_from_bytes(&w1).unwrap().unwrap();

    assert!(d0.is_session_level_nack());
    assert!(!d0.is_sequence_nack());
    assert!(!d1.is_session_level_nack());
    assert!(d1.is_sequence_nack());
}

#[test]
fn roundtrip_all_smpp_v34_pdus() {
    let mut codec = SmppCodec::default();
    let pdus = vec![
        Pdu::bind_request(
            CommandId::BindTransceiver,
            1,
            BindRequest {
                system_id: CompactString::new("esme1"),
                password: CompactString::new("secret"),
                system_type: CompactString::new("SMPP"),
                interface_version: 0x34,
                addr_ton: 1,
                addr_npi: 1,
                address_range: CompactString::new("628*"),
            },
        ),
        Pdu::outbind(
            2,
            Outbind {
                system_id: CompactString::new("smsc"),
                password: CompactString::new("pw"),
            },
        ),
        Pdu::data_sm(
            3,
            DataSm {
                source_addr: CompactString::new("SRC"),
                destination_addr: CompactString::new("DST"),
                tlvs: vec![Tlv::octet_string(
                    tlv_tag::MESSAGE_PAYLOAD,
                    Bytes::from_static(b"hi"),
                )],
                ..Default::default()
            },
        ),
        Pdu::new(
            PduHeader::new(CommandId::QuerySm, CommandStatus::EsmeRok, 4),
            PduBody::QuerySm(QuerySm {
                message_id: CompactString::new("m1"),
                source_addr_ton: 1,
                source_addr_npi: 1,
                source_addr: CompactString::new("SRC"),
            }),
        ),
        Pdu::new(
            PduHeader::new(CommandId::QuerySmResp, CommandStatus::EsmeRok, 4),
            PduBody::QuerySmResp(QuerySmResp {
                message_id: CompactString::new("m1"),
                final_date: CompactString::new("261205070000000+"),
                message_state: 2,
                error_code: 0,
            }),
        ),
        Pdu::new(
            PduHeader::new(CommandId::CancelSm, CommandStatus::EsmeRok, 5),
            PduBody::CancelSm(CancelSm {
                service_type: CompactString::new("CMT"),
                message_id: CompactString::new("m1"),
                source_addr_ton: 1,
                source_addr_npi: 1,
                source_addr: CompactString::new("SRC"),
                dest_addr_ton: 1,
                dest_addr_npi: 1,
                destination_addr: CompactString::new("DST"),
            }),
        ),
        Pdu::new(
            PduHeader::new(CommandId::ReplaceSm, CommandStatus::EsmeRok, 6),
            PduBody::ReplaceSm(Box::new(ReplaceSm {
                message_id: CompactString::new("m1"),
                source_addr: CompactString::new("SRC"),
                short_message: Bytes::from_static(b"updated"),
                ..Default::default()
            })),
        ),
        Pdu::new(
            PduHeader::new(CommandId::SubmitMulti, CommandStatus::EsmeRok, 7),
            PduBody::SubmitMulti(Box::new(SubmitMulti {
                source_addr: CompactString::new("SRC"),
                dest_addresses: vec![
                    DestinationAddress::SmeAddress {
                        dest_addr_ton: 1,
                        dest_addr_npi: 1,
                        destination_addr: CompactString::new("628111"),
                    },
                    DestinationAddress::DistributionList {
                        dl_name: CompactString::new("vip_list"),
                    },
                ],
                short_message: Bytes::from_static(b"broadcast"),
                ..Default::default()
            })),
        ),
        Pdu::new(
            PduHeader::new(CommandId::SubmitMultiResp, CommandStatus::EsmeRok, 7),
            PduBody::SubmitMultiResp(SubmitMultiResp {
                message_id: CompactString::new("m-multi"),
                unsuccess_smes: vec![UnsuccessSme {
                    dest_addr_ton: 1,
                    dest_addr_npi: 1,
                    destination_addr: CompactString::new("628999"),
                    error_status_code: CommandStatus::EsmeRinvdstadr,
                }],
            }),
        ),
    ];

    for pdu in pdus {
        let wire = codec.encode_to_bytes(&pdu).unwrap();
        let decoded = codec.decode_from_bytes(&wire).unwrap().unwrap();
        assert_eq!(decoded, pdu);
    }
}

#[test]
fn smpp_time_parse_format_and_conversions() {
    let abs = SmppTime::parse("261205143015528+").unwrap();
    assert_eq!(abs.to_smpp_string(), "261205143015528+");
    let utc = abs.to_utc().unwrap();
    // 14:30:15.5 +07:00 (28 quarter hours) = 07:30:15.5 UTC
    assert_eq!(
        utc,
        Utc.with_ymd_and_hms(2026, 12, 5, 7, 30, 15).unwrap() + chrono::Duration::milliseconds(500)
    );

    let rel = SmppTime::from_relative_duration(Duration::from_secs(90_061));
    assert_eq!(rel.to_smpp_string(), "000001010101000R");
    assert_eq!(
        rel.to_relative_duration(),
        Some(Duration::from_secs(90_061))
    );

    assert!(SmppTime::parse("short").is_err());
    assert!(SmppTime::parse("261305143015500+").is_err()); // invalid month 13
    assert!(SmppTime::parse("261205143015500X").is_err()); // invalid direction
}

#[test]
fn custom_tlv_encoding_and_rule_validation() {
    let c1 = CustomTlv {
        tag: 0x1400,
        value_type: TlvValueType::Int2,
        value: Bytes::copy_from_slice(&42u16.to_be_bytes()),
    };
    let c2 = CustomTlv {
        tag: 0x1401,
        value_type: TlvValueType::COctetString,
        value: Bytes::from_static(b"PROMO"), // auto NUL-terminated
    };
    let t1 = Tlv::from_custom(&c1).unwrap();
    let t2 = Tlv::from_custom(&c2).unwrap();
    assert_eq!(t2.value.as_ref(), b"PROMO\0");

    let rules = vec![
        TlvRule {
            tag: 0x1400,
            value_type: TlvValueType::Int2,
            max_length: Some(2),
            required: true,
        },
        TlvRule {
            tag: 0x1401,
            value_type: TlvValueType::COctetString,
            max_length: Some(10),
            required: true,
        },
    ];
    assert!(validate_tlvs(&[t1.clone(), t2.clone()], &rules).is_ok());

    // Missing required TLV fails
    assert_eq!(
        validate_tlvs(&[t1], &rules),
        Err(TlvError::MissingRequired { tag: 0x1401 })
    );
}

#[test]
fn differential_codec_against_rusmpp_0_4() {
    let mut codec = SmppCodec::default();

    // 1. Encode with smsg-smpp -> decode with rusmpp 0.4
    let our_submit = Pdu::submit_sm(
        12345,
        SubmitSm {
            service_type: CompactString::new("CMT"),
            source_addr_ton: 5,
            source_addr_npi: 0,
            source_addr: CompactString::new("SENDER"),
            dest_addr_ton: 1,
            dest_addr_npi: 1,
            destination_addr: CompactString::new("628123456789"),
            esm_class: 0x03,
            protocol_id: 0,
            priority_flag: 1,
            registered_delivery: 1,
            data_coding: 0,
            short_message: Bytes::from_static(b"Hello from smsg-smpp!"),
            ..Default::default()
        },
    );
    let our_wire = codec.encode_to_bytes(&our_submit).unwrap();

    // rusmpp::Command::decode expects the bytes AFTER the 4-byte command_length prefix.
    let mut rusmpp_in = BytesMut::from(&our_wire[4..]);
    let body_len = rusmpp_in.len();
    let (rusmpp_cmd, consumed) =
        <rusmpp::Command as RusmppDecodeWithLength>::decode(&mut rusmpp_in, body_len)
            .expect("rusmpp decode");
    assert_eq!(consumed, body_len);
    assert_eq!(rusmpp_cmd.sequence_number(), 12345);
    match rusmpp_cmd.pdu() {
        Some(rusmpp::Pdu::SubmitSm(sm)) => {
            assert_eq!(sm.source_addr.as_str(), "SENDER");
            assert_eq!(sm.destination_addr.as_str(), "628123456789");
            assert_eq!(sm.short_message().as_ref(), b"Hello from smsg-smpp!");
        }
        other => panic!("unexpected rusmpp PDU: {other:?}"),
    }

    // 2. Re-encode with rusmpp 0.4 -> decode with smsg-smpp and verify exact equality!
    let mut rusmpp_buf = vec![0u8; rusmpp_cmd.length()];
    let written = rusmpp_cmd.encode(&mut rusmpp_buf);
    assert_eq!(written, rusmpp_buf.len());
    let mut framed = BytesMut::with_capacity(4 + written);
    framed.put_u32((4 + written) as u32);
    framed.put_slice(&rusmpp_buf);

    let decoded_back = codec.decode(&mut framed).unwrap().unwrap();
    assert_eq!(decoded_back, our_submit);
}

proptest! {
    #[test]
    fn decoder_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut codec = SmppCodec::default();
        let mut buf = BytesMut::from(data.as_slice());
        let _ = codec.decode(&mut buf);
    }
}

#[test]
fn encode_truncates_dst_on_any_encode_body_error() {
    use tokio_util::codec::Encoder;
    let mut codec = SmppCodec::default();

    let bad_pdus: Vec<Pdu> = vec![
        // ShortMessageTooLong (255 > 254)
        Pdu::submit_sm(
            1,
            SubmitSm {
                short_message: Bytes::from(vec![b'A'; 255]),
                ..Default::default()
            },
        ),
        // EmbeddedNulInCString
        Pdu::submit_sm(
            2,
            SubmitSm {
                source_addr: CompactString::new("BAD\0SRC"),
                ..Default::default()
            },
        ),
        // TlvTooLong (> 65535)
        Pdu::submit_sm(
            3,
            SubmitSm {
                tlvs: vec![Tlv::octet_string(
                    tlv_tag::MESSAGE_PAYLOAD,
                    Bytes::from(vec![b'X'; 70_000]),
                )],
                ..Default::default()
            },
        ),
        // MismatchedBody (Empty on request PDU)
        Pdu::new(
            PduHeader::new(CommandId::SubmitSm, CommandStatus::EsmeRok, 4),
            PduBody::Empty,
        ),
        // TooManyDestinations (255 > 254)
        Pdu::new(
            PduHeader::new(CommandId::SubmitMulti, CommandStatus::EsmeRok, 5),
            PduBody::SubmitMulti(Box::new(SubmitMulti {
                dest_addresses: (0..255)
                    .map(|i| DestinationAddress::SmeAddress {
                        dest_addr_ton: 1,
                        dest_addr_npi: 1,
                        destination_addr: CompactString::from(format!("628{i:06}")),
                    })
                    .collect(),
                ..Default::default()
            })),
        ),
    ];

    for bad in &bad_pdus {
        let mut buf = BytesMut::from(&b"EXISTING-VALID-BYTES"[..]);
        assert!(
            codec.encode(bad, &mut buf).is_err(),
            "expected encode error for {bad:?}"
        );
        assert_eq!(
            buf.as_ref(),
            b"EXISTING-VALID-BYTES",
            "dst must be truncated back to start on encode error"
        );
    }
}

#[test]
fn put_cstring_rejects_embedded_nul_in_all_string_fields() {
    let mut codec = SmppCodec::default();
    let cases = vec![
        Pdu::submit_sm(
            1,
            SubmitSm {
                service_type: CompactString::new("CM\0T"),
                ..Default::default()
            },
        ),
        Pdu::submit_sm(
            2,
            SubmitSm {
                source_addr: CompactString::new("SRC\0INJECT"),
                ..Default::default()
            },
        ),
        Pdu::submit_sm(
            3,
            SubmitSm {
                destination_addr: CompactString::new("628\x00123"),
                ..Default::default()
            },
        ),
        Pdu::submit_sm(
            4,
            SubmitSm {
                validity_period: CompactString::new("0000\0R"),
                ..Default::default()
            },
        ),
        Pdu::bind_request(
            CommandId::BindTransceiver,
            5,
            BindRequest {
                system_id: CompactString::new("es\0me"),
                ..Default::default()
            },
        ),
    ];
    for pdu in cases {
        let err = codec.encode_to_bytes(&pdu).unwrap_err();
        assert!(
            matches!(err, CodecError::EmbeddedNulInCString),
            "expected EmbeddedNulInCString, got {err:?}"
        );
    }
}

#[test]
fn sm_length_cap_254_submit_multi_cap_254_and_reject_empty_request_bodies() {
    let mut codec = SmppCodec::default();

    // Exactly 254 bytes succeeds; 255 fails with ShortMessageTooLong(255).
    let ok_sm = Pdu::submit_sm(
        1,
        SubmitSm {
            short_message: Bytes::from(vec![b'A'; 254]),
            ..Default::default()
        },
    );
    assert!(codec.encode_to_bytes(&ok_sm).is_ok());

    for bad_pdu in [
        Pdu::submit_sm(
            2,
            SubmitSm {
                short_message: Bytes::from(vec![b'A'; 255]),
                ..Default::default()
            },
        ),
        Pdu::deliver_sm(
            3,
            DeliverSm {
                short_message: Bytes::from(vec![b'A'; 255]),
                ..Default::default()
            },
        ),
        Pdu::new(
            PduHeader::new(CommandId::ReplaceSm, CommandStatus::EsmeRok, 4),
            PduBody::ReplaceSm(Box::new(ReplaceSm {
                short_message: Bytes::from(vec![b'A'; 255]),
                ..Default::default()
            })),
        ),
        Pdu::new(
            PduHeader::new(CommandId::SubmitMulti, CommandStatus::EsmeRok, 5),
            PduBody::SubmitMulti(Box::new(SubmitMulti {
                short_message: Bytes::from(vec![b'A'; 255]),
                ..Default::default()
            })),
        ),
    ] {
        assert!(matches!(
            codec.encode_to_bytes(&bad_pdu),
            Err(CodecError::ShortMessageTooLong(255))
        ));
    }

    // SubmitMulti / SubmitMultiResp: 254 allowed, 255 rejected with TooManyDestinations(255).
    let make_dests = |n: usize| -> Vec<DestinationAddress> {
        (0..n)
            .map(|i| DestinationAddress::SmeAddress {
                dest_addr_ton: 1,
                dest_addr_npi: 1,
                destination_addr: CompactString::from(format!("628{i:04}")),
            })
            .collect()
    };
    let ok_multi = Pdu::new(
        PduHeader::new(CommandId::SubmitMulti, CommandStatus::EsmeRok, 6),
        PduBody::SubmitMulti(Box::new(SubmitMulti {
            dest_addresses: make_dests(254),
            ..Default::default()
        })),
    );
    assert!(codec.encode_to_bytes(&ok_multi).is_ok());

    let bad_multi = Pdu::new(
        PduHeader::new(CommandId::SubmitMulti, CommandStatus::EsmeRok, 7),
        PduBody::SubmitMulti(Box::new(SubmitMulti {
            dest_addresses: make_dests(255),
            ..Default::default()
        })),
    );
    assert!(matches!(
        codec.encode_to_bytes(&bad_multi),
        Err(CodecError::TooManyDestinations(255))
    ));

    let make_unsuccess = |n: usize| -> Vec<UnsuccessSme> {
        (0..n)
            .map(|i| UnsuccessSme {
                dest_addr_ton: 1,
                dest_addr_npi: 1,
                destination_addr: CompactString::from(format!("628{i:04}")),
                error_status_code: CommandStatus::EsmeRinvdstadr,
            })
            .collect()
    };
    let ok_multi_resp = Pdu::new(
        PduHeader::new(CommandId::SubmitMultiResp, CommandStatus::EsmeRok, 8),
        PduBody::SubmitMultiResp(SubmitMultiResp {
            message_id: CompactString::new("m1"),
            unsuccess_smes: make_unsuccess(254),
        }),
    );
    assert!(codec.encode_to_bytes(&ok_multi_resp).is_ok());

    let bad_multi_resp = Pdu::new(
        PduHeader::new(CommandId::SubmitMultiResp, CommandStatus::EsmeRok, 9),
        PduBody::SubmitMultiResp(SubmitMultiResp {
            message_id: CompactString::new("m1"),
            unsuccess_smes: make_unsuccess(255),
        }),
    );
    assert!(matches!(
        codec.encode_to_bytes(&bad_multi_resp),
        Err(CodecError::TooManyDestinations(255))
    ));

    // Request PDUs with mandatory bodies must reject PduBody::Empty with MismatchedBody.
    for cmd in [
        CommandId::BindReceiver,
        CommandId::BindTransmitter,
        CommandId::BindTransceiver,
        CommandId::Outbind,
        CommandId::SubmitSm,
        CommandId::DeliverSm,
        CommandId::DataSm,
        CommandId::QuerySm,
        CommandId::CancelSm,
        CommandId::ReplaceSm,
        CommandId::SubmitMulti,
        CommandId::AlertNotification,
    ] {
        let pdu = Pdu::new(
            PduHeader::new(cmd, CommandStatus::EsmeRok, 10),
            PduBody::Empty,
        );
        assert!(
            matches!(
                codec.encode_to_bytes(&pdu),
                Err(CodecError::MismatchedBody { command_id }) if command_id == cmd
            ),
            "expected MismatchedBody for {cmd} with PduBody::Empty"
        );
    }
}

#[test]
fn is_delivery_receipt_recognizes_intermediate_notifications() {
    let dlr_standard = DeliverSm {
        esm_class: 0x04,
        ..Default::default()
    };
    assert!(dlr_standard.is_delivery_receipt());
    assert!(!dlr_standard.is_intermediate_notification());

    let dlr_intermediate = DeliverSm {
        esm_class: 0x20,
        ..Default::default()
    };
    assert!(dlr_intermediate.is_delivery_receipt());
    assert!(dlr_intermediate.is_intermediate_notification());

    let dlr_intermediate_udhi = DeliverSm {
        esm_class: 0x60,
        ..Default::default()
    };
    assert!(dlr_intermediate_udhi.is_delivery_receipt());
    assert!(dlr_intermediate_udhi.is_intermediate_notification());

    let normal_mo = DeliverSm {
        esm_class: 0x40,
        ..Default::default()
    };
    assert!(!normal_mo.is_delivery_receipt());
    assert!(!normal_mo.is_intermediate_notification());

    let data_intermediate = DataSm {
        esm_class: 0x20,
        ..Default::default()
    };
    assert!(data_intermediate.is_delivery_receipt());
    assert!(data_intermediate.is_intermediate_notification());
}

#[test]
fn decode_tlvs_rejects_dos_zero_tlv_flood_fast_and_preserves_zero_padding() {
    use smsg_smpp::{MAX_TLVS_PER_PDU, decode_frame, decode_frame_annotated};
    use std::time::Instant;

    // Build a valid minimal submit_sm frame as prefix.
    let base = Pdu::submit_sm(42, SubmitSm::default());
    let mut base_bytes = SmppCodec::default()
        .encode_to_bytes(&base)
        .expect("encode base")
        .to_vec();

    // 1. Adversarial 64 KiB PDU: ~16,000 zero-length TLVs (00 00 00 00) + trailing 0x01.
    // Previously triggered O(N^2) ~536M byte scans and ~16k TLV allocations.
    let mut dos_frame = base_bytes.clone();
    let max_tlvs_to_append = (65_530 - dos_frame.len()) / 4;
    assert!(max_tlvs_to_append > MAX_TLVS_PER_PDU * 10);
    dos_frame.resize(dos_frame.len() + max_tlvs_to_append * 4, 0u8);
    dos_frame.push(0x01);
    let len_be = (dos_frame.len() as u32).to_be_bytes();
    dos_frame[0..4].copy_from_slice(&len_be);

    let t0 = Instant::now();
    let mut dos_buf = BytesMut::from(dos_frame.as_slice());
    let err = decode_frame(&mut dos_buf).unwrap_err();
    let elapsed_codec = t0.elapsed();
    assert!(
        matches!(err, CodecError::TooManyTlvs { max } if max == MAX_TLVS_PER_PDU),
        "expected TooManyTlvs, got {err:?}"
    );
    assert!(
        elapsed_codec.as_millis() < 200,
        "decode_frame took too long ({elapsed_codec:?}); O(N^2) regression"
    );

    let t1 = Instant::now();
    let ann = decode_frame_annotated(&dos_frame);
    let elapsed_inspect = t1.elapsed();
    assert!(
        ann.parse_error
            .as_deref()
            .is_some_and(|msg| msg.contains("optional TLVs")),
        "expected TooManyTlvs parse_error from annotated decoder, got {:?}",
        ann.parse_error
    );
    assert!(
        elapsed_inspect.as_millis() < 200,
        "decode_frame_annotated took too long ({elapsed_inspect:?}); O(N^2) regression"
    );

    // 2. Boundary: exactly MAX_TLVS_PER_PDU TLVs + 1 KiB trailing all-zero padding succeeds.
    let mut ok_frame = base_bytes.clone();
    for i in 0..MAX_TLVS_PER_PDU {
        let tag = 0x1400u16.wrapping_add(i as u16);
        ok_frame.extend_from_slice(&tag.to_be_bytes());
        ok_frame.extend_from_slice(&0u16.to_be_bytes());
    }
    ok_frame.resize(ok_frame.len() + 1024, 0u8);
    let ok_len = (ok_frame.len() as u32).to_be_bytes();
    ok_frame[0..4].copy_from_slice(&ok_len);

    let mut ok_buf = BytesMut::from(ok_frame.as_slice());
    let decoded = decode_frame(&mut ok_buf)
        .expect("MAX_TLVS_PER_PDU + zero pad")
        .expect("complete frame");
    assert_eq!(decoded.tlvs().len(), MAX_TLVS_PER_PDU);
    let annotated = decode_frame_annotated(&ok_frame);
    assert!(
        annotated.parse_error.is_none(),
        "unexpected annotated error: {:?}",
        annotated.parse_error
    );
    assert_eq!(annotated.tlvs.len(), MAX_TLVS_PER_PDU);

    // 3. MAX_TLVS_PER_PDU + 1 non-zero TLVs fails with TooManyTlvs.
    for i in 0..=MAX_TLVS_PER_PDU {
        let tag = 0x1400u16.wrapping_add(i as u16);
        base_bytes.extend_from_slice(&tag.to_be_bytes());
        base_bytes.extend_from_slice(&0u16.to_be_bytes());
    }
    let over_len = (base_bytes.len() as u32).to_be_bytes();
    base_bytes[0..4].copy_from_slice(&over_len);
    let mut over_buf = BytesMut::from(base_bytes.as_slice());
    let over_err = decode_frame(&mut over_buf).unwrap_err();
    assert!(
        matches!(over_err, CodecError::TooManyTlvs { max } if max == MAX_TLVS_PER_PDU),
        "expected TooManyTlvs at MAX+1, got {over_err:?}"
    );
}
