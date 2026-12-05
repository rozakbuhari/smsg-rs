use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use criterion::{BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main};
use smsg_smpp::{CommandStatus, DeliverSm, Pdu, SmppCodec, SubmitSm, Tlv, tlv_tag};
use tokio_util::codec::{Decoder, Encoder};

fn sample_submit_sm() -> Pdu {
    Pdu::submit_sm(
        42,
        SubmitSm {
            service_type: CompactString::new("CMT"),
            source_addr_ton: 5,
            source_addr_npi: 0,
            source_addr: CompactString::new("SPEKTROOM"),
            dest_addr_ton: 1,
            dest_addr_npi: 1,
            destination_addr: CompactString::new("6281234567890"),
            esm_class: 0x03,
            protocol_id: 0,
            priority_flag: 1,
            schedule_delivery_time: CompactString::default(),
            validity_period: CompactString::new("000001000000000R"),
            registered_delivery: 1,
            replace_if_present_flag: 0,
            data_coding: 0,
            sm_default_msg_id: 0,
            short_message: Bytes::from_static(
                b"Your OTP verification code is 847291. Valid for 5 minutes.",
            ),
            tlvs: vec![
                Tlv::u16(tlv_tag::SAR_MSG_REF_NUM, 7),
                Tlv::u8(tlv_tag::SAR_TOTAL_SEGMENTS, 1),
                Tlv::u8(tlv_tag::SAR_SEGMENT_SEQNUM, 1),
            ],
        },
    )
}

fn sample_deliver_sm_dlr() -> Pdu {
    Pdu::deliver_sm(
        99,
        DeliverSm {
            source_addr_ton: 1,
            source_addr_npi: 1,
            source_addr: CompactString::new("6281234567890"),
            dest_addr_ton: 5,
            dest_addr_npi: 0,
            destination_addr: CompactString::new("SPEKTROOM"),
            esm_class: 0x04,
            short_message: Bytes::from_static(
                b"id:1234567890 sub:001 dlvrd:001 submit date:2612050700 done date:2612050701 stat:DELIVRD err:000 text:Your OTP",
            ),
            tlvs: vec![
                Tlv::c_octet_string(tlv_tag::RECEIPTED_MESSAGE_ID, "1234567890"),
                Tlv::u8(tlv_tag::MESSAGE_STATE, 2),
                Tlv::new(tlv_tag::NETWORK_ERROR_CODE, Bytes::from_static(&[3, 0, 0])),
            ],
            ..Default::default()
        },
    )
}

fn bench_codec(c: &mut Criterion) {
    let mut codec = SmppCodec::default();
    let submit = sample_submit_sm();
    let deliver = sample_deliver_sm_dlr();
    let resp = Pdu::submit_sm_resp(CommandStatus::EsmeRok, 42, "msg-01945f2c-1234");

    let submit_wire = codec.encode_to_bytes(&submit).unwrap();
    let deliver_wire = codec.encode_to_bytes(&deliver).unwrap();
    let resp_wire = codec.encode_to_bytes(&resp).unwrap();

    let mut group = c.benchmark_group("smpp_codec");

    group.throughput(Throughput::Bytes(submit_wire.len() as u64));
    group.bench_function(BenchmarkId::new("encode", "submit_sm"), |b| {
        let mut buf = BytesMut::with_capacity(256);
        b.iter(|| {
            buf.clear();
            codec.encode(black_box(&submit), &mut buf).unwrap();
            black_box(buf.len())
        });
    });

    group.bench_function(BenchmarkId::new("decode", "submit_sm"), |b| {
        b.iter(|| {
            let mut buf = BytesMut::from(submit_wire.as_ref());
            let pdu = codec.decode(&mut buf).unwrap().unwrap();
            black_box(pdu)
        });
    });

    group.throughput(Throughput::Bytes(deliver_wire.len() as u64));
    group.bench_function(BenchmarkId::new("decode", "deliver_sm_dlr"), |b| {
        b.iter(|| {
            let mut buf = BytesMut::from(deliver_wire.as_ref());
            let pdu = codec.decode(&mut buf).unwrap().unwrap();
            black_box(pdu)
        });
    });

    group.throughput(Throughput::Bytes(resp_wire.len() as u64));
    group.bench_function(BenchmarkId::new("encode", "submit_sm_resp"), |b| {
        let mut buf = BytesMut::with_capacity(64);
        b.iter(|| {
            buf.clear();
            codec.encode(black_box(&resp), &mut buf).unwrap();
            black_box(buf.len())
        });
    });

    group.finish();
}

criterion_group!(benches, bench_codec);
criterion_main!(benches);
