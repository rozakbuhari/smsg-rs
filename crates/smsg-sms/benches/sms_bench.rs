use bytes::Bytes;
use criterion::{Criterion, black_box, criterion_group, criterion_main};
use smsg_sms::{
    SplitMethod, encode_gsm0338_unpacked, encode_text, pack_septets, parse_dlr, split_sms,
};

fn bench_gsm7_encode(c: &mut Criterion) {
    let short_msg = "Hello from smsg-rs! Price: €42.50 [promo] @spektroom";
    let long_msg = short_msg.repeat(8);

    c.bench_function("gsm0338_encode_short", |b| {
        b.iter(|| encode_gsm0338_unpacked(black_box(short_msg), true).unwrap())
    });

    c.bench_function("gsm0338_encode_long", |b| {
        b.iter(|| encode_gsm0338_unpacked(black_box(&long_msg), true).unwrap())
    });

    let septets = encode_gsm0338_unpacked(short_msg, true).unwrap();
    c.bench_function("gsm0338_pack_septets_udh6", |b| {
        b.iter(|| pack_septets(black_box(&septets), 6))
    });
}

fn bench_split_sms(c: &mut Criterion) {
    let gsm_payload = encode_text(&"Hello € world! ".repeat(40), 0).unwrap();
    let ucs2_payload = encode_text(&"Привет 👋 世界 ".repeat(20), 8).unwrap();

    c.bench_function("split_gsm7_udh8", |b| {
        b.iter(|| {
            split_sms(
                black_box(gsm_payload.clone()),
                0,
                SplitMethod::Udh8,
                0x42,
                0x03,
                1,
                10,
            )
        })
    });

    c.bench_function("split_utf16be_sar", |b| {
        b.iter(|| {
            split_sms(
                black_box(ucs2_payload.clone()),
                8,
                SplitMethod::Sar,
                0x1234,
                0x00,
                1,
                10,
            )
        })
    });
}

fn bench_parse_dlr(c: &mut Criterion) {
    let raw = Bytes::from_static(
        b"id:1234567890 sub:001 dlvrd:001 submit date:2612050715 done date:2612050716 stat:DELIVRD err:000 text:Hello world",
    );

    c.bench_function("parse_dlr_standard", |b| {
        b.iter(|| parse_dlr(black_box(&raw), None, None, None).unwrap())
    });
}

criterion_group!(benches, bench_gsm7_encode, bench_split_sms, bench_parse_dlr);
criterion_main!(benches);
