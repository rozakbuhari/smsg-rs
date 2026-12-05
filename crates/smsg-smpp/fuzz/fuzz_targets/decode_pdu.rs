#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use smsg_smpp::SmppCodec;
use tokio_util::codec::Decoder;

fuzz_target!(|data: &[u8]| {
    let mut codec = SmppCodec::default();
    let mut buf = BytesMut::from(data);
    while let Ok(Some(_pdu)) = codec.decode(&mut buf) {}
});
