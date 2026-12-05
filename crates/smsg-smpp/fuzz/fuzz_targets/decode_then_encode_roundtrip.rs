#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use smsg_smpp::SmppCodec;
use tokio_util::codec::{Decoder, Encoder};

fuzz_target!(|data: &[u8]| {
    let mut codec = SmppCodec::default();
    let mut buf = BytesMut::from(data);
    while let Ok(Some(pdu)) = codec.decode(&mut buf) {
        let mut reencoded = BytesMut::new();
        if codec.encode(&pdu, &mut reencoded).is_ok() {
            let mut redecoded_buf = reencoded.clone();
            if let Ok(Some(redecoded)) = codec.decode(&mut redecoded_buf) {
                assert_eq!(pdu.header, redecoded.header);
            }
        }
    }
});
