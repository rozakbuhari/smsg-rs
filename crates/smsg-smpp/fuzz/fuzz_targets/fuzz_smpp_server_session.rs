#![no_main]

use compact_str::CompactString;
use libfuzzer_sys::fuzz_target;
use smsg_core::BindMode;
use smsg_smpp::{
    BindAuthResult, BindRequest, SessionInfo, SmppServerConfig, SmppServerHandler,
    SmppServerRegistry, SmppServerStats, SubmitSm, SubmitSmOutcome, serve_connection,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

struct FuzzHandler;

impl SmppServerHandler for FuzzHandler {
    async fn authenticate_bind(
        &self,
        _req: &BindRequest,
        _mode: BindMode,
        _peer_addr: SocketAddr,
    ) -> BindAuthResult {
        BindAuthResult::Ok {
            uid: CompactString::new("fuzz"),
            max_bindings: Some(4),
        }
    }

    async fn on_submit_sm(&self, _session: &SessionInfo, _pdu: SubmitSm) -> SubmitSmOutcome {
        SubmitSmOutcome::Accepted {
            message_id: CompactString::new("fuzz-msg"),
            tlvs: Vec::new(),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

    rt.block_on(async move {
        let (mut client, server) = tokio::io::duplex(4096);
        let cfg = Arc::new(SmppServerConfig {
            bind_timeout: Duration::from_millis(50),
            pdu_read_timeout: Duration::from_millis(50),
            enquire_link_interval: Duration::from_secs(60),
            response_timeout: Duration::from_millis(50),
            inactivity_timeout: Duration::from_millis(50),
            ..Default::default()
        });
        let handler = Arc::new(FuzzHandler);
        let registry = Arc::new(SmppServerRegistry::new());
        let stats = Arc::new(SmppServerStats::new());
        let cancel = CancellationToken::new();
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);

        let srv_task = tokio::spawn(serve_connection(
            server, peer, cfg, handler, registry, stats, cancel, None,
        ));

        let _ = client.write_all(data).await;
        let _ = client.shutdown().await;
        let _ = tokio::time::timeout(Duration::from_millis(200), srv_task).await;
    });
});
