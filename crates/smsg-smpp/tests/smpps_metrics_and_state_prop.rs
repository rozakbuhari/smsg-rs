use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use proptest::prelude::*;
use smsg_core::BindMode;
use smsg_smpp::{
    BindAuthResult, BindRequest, CommandId, CommandStatus, DataSm, DeliverSm, Pdu, SessionInfo,
    SmppCodec, SmppServerConfig, SmppServerHandler, SmppServerRegistry, SmppServerStats, SubmitSm,
    SubmitSmOutcome, serve_connection,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct MetricsHandler {
    throttle: AtomicBool,
}

impl SmppServerHandler for MetricsHandler {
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

    async fn on_submit_sm(&self, _session: &SessionInfo, _pdu: SubmitSm) -> SubmitSmOutcome {
        if self.throttle.swap(false, Ordering::AcqRel) {
            SubmitSmOutcome::Rejected {
                status: CommandStatus::EsmeRthrottled,
                fatal_disconnect: false,
            }
        } else {
            SubmitSmOutcome::Accepted {
                message_id: CompactString::new("m-ok"),
                tlvs: Vec::new(),
            }
        }
    }
}

fn test_peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 45000)
}

async fn write_pdu<S: AsyncWrite + Unpin>(stream: &mut S, pdu: &Pdu) -> bool {
    let mut codec = SmppCodec::default();
    let mut buf = BytesMut::new();
    codec.encode(pdu, &mut buf).unwrap();
    if stream.write_all(&buf).await.is_err() {
        return false;
    }
    stream.flush().await.is_ok()
}

async fn read_pdu<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut BytesMut) -> Option<Pdu> {
    let mut codec = SmppCodec::default();
    let mut scratch = [0u8; 4096];
    loop {
        if let Some(pdu) = codec.decode(buf).ok()? {
            return Some(pdu);
        }
        let n = stream.read(&mut scratch).await.ok()?;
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
async fn stats_never_double_decrement_on_unbind_plus_close_or_leak_on_rst_and_errors() {
    let cfg = Arc::new(SmppServerConfig::default());
    let handler = Arc::new(MetricsHandler::default());
    let registry = Arc::new(SmppServerRegistry::default());
    let stats = Arc::new(SmppServerStats::default());
    let cancel = CancellationToken::new();

    // 1. Bind TX, submit ok + throttled + default on_data_sm rejection, enquire_link, unbind + close
    {
        let (mut c, s) = tokio::io::duplex(8192);
        let srv = tokio::spawn(serve_connection(
            s,
            test_peer(),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        let mut rbuf = BytesMut::new();
        assert!(
            write_pdu(
                &mut c,
                &bind_pdu(CommandId::BindTransmitter, 1, "u_metrics")
            )
            .await
        );
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRok
        );
        let ustats = registry.user_stats("u_metrics");
        assert_eq!(ustats.total_bound(), 1);
        assert_eq!(stats.bound_tx_count.load(Ordering::Relaxed), 1);

        // Submit OK
        assert!(write_pdu(&mut c, &Pdu::submit_sm(2, SubmitSm::default())).await);
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRok
        );

        // Submit throttled
        handler.throttle.store(true, Ordering::Release);
        assert!(write_pdu(&mut c, &Pdu::submit_sm(3, SubmitSm::default())).await);
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRthrottled
        );

        // Default on_data_sm returns ESME_RINVCMDID
        assert!(write_pdu(&mut c, &Pdu::data_sm(4, DataSm::default())).await);
        let dr = read_pdu(&mut c, &mut rbuf).await.unwrap();
        assert_eq!(dr.command_id(), CommandId::DataSmResp);
        assert_eq!(dr.command_status(), CommandStatus::EsmeRinvcmdid);

        // EnquireLink
        assert!(write_pdu(&mut c, &Pdu::enquire_link(5)).await);
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRok
        );

        // Clean unbind followed immediately by TCP drop -> must NOT double-decrement!
        assert!(write_pdu(&mut c, &Pdu::unbind(6)).await);
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_id(),
            CommandId::UnbindResp
        );
        drop(c);
        srv.await.unwrap();

        let snap = stats.snapshot();
        assert_eq!(snap.bound_tx_count, 0);
        assert_eq!(snap.bound_connections_count, 0);
        assert_eq!(snap.connected_count, 0);
        assert_eq!(snap.submit_sm_request_count, 2);
        assert_eq!(snap.submit_sm_count, 1);
        assert_eq!(snap.submit_sm_error_count, 1);
        assert_eq!(snap.throttled_error_count, 1);
        assert_eq!(snap.data_sm_request_count, 1);
        assert_eq!(snap.elink_count, 1);
        assert_eq!(ustats.total_bound(), 0);
        assert_eq!(ustats.submit_sm_request_count.load(Ordering::Relaxed), 2);
        assert_eq!(ustats.submit_sm_count.load(Ordering::Relaxed), 1);
        assert_eq!(ustats.submit_sm_error_count.load(Ordering::Relaxed), 1);
        assert_eq!(ustats.throttled_error_count.load(Ordering::Relaxed), 1);
        assert!(ustats.last_activity_unix.load(Ordering::Relaxed) > 0);
    }

    // 2. Bind RX, abrupt RST drop -> never leaks bound_rx_count
    {
        let (mut c, s) = tokio::io::duplex(8192);
        let srv = tokio::spawn(serve_connection(
            s,
            test_peer(),
            cfg.clone(),
            handler.clone(),
            registry.clone(),
            stats.clone(),
            cancel.clone(),
            None,
        ));
        let mut rbuf = BytesMut::new();
        assert!(write_pdu(&mut c, &bind_pdu(CommandId::BindReceiver, 1, "u_metrics")).await);
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRok
        );
        assert_eq!(stats.bound_rx_count.load(Ordering::Relaxed), 1);
        drop(c);
        srv.await.unwrap();
        assert_eq!(stats.bound_rx_count.load(Ordering::Relaxed), 0);
        assert_eq!(stats.bound_connections_count.load(Ordering::Relaxed), 0);
    }

    // 3. Bind TRX, protocol error (invalid command) -> never leaks bound_trx_count
    {
        let (mut c, s) = tokio::io::duplex(8192);
        let srv = tokio::spawn(serve_connection(
            s,
            test_peer(),
            cfg,
            handler,
            registry.clone(),
            stats.clone(),
            cancel,
            None,
        ));
        let mut rbuf = BytesMut::new();
        assert!(
            write_pdu(
                &mut c,
                &bind_pdu(CommandId::BindTransceiver, 1, "u_metrics")
            )
            .await
        );
        assert_eq!(
            read_pdu(&mut c, &mut rbuf).await.unwrap().command_status(),
            CommandStatus::EsmeRok
        );
        assert_eq!(stats.bound_trx_count.load(Ordering::Relaxed), 1);
        assert!(write_pdu(&mut c, &Pdu::deliver_sm(9, DeliverSm::default())).await);
        let _ = read_pdu(&mut c, &mut rbuf).await;
        drop(c);
        srv.await.unwrap();
        assert_eq!(stats.bound_trx_count.load(Ordering::Relaxed), 0);
        assert_eq!(stats.bound_connections_count.load(Ordering::Relaxed), 0);
        assert_eq!(stats.connected_count.load(Ordering::Relaxed), 0);
        assert_eq!(registry.user_stats("u_metrics").total_bound(), 0);
    }
}

#[derive(Debug, Clone)]
enum SessionOp {
    BindTx,
    BindRx,
    BindTrx,
    SubmitSm,
    DataSm,
    EnquireLink,
    DeliverPush,
    Unbind,
    DropSocket,
}

fn arb_op() -> impl Strategy<Value = SessionOp> {
    prop_oneof![
        Just(SessionOp::BindTx),
        Just(SessionOp::BindRx),
        Just(SessionOp::BindTrx),
        Just(SessionOp::SubmitSm),
        Just(SessionOp::DataSm),
        Just(SessionOp::EnquireLink),
        Just(SessionOp::DeliverPush),
        Just(SessionOp::Unbind),
        Just(SessionOp::DropSocket),
    ]
}

async fn run_op_sequence(ops: Vec<SessionOp>) {
    let cfg = Arc::new(SmppServerConfig {
        bind_timeout: Duration::from_secs(5),
        response_timeout: Duration::from_millis(50),
        ..Default::default()
    });
    let handler = Arc::new(MetricsHandler::default());
    let registry = Arc::new(SmppServerRegistry::new());
    let stats = Arc::new(SmppServerStats::new());
    let cancel = CancellationToken::new();

    let (client, server) = tokio::io::duplex(16 * 1024);
    let srv = tokio::spawn(serve_connection(
        server,
        test_peer(),
        cfg,
        handler,
        registry.clone(),
        stats.clone(),
        cancel,
        None,
    ));

    let mut client = Some(client);
    let mut rbuf = BytesMut::new();

    for (cur_seq, op) in (1u32..).zip(ops) {
        let Some(ref mut stream) = client else {
            break;
        };

        match op {
            SessionOp::BindTx => {
                if !write_pdu(
                    stream,
                    &bind_pdu(CommandId::BindTransmitter, cur_seq, "prop"),
                )
                .await
                {
                    client = None;
                    continue;
                }
                if read_pdu(stream, &mut rbuf).await.is_none() {
                    client = None;
                }
            }
            SessionOp::BindRx => {
                if !write_pdu(stream, &bind_pdu(CommandId::BindReceiver, cur_seq, "prop")).await {
                    client = None;
                    continue;
                }
                if read_pdu(stream, &mut rbuf).await.is_none() {
                    client = None;
                }
            }
            SessionOp::BindTrx => {
                if !write_pdu(
                    stream,
                    &bind_pdu(CommandId::BindTransceiver, cur_seq, "prop"),
                )
                .await
                {
                    client = None;
                    continue;
                }
                if read_pdu(stream, &mut rbuf).await.is_none() {
                    client = None;
                }
            }
            SessionOp::SubmitSm => {
                if !write_pdu(
                    stream,
                    &Pdu::submit_sm(
                        cur_seq,
                        SubmitSm {
                            short_message: Bytes::from_static(b"hi"),
                            ..Default::default()
                        },
                    ),
                )
                .await
                {
                    client = None;
                    continue;
                }
                if read_pdu(stream, &mut rbuf).await.is_none() {
                    client = None;
                }
            }
            SessionOp::DataSm => {
                if !write_pdu(stream, &Pdu::data_sm(cur_seq, DataSm::default())).await {
                    client = None;
                    continue;
                }
                if read_pdu(stream, &mut rbuf).await.is_none() {
                    client = None;
                }
            }
            SessionOp::EnquireLink => {
                if !write_pdu(stream, &Pdu::enquire_link(cur_seq)).await {
                    client = None;
                    continue;
                }
                if read_pdu(stream, &mut rbuf).await.is_none() {
                    client = None;
                }
            }
            SessionOp::DeliverPush => {
                let reg = registry.clone();
                let deliver_fut = tokio::spawn(async move {
                    reg.deliver_to_user("prop", DeliverSm::default(), Duration::from_millis(40))
                        .await
                });
                // If session is RX/TRX, server sends DeliverSm; ack it if it arrives promptly.
                if let Ok(Some(pdu)) =
                    tokio::time::timeout(Duration::from_millis(20), read_pdu(stream, &mut rbuf))
                        .await
                    && pdu.command_id() == CommandId::DeliverSm
                {
                    let _ = write_pdu(
                        stream,
                        &Pdu::deliver_sm_resp(CommandStatus::EsmeRok, pdu.sequence_number(), ""),
                    )
                    .await;
                }
                let _ = deliver_fut.await;
            }
            SessionOp::Unbind => {
                if !write_pdu(stream, &Pdu::unbind(cur_seq)).await {
                    client = None;
                    continue;
                }
                let _ = read_pdu(stream, &mut rbuf).await;
                client = None;
            }
            SessionOp::DropSocket => {
                client = None;
            }
        }
    }

    drop(client);
    tokio::time::timeout(Duration::from_secs(2), srv)
        .await
        .expect("serve_connection must terminate cleanly")
        .unwrap();

    // Strict invariants after EVERY randomized sequence:
    assert_eq!(stats.connected_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.bound_connections_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.bound_tx_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.bound_rx_count.load(Ordering::Relaxed), 0);
    assert_eq!(stats.bound_trx_count.load(Ordering::Relaxed), 0);
    assert_eq!(registry.active_bind_count("prop"), 0);
    assert_eq!(registry.user_stats("prop").total_bound(), 0);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn proptest_randomized_session_state_machine_invariants(ops in prop::collection::vec(arb_op(), 1..12)) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(run_op_sequence(ops));
    }
}
