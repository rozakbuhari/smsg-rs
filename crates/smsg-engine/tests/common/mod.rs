#![allow(dead_code)]

use bytes::BytesMut;
use compact_str::CompactString;
use parking_lot::Mutex;
use smsg_core::{Cid, Gid, Group, HttpConnector, PasswordHash, SmppClientConfig, Uid, User};
use smsg_engine::{EngineConfig, GatewayEngine};
use smsg_router::{InterceptorRule, MoRoute, MtRoute};
use smsg_smpp::{
    BindRequest, BindResp, CommandId, CommandStatus, DeliverSm, DeliverSmResp, Pdu, PduBody,
    PduHeader, SmppCodec, SmppServer, SmppServerConfig, SubmitSm, SubmitSmResp,
};
use smsg_store::{
    ConfigStore, InterceptorDirection, InterceptorRecord, MoRouteRecord, MtRouteRecord,
};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;

/// Minimal pipelining-safe ESME TCP client for testing `SmppServer` + `EngineSmppServerHandler`.
pub struct TestEsmeClient {
    stream: TcpStream,
    codec: SmppCodec,
    read_buf: BytesMut,
    write_buf: BytesMut,
    next_seq: u32,
    buffered_delivers: VecDeque<DeliverSm>,
}

impl TestEsmeClient {
    pub async fn bind_transceiver(addr: SocketAddr, system_id: &str, password: &str) -> Self {
        let stream = TcpStream::connect(addr).await.expect("connect smpps");
        let _ = stream.set_nodelay(true);
        let mut client = Self {
            stream,
            codec: SmppCodec::default(),
            read_buf: BytesMut::with_capacity(8192),
            write_buf: BytesMut::with_capacity(4096),
            next_seq: 1,
            buffered_delivers: VecDeque::new(),
        };

        let seq = client.alloc_seq();
        client
            .send_pdu(&Pdu {
                header: PduHeader::new(CommandId::BindTransceiver, CommandStatus::EsmeRok, seq),
                body: PduBody::BindRequest(BindRequest {
                    system_id: CompactString::new(system_id),
                    password: CompactString::new(password),
                    interface_version: 0x34,
                    ..Default::default()
                }),
            })
            .await;

        let resp = client.read_pdu_timeout(Duration::from_secs(5)).await;
        assert_eq!(resp.header.command_id, CommandId::BindTransceiverResp);
        assert_eq!(
            resp.header.command_status,
            CommandStatus::EsmeRok,
            "expected bind OK for {system_id}, got {:?}",
            resp.header.command_status
        );
        client
    }

    fn alloc_seq(&mut self) -> u32 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        s
    }

    async fn send_pdu(&mut self, pdu: &Pdu) {
        self.write_buf.clear();
        self.codec.encode(pdu, &mut self.write_buf).expect("encode");
        self.stream
            .write_all(&self.write_buf)
            .await
            .expect("write_all");
    }

    async fn read_pdu_timeout(&mut self, timeout: Duration) -> Pdu {
        tokio::time::timeout(timeout, async {
            loop {
                if let Some(pdu) = self.codec.decode(&mut self.read_buf).expect("decode") {
                    return pdu;
                }
                let n = self
                    .stream
                    .read_buf(&mut self.read_buf)
                    .await
                    .expect("read");
                assert!(n > 0, "SMPP server closed connection unexpectedly");
            }
        })
        .await
        .expect("timed out waiting for PDU from SMPP server")
    }

    /// Sends a `submit_sm` and returns the matching `SubmitSmResp` PDU (header + body).
    /// Any interleaved `DeliverSm` or `EnquireLink` PDUs are handled cleanly.
    pub async fn submit_sm(&mut self, pdu: SubmitSm) -> (CommandStatus, CompactString) {
        let seq = self.alloc_seq();
        self.send_pdu(&Pdu {
            header: PduHeader::new(CommandId::SubmitSm, CommandStatus::EsmeRok, seq),
            body: PduBody::SubmitSm(Box::new(pdu)),
        })
        .await;

        loop {
            let incoming = self.read_pdu_timeout(Duration::from_secs(5)).await;
            match incoming.header.command_id {
                CommandId::SubmitSmResp if incoming.header.sequence_number == seq => {
                    let msg_id = match incoming.body {
                        PduBody::SubmitSmResp(r) => r.message_id,
                        _ => CompactString::default(),
                    };
                    return (incoming.header.command_status, msg_id);
                }
                CommandId::DeliverSm => {
                    let dseq = incoming.header.sequence_number;
                    if let PduBody::DeliverSm(d) = incoming.body {
                        self.buffered_delivers.push_back(*d);
                    }
                    self.send_pdu(&Pdu {
                        header: PduHeader::new(
                            CommandId::DeliverSmResp,
                            CommandStatus::EsmeRok,
                            dseq,
                        ),
                        body: PduBody::DeliverSmResp(DeliverSmResp::default()),
                    })
                    .await;
                }
                CommandId::EnquireLink => {
                    let eseq = incoming.header.sequence_number;
                    self.send_pdu(&Pdu {
                        header: PduHeader::new(
                            CommandId::EnquireLinkResp,
                            CommandStatus::EsmeRok,
                            eseq,
                        ),
                        body: PduBody::Empty,
                    })
                    .await;
                }
                other => panic!("unexpected PDU while waiting for SubmitSmResp: {other:?}"),
            }
        }
    }

    /// Waits for the next `DeliverSm` (DLR or MO) and auto-acknowledges it with `ESME_ROK`.
    pub async fn recv_deliver_sm(&mut self, timeout: Duration) -> DeliverSm {
        if let Some(d) = self.buffered_delivers.pop_front() {
            return d;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for DeliverSm");
            let incoming = self.read_pdu_timeout(rem).await;
            match incoming.header.command_id {
                CommandId::DeliverSm => {
                    let dseq = incoming.header.sequence_number;
                    self.send_pdu(&Pdu {
                        header: PduHeader::new(
                            CommandId::DeliverSmResp,
                            CommandStatus::EsmeRok,
                            dseq,
                        ),
                        body: PduBody::DeliverSmResp(DeliverSmResp::default()),
                    })
                    .await;
                    if let PduBody::DeliverSm(d) = incoming.body {
                        return *d;
                    }
                    panic!("DeliverSm without body");
                }
                CommandId::EnquireLink => {
                    let eseq = incoming.header.sequence_number;
                    self.send_pdu(&Pdu {
                        header: PduHeader::new(
                            CommandId::EnquireLinkResp,
                            CommandStatus::EsmeRok,
                            eseq,
                        ),
                        body: PduBody::Empty,
                    })
                    .await;
                }
                other => panic!("unexpected PDU while waiting for DeliverSm: {other:?}"),
            }
        }
    }

    /// Sends `enquire_link` and asserts the session is still alive and responsive.
    pub async fn assert_alive(&mut self) {
        let seq = self.alloc_seq();
        self.send_pdu(&Pdu {
            header: PduHeader::new(CommandId::EnquireLink, CommandStatus::EsmeRok, seq),
            body: PduBody::Empty,
        })
        .await;
        loop {
            let incoming = self.read_pdu_timeout(Duration::from_secs(3)).await;
            match incoming.header.command_id {
                CommandId::EnquireLinkResp if incoming.header.sequence_number == seq => {
                    assert_eq!(incoming.header.command_status, CommandStatus::EsmeRok);
                    return;
                }
                CommandId::DeliverSm => {
                    let dseq = incoming.header.sequence_number;
                    if let PduBody::DeliverSm(d) = incoming.body {
                        self.buffered_delivers.push_back(*d);
                    }
                    self.send_pdu(&Pdu {
                        header: PduHeader::new(
                            CommandId::DeliverSmResp,
                            CommandStatus::EsmeRok,
                            dseq,
                        ),
                        body: PduBody::DeliverSmResp(DeliverSmResp::default()),
                    })
                    .await;
                }
                other => panic!("unexpected PDU during assert_alive: {other:?}"),
            }
        }
    }
}

/// Starts an `SmppServer` bound to an ephemeral localhost port wired to `engine`.
pub async fn start_smpp_server(engine: &Arc<GatewayEngine>) -> (SocketAddr, CancellationToken) {
    let listener = SmppServer::<smsg_engine::EngineSmppServerHandler>::bind_listener(
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .expect("bind smpp server");
    let addr = listener.local_addr().expect("local_addr");
    let server = SmppServer::new(
        SmppServerConfig::default(),
        engine.smpp_handler(),
        engine.smpp_registry.clone(),
        engine.smpp_stats.clone(),
        None,
    );
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, cancel_bg).await;
    });
    (addr, cancel)
}

/// Opens a fresh `GatewayEngine` in a temporary directory.
pub async fn open_test_engine(config: EngineConfig) -> (tempfile::TempDir, Arc<GatewayEngine>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = GatewayEngine::open(dir.path(), config)
        .await
        .expect("open engine");
    (dir, engine)
}

/// Creates a group + user in `config_store` (caller must call `reload_snapshot()`).
pub async fn upsert_group_and_user<F>(
    engine: &GatewayEngine,
    gid_str: &str,
    uid_str: &str,
    username: &str,
    password: &str,
    configure: F,
) -> User
where
    F: FnOnce(&mut User),
{
    let gid = Gid::new(gid_str).expect("gid");
    let uid = Uid::new(uid_str).expect("uid");
    engine
        .config_store
        .upsert_group(&Group::new(gid.clone()))
        .await
        .expect("upsert group");

    let mut user = User::new(
        uid,
        gid,
        username,
        PasswordHash::from_legacy_md5_plain(password),
    );
    configure(&mut user);
    engine
        .config_store
        .upsert_user(&user)
        .await
        .expect("upsert user");
    user
}

/// Upserts an upstream SMPP client connector pointing at `addr`.
pub async fn upsert_smpp_connector<F>(
    engine: &GatewayEngine,
    cid_str: &str,
    addr: SocketAddr,
    configure: F,
) -> Cid
where
    F: FnOnce(&mut SmppClientConfig),
{
    let cid = Cid::new(cid_str).expect("cid");
    let mut cfg = SmppClientConfig::new(cid.clone(), addr.ip().to_string(), addr.port());
    cfg.reconnect_on_loss_delay_secs = 1;
    cfg.reconnect_on_failure_delay_secs = 1;
    configure(&mut cfg);
    engine
        .config_store
        .upsert_smpp_connector(&cfg)
        .await
        .expect("upsert smpp connector");
    cid
}

pub async fn upsert_http_connector(engine: &GatewayEngine, conn: &HttpConnector) {
    engine
        .config_store
        .upsert_http_connector(conn)
        .await
        .expect("upsert http connector");
}

pub async fn upsert_mt_route(engine: &GatewayEngine, route: &MtRoute) {
    engine
        .config_store
        .upsert_mt_route(&MtRouteRecord {
            order: route.order,
            kind: CompactString::const_new("mt"),
            payload_json: serde_json::to_string(route).expect("serialize mt route"),
        })
        .await
        .expect("upsert mt route");
}

pub async fn upsert_mo_route(engine: &GatewayEngine, route: &MoRoute) {
    engine
        .config_store
        .upsert_mo_route(&MoRouteRecord {
            order: route.order,
            kind: CompactString::const_new("mo"),
            payload_json: serde_json::to_string(route).expect("serialize mo route"),
        })
        .await
        .expect("upsert mo route");
}

pub async fn upsert_interceptor(
    engine: &GatewayEngine,
    direction: InterceptorDirection,
    rule: &InterceptorRule,
) {
    engine
        .config_store
        .upsert_interceptor(&InterceptorRecord {
            order: rule.order,
            direction,
            kind: CompactString::const_new("webhook"),
            payload_json: serde_json::to_string(rule).expect("serialize interceptor"),
        })
        .await
        .expect("upsert interceptor");
}

/// Polls `pred` every 15ms until it returns `true` or `timeout` elapses.
pub async fn wait_until<F>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        if pred() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "condition not met within {timeout:?}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

/// Waits until connector `cid` is bound on `engine`.
pub async fn wait_connector_bound(engine: &GatewayEngine, cid: &Cid) {
    wait_until(Duration::from_secs(5), || engine.connectors.is_bound(cid)).await;
}

/// Lightweight capturing mock SMSC for inspecting exact upstream `SubmitSm` PDUs,
/// controlling `submit_sm_resp` status dynamically, and injecting duplicate DLRs.
pub struct CapturingSmsc {
    pub local_addr: SocketAddr,
    pub captured: Arc<Mutex<Vec<SubmitSm>>>,
    pub response_status: Arc<AtomicU32>,
    pub duplicate_dlr_count: Arc<AtomicU32>,
    deliver_tx: tokio::sync::broadcast::Sender<DeliverSm>,
    cancel: CancellationToken,
}

impl CapturingSmsc {
    pub async fn start(initial_status: CommandStatus) -> Self {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind capturing smsc");
        let local_addr = listener.local_addr().expect("local_addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let response_status = Arc::new(AtomicU32::new(initial_status.as_u32()));
        let duplicate_dlr_count = Arc::new(AtomicU32::new(0));
        let (deliver_tx, _) = tokio::sync::broadcast::channel::<DeliverSm>(128);
        let cancel = CancellationToken::new();

        let cap_bg = captured.clone();
        let st_bg = response_status.clone();
        let dup_bg = duplicate_dlr_count.clone();
        let dtx_bg = deliver_tx.clone();
        let cancel_bg = cancel.clone();
        let next_id = Arc::new(AtomicU64::new(0x5000));

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((stream, _)) = res else { break };
                        let _ = stream.set_nodelay(true);
                        let cap_c = cap_bg.clone();
                        let st_c = st_bg.clone();
                        let dup_c = dup_bg.clone();
                        let drx_c = dtx_bg.subscribe();
                        let id_c = next_id.clone();
                        let c_tok = cancel_bg.clone();
                        tokio::spawn(async move {
                            serve_capturing_conn(stream, cap_c, st_c, dup_c, drx_c, id_c, c_tok).await;
                        });
                    }
                }
            }
        });

        Self {
            local_addr,
            captured,
            response_status,
            duplicate_dlr_count,
            deliver_tx,
            cancel,
        }
    }

    pub fn inject_deliver_sm(&self, pdu: DeliverSm) {
        let _ = self.deliver_tx.send(pdu);
    }

    pub fn set_status(&self, status: CommandStatus) {
        self.response_status
            .store(status.as_u32(), Ordering::Relaxed);
    }

    pub fn set_duplicate_dlr_count(&self, count: u32) {
        self.duplicate_dlr_count.store(count, Ordering::Relaxed);
    }

    pub fn captured_pdus(&self) -> Vec<SubmitSm> {
        self.captured.lock().clone()
    }

    pub fn shutdown(&self) {
        self.cancel.cancel();
    }
}

impl Drop for CapturingSmsc {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn serve_capturing_conn(
    mut stream: TcpStream,
    captured: Arc<Mutex<Vec<SubmitSm>>>,
    response_status: Arc<AtomicU32>,
    duplicate_dlr_count: Arc<AtomicU32>,
    mut deliver_rx: tokio::sync::broadcast::Receiver<DeliverSm>,
    next_id: Arc<AtomicU64>,
    cancel: CancellationToken,
) {
    let mut codec = SmppCodec::default();
    let mut read_buf = BytesMut::with_capacity(8192);
    let mut write_buf = BytesMut::with_capacity(4096);
    let mut server_seq: u32 = 1;

    loop {
        let pdu = tokio::select! {
            _ = cancel.cancelled() => break,
            Ok(injected) = deliver_rx.recv() => {
                let dseq = server_seq;
                server_seq += 1;
                write_one(
                    &mut stream,
                    &mut codec,
                    &mut write_buf,
                    &Pdu {
                        header: PduHeader::new(CommandId::DeliverSm, CommandStatus::EsmeRok, dseq),
                        body: PduBody::DeliverSm(Box::new(injected)),
                    },
                )
                .await;
                continue;
            }
            res = read_one(&mut stream, &mut codec, &mut read_buf) => {
                match res {
                    Some(p) => p,
                    None => break,
                }
            }
        };

        let seq = pdu.header.sequence_number;
        match pdu.header.command_id {
            CommandId::BindTransceiver | CommandId::BindTransmitter | CommandId::BindReceiver => {
                let resp_id = match pdu.header.command_id {
                    CommandId::BindTransceiver => CommandId::BindTransceiverResp,
                    CommandId::BindTransmitter => CommandId::BindTransmitterResp,
                    _ => CommandId::BindReceiverResp,
                };
                write_one(
                    &mut stream,
                    &mut codec,
                    &mut write_buf,
                    &Pdu {
                        header: PduHeader::new(resp_id, CommandStatus::EsmeRok, seq),
                        body: PduBody::BindResp(BindResp {
                            system_id: CompactString::const_new("mock-smsc"),
                            tlvs: Vec::new(),
                        }),
                    },
                )
                .await;
            }
            CommandId::EnquireLink => {
                write_one(
                    &mut stream,
                    &mut codec,
                    &mut write_buf,
                    &Pdu {
                        header: PduHeader::new(
                            CommandId::EnquireLinkResp,
                            CommandStatus::EsmeRok,
                            seq,
                        ),
                        body: PduBody::Empty,
                    },
                )
                .await;
            }
            CommandId::Unbind => {
                write_one(
                    &mut stream,
                    &mut codec,
                    &mut write_buf,
                    &Pdu {
                        header: PduHeader::new(CommandId::UnbindResp, CommandStatus::EsmeRok, seq),
                        body: PduBody::Empty,
                    },
                )
                .await;
                break;
            }
            CommandId::SubmitSm => {
                if let PduBody::SubmitSm(sm) = pdu.body {
                    let sm_val = *sm;
                    captured.lock().push(sm_val.clone());
                    let st = CommandStatus::from_u32(response_status.load(Ordering::Relaxed));
                    let msg_id = if st.is_ok() {
                        let id = next_id.fetch_add(1, Ordering::Relaxed);
                        CompactString::from(format!("{id:x}"))
                    } else {
                        CompactString::default()
                    };
                    write_one(
                        &mut stream,
                        &mut codec,
                        &mut write_buf,
                        &Pdu {
                            header: PduHeader::new(CommandId::SubmitSmResp, st, seq),
                            body: PduBody::SubmitSmResp(SubmitSmResp {
                                message_id: msg_id.clone(),
                                tlvs: Vec::new(),
                            }),
                        },
                    )
                    .await;

                    let dlr_copies = duplicate_dlr_count.load(Ordering::Relaxed);
                    if st.is_ok() && sm_val.registered_delivery != 0 && dlr_copies > 0 {
                        let now_str = chrono::Utc::now().format("%y%m%d%H%M").to_string();
                        let receipt_txt = format!(
                            "id:{msg_id} sub:001 dlvrd:001 submit date:{now_str} done date:{now_str} stat:DELIVRD err:000 text:ok"
                        );
                        for _ in 0..dlr_copies {
                            let dseq = server_seq;
                            server_seq = server_seq.wrapping_add(1).max(1);
                            write_one(
                                &mut stream,
                                &mut codec,
                                &mut write_buf,
                                &Pdu {
                                    header: PduHeader::new(
                                        CommandId::DeliverSm,
                                        CommandStatus::EsmeRok,
                                        dseq,
                                    ),
                                    body: PduBody::DeliverSm(Box::new(DeliverSm {
                                        source_addr: sm_val.destination_addr.clone(),
                                        destination_addr: sm_val.source_addr.clone(),
                                        esm_class: smsg_sms::ESM_CLASS_DELIVERY_RECEIPT,
                                        short_message: bytes::Bytes::from(receipt_txt.clone()),
                                        ..Default::default()
                                    })),
                                },
                            )
                            .await;
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

async fn read_one(
    stream: &mut TcpStream,
    codec: &mut SmppCodec,
    buf: &mut BytesMut,
) -> Option<Pdu> {
    loop {
        if let Some(pdu) = codec.decode(buf).ok()? {
            return Some(pdu);
        }
        let n = stream.read_buf(buf).await.ok()?;
        if n == 0 {
            return None;
        }
    }
}

async fn write_one(stream: &mut TcpStream, codec: &mut SmppCodec, buf: &mut BytesMut, pdu: &Pdu) {
    buf.clear();
    if codec.encode(pdu, buf).is_ok() {
        let _ = stream.write_all(buf).await;
    }
}
