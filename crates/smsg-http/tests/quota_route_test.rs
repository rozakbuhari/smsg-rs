use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use smsg_core::{Cid, Gid, Group, Money, PasswordHash, SmppClientConfig, Uid, User};
use smsg_engine::{EngineConfig, GatewayEngine};
use smsg_router::{FilterDef, MtRoute, MtRouteKind};
use smsg_store::{ConfigStore, Ledger, MtRouteRecord, QuotaOp};
use tower::ServiceExt;

#[tokio::test]
async fn admin_routes_test_uses_live_quotas_and_supports_overrides() {
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = GatewayEngine::open(dir.path(), EngineConfig::default())
        .await
        .expect("open engine");

    let gid = Gid::new("g1").unwrap();
    let uid = Uid::new("u1").unwrap();
    engine
        .config_store
        .upsert_group(&Group {
            gid: gid.clone(),
            enabled: true,
        })
        .await
        .unwrap();

    let mut user = User::new(
        uid.clone(),
        gid,
        "alice",
        PasswordHash::hash_argon2("secret").unwrap(),
    );
    user.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
    user.mt.quotas.submit_sm_count = Some(50);
    engine.config_store.upsert_user(&user).await.unwrap();

    let cid_primary = Cid::new("smpp_pri").unwrap();
    let cid_spill = Cid::new("smpp_spl").unwrap();
    let mut c1 = SmppClientConfig::new(cid_primary.clone(), "127.0.0.1", 19991);
    c1.enabled = false;
    let mut c2 = SmppClientConfig::new(cid_spill.clone(), "127.0.0.1", 19992);
    c2.enabled = false;
    engine
        .config_store
        .upsert_smpp_connector(&c1)
        .await
        .unwrap();
    engine
        .config_store
        .upsert_smpp_connector(&c2)
        .await
        .unwrap();

    let spill_route = MtRoute {
        order: 100,
        filters: vec![FilterDef::QuotaThreshold {
            submit_sm_count_lte: Some(10),
            balance_micros_lte: None,
        }],
        kind: MtRouteKind::Static(cid_spill.clone()),
        rate: Money::from_f64_rounded(0.05),
    };
    let bal_route = MtRoute {
        order: 50,
        filters: vec![FilterDef::QuotaThreshold {
            submit_sm_count_lte: None,
            balance_micros_lte: Some(2_000_000),
        }],
        kind: MtRouteKind::Static(cid_spill.clone()),
        rate: Money::from_f64_rounded(0.04),
    };
    let def_route = MtRoute {
        order: 0,
        filters: vec![],
        kind: MtRouteKind::Default(cid_primary.clone()),
        rate: Money::from_f64_rounded(0.01),
    };
    for (r, kind_name) in [
        (&spill_route, "Static"),
        (&bal_route, "Static"),
        (&def_route, "Default"),
    ] {
        engine
            .config_store
            .upsert_mt_route(&MtRouteRecord {
                order: r.order,
                kind: kind_name.into(),
                payload_json: serde_json::to_string(r).unwrap(),
            })
            .await
            .unwrap();
    }
    engine.reload_snapshot().await.unwrap();

    let app = smsg_http::admin::router(engine.clone(), Some("tok".to_owned()), false);

    let post_test = |body: Value| {
        let app = app.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/admin/routes/test")
                .header(header::AUTHORIZATION, "Bearer tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            serde_json::from_slice::<Value>(&bytes).unwrap()
        }
    };

    // 1. Live quotas (balance=10.0, sms_count=50) -> matches default route (order 0).
    let r1 = post_test(json!({
        "direction": "mt",
        "username": "alice",
        "destination_addr": "628123456789"
    }))
    .await;
    assert_eq!(r1["matched"], true);
    assert_eq!(r1["order"], 0);
    assert_eq!(r1["connector"], "smpp_pri");

    // 2. Explicit override user_submit_sm_count=5 -> matches order 100 spillover route.
    let r2 = post_test(json!({
        "direction": "mt",
        "username": "alice",
        "destination_addr": "628123456789",
        "user_submit_sm_count": 5
    }))
    .await;
    assert_eq!(r2["matched"], true);
    assert_eq!(r2["order"], 100);
    assert_eq!(r2["connector"], "smpp_spl");
    assert_eq!(r2["filters"][0], "QuotaThreshold(submit_sm_count<=10)");

    // 3. Explicit override user_balance_micros=1_500_000 (without username) -> matches order 50.
    let r3 = post_test(json!({
        "direction": "mt",
        "destination_addr": "628123456789",
        "user_balance_micros": 1_500_000
    }))
    .await;
    assert_eq!(r3["matched"], true);
    assert_eq!(r3["order"], 50);
    assert_eq!(r3["connector"], "smpp_spl");

    // 4. Mutate live ledger sms_count to 8 -> live test without overrides now hits order 100!
    engine
        .ledger
        .apply_quota_change(&uid, QuotaOp::SetSmsCount(Some(8)))
        .await
        .unwrap();
    let r4 = post_test(json!({
        "direction": "mt",
        "username": "alice",
        "destination_addr": "628123456789"
    }))
    .await;
    assert_eq!(r4["matched"], true);
    assert_eq!(r4["order"], 100);
    assert_eq!(r4["connector"], "smpp_spl");

    engine.shutdown().await;
}
