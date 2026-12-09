use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;

use wgscoped::{
    build_router, db,
    firewall::{FirewallDriver, RawFirewallDropEvent, mock::MockFirewall},
    firewall_drops,
    flow::{FlowCollector, RawFlowDelta, aggregator::flush_deltas_to_db, mock::MockFlowCollector},
    peer_expiry,
    share_links::ShareLinkStore,
    state::AppState,
    totp,
    wg::{PeerRuntimeStats, mock::MockWireGuardDriver},
};

struct TestHarness {
    app: Router,
    state: AppState,
    pool: SqlitePool,
    wg: Arc<MockWireGuardDriver>,
    fw: Arc<MockFirewall>,
    flows: Arc<MockFlowCollector>,
}

async fn setup_test_app() -> TestHarness {
    let pool = db::init_in_memory_db().await.expect("init in-memory db");
    let wg = Arc::new(MockWireGuardDriver::new());
    let fw = Arc::new(MockFirewall::new());
    let flows = Arc::new(MockFlowCollector::new());
    let state = AppState {
        db: pool.clone(),
        wg: wg.clone(),
        firewall: fw.clone(),
        flows: flows.clone(),
        share_links: Arc::new(ShareLinkStore::new()),
        driver_mode: "mock",
        secure_cookie: false,
        wg_conf_path: PathBuf::from("/tmp/wgscope-test-wg0.conf"),
        flow_retention_days: 30,
        flow_flush_interval_secs: 10,
        peer_expiry_check_secs: 30,
    };
    let app = build_router(state.clone());
    TestHarness {
        app,
        state,
        pool,
        wg,
        fw,
        flows,
    }
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    let req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json_val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            Value::String(String::from_utf8_lossy(&bytes).to_string())
        })
    };
    (status, headers, json_val)
}

fn extract_cookie(headers: &axum::http::HeaderMap) -> String {
    let set_cookie = headers
        .get(header::SET_COOKIE)
        .expect("missing set-cookie")
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    set_cookie.split(';').next().unwrap().to_string()
}

fn extract_ini_value(config: &str, key: &str) -> Option<String> {
    for line in config.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

#[tokio::test]
async fn schema_has_no_peer_private_key_column() {
    let t = setup_test_app().await;
    let cols = sqlx::query("PRAGMA table_info(peers)")
        .fetch_all(&t.pool)
        .await
        .unwrap();
    let col_names: Vec<String> = cols.iter().map(|r| r.get::<String, _>("name")).collect();
    assert!(!col_names.iter().any(|c| c.contains("private_key")));
    assert!(col_names.contains(&"public_key".to_string()));
    assert!(col_names.contains(&"preshared_key".to_string()));
}

#[tokio::test]
async fn auth_lifecycle_and_401_guards() {
    let t = setup_test_app().await;

    // Public health & auth status
    let (st, _, val) = send(&t.app, Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["mode"], "mock");

    let (st, _, val) = send(&t.app, Method::GET, "/api/v1/auth/status", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["initialized"], false);
    assert_eq!(val["authenticated"], false);

    // Unauthenticated guards on protected endpoints
    for (method, path) in [
        (Method::GET, "/api/v1/overview"),
        (Method::GET, "/api/v1/interface"),
        (Method::GET, "/api/v1/peers"),
        (Method::GET, "/api/v1/audit-logs"),
        (Method::GET, "/api/v1/flows/status"),
        (Method::GET, "/api/v1/flows"),
        (Method::GET, "/api/v1/flows/summary"),
        (Method::GET, "/api/v1/flows/topology"),
        (Method::GET, "/api/v1/aliases"),
        (Method::GET, "/api/v1/acls"),
        (Method::GET, "/api/v1/unknown-endpoint"),
    ] {
        let (st, _, val) = send(&t.app, method, path, None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "failed 401 guard on {path}");
        assert_eq!(val["error"]["code"], "UNAUTHORIZED");
    }

    // Validation error on short password
    let (st, _, val) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "short" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(val["error"]["code"], "VALIDATION_ERROR");

    // Setup admin
    let (st, headers, val) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(val["username"], "admin");
    let cookie = extract_cookie(&headers);

    // Second setup rejected
    let (st, _, val) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin2", "password": "strongpassword123" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(val["error"]["code"], "ALREADY_INITIALIZED");

    // Authenticated status check
    let (st, _, val) = send(&t.app, Method::GET, "/api/v1/auth/status", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["initialized"], true);
    assert_eq!(val["authenticated"], true);
    assert_eq!(val["username"], "admin");

    // Wrong login
    let (st, _, val) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({ "username": "admin", "password": "wrongpassword" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], "INVALID_CREDENTIALS");

    // Second session via login
    let (st, headers2, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie2 = extract_cookie(&headers2);

    // Change password with cookie2 -> revokes cookie1
    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/password",
        Some(&cookie2),
        Some(json!({
            "current_password": "strongpassword123",
            "new_password": "newstrongpassword456"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // cookie1 should now be unauthorized
    let (st, _, _) = send(&t.app, Method::GET, "/api/v1/overview", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // cookie2 still works
    let (st, _, _) = send(&t.app, Method::GET, "/api/v1/overview", Some(&cookie2), None).await;
    assert_eq!(st, StatusCode::OK);

    // Logout revokes cookie2
    let (st, _, _) = send(&t.app, Method::POST, "/api/v1/auth/logout", Some(&cookie2), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, _, _) = send(&t.app, Method::GET, "/api/v1/overview", Some(&cookie2), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Login with new password succeeds
    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({ "username": "admin", "password": "newstrongpassword456" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn interface_rebuild_update_and_config_preview() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    // Unconfigured state
    let (st, _, val) = send(&t.app, Method::GET, "/api/v1/interface", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["configured"], false);
    assert_eq!(val["state"], "unconfigured");
    assert!(val["public_key"].is_null());

    // Update / config-preview / create peer before rebuild should fail
    let (st, _, val) = send(
        &t.app,
        Method::GET,
        "/api/v1/interface/config-preview",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(val["error"]["code"], "INTERFACE_NOT_CONFIGURED");

    let (st, _, val) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "early-peer" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(val["error"]["code"], "INTERFACE_NOT_CONFIGURED");

    // Rebuild wg0
    let (st, _, val) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "47.122.104.92",
            "dns": "1.1.1.1",
            "mtu": 1420,
            "nft_isolate_clients": true,
            "regenerate_server_key": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["configured"], true);
    assert_eq!(val["state"], "up");
    assert_eq!(val["nft_active"], true);
    assert!(val.get("private_key").is_none());
    let server_pub_1 = val["public_key"].as_str().unwrap().to_string();

    // Verify server private key is stored in DB but redacted in config-preview
    let iface_row = db::get_interface(&t.pool).await.unwrap();
    assert!(!iface_row.private_key.is_empty());

    let (st, _, preview) = send(
        &t.app,
        Method::GET,
        "/api/v1/interface/config-preview",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let content = preview["content"].as_str().unwrap();
    assert!(content.contains("PrivateKey = <REDACTED>"));
    assert!(!content.contains(&iface_row.private_key));

    // PUT /interface toggles nftables isolation off immediately
    let (st, _, val) = send(
        &t.app,
        Method::PUT,
        "/api/v1/interface",
        Some(&cookie),
        Some(json!({
            "listen_port": 51821,
            "endpoint": "vpn.example.com",
            "address_cidr": "10.88.0.1/24",
            "dns": "9.9.9.9",
            "mtu": 1400,
            "nft_isolate_clients": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["listen_port"], 51821);
    assert_eq!(val["nft_isolate_clients"], false);
    assert_eq!(val["nft_active"], false);

    // Rebuild with regenerate_server_key: false preserves key
    let (st, _, val) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "47.122.104.92",
            "dns": "1.1.1.1",
            "mtu": 1420,
            "nft_isolate_clients": true,
            "regenerate_server_key": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["public_key"], server_pub_1);

    // Rebuild with regenerate_server_key: true rotates key
    let (st, _, val) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "47.122.104.92",
            "dns": "1.1.1.1",
            "mtu": 1420,
            "nft_isolate_clients": true,
            "regenerate_server_key": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_ne!(val["public_key"].as_str().unwrap(), server_pub_1);
    assert!(t.fw.is_isolation_active().await.unwrap());
}

#[tokio::test]
async fn peer_crud_one_time_key_rotation_runtime_and_audit() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    // Configure interface
    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "47.122.104.92",
            "dns": "1.1.1.1",
            "mtu": 1420,
            "nft_isolate_clients": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Create peer 1 (auto IPAM -> 10.88.0.2/32)
    let (st, _, create_resp) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({
            "alias": "alice-macbook",
            "remark": "Alice work laptop",
            "enable_preshared_key": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let alice_id = create_resp["peer"]["id"].as_str().unwrap().to_string();
    let alice_pub = create_resp["peer"]["public_key"].as_str().unwrap().to_string();
    assert_eq!(create_resp["peer"]["tunnel_ip"], "10.88.0.2/32");
    assert_eq!(create_resp["peer"]["client_allowed_ips"], "10.88.0.0/24");
    assert_eq!(create_resp["peer"]["has_preshared_key"], true);

    let client_cfg = create_resp["provisioning"]["client_config"]
        .as_str()
        .unwrap();
    let client_priv = extract_ini_value(client_cfg, "PrivateKey").expect("client PrivateKey");
    assert!(!client_priv.is_empty());

    // Verify client_priv is NOT anywhere in SQLite peers or audit_logs
    let peer_rows = sqlx::query("SELECT id, alias, remark, tunnel_ip, public_key, preshared_key, client_allowed_ips FROM peers")
        .fetch_all(&t.pool)
        .await
        .unwrap();
    assert_eq!(peer_rows.len(), 1);
    for row in &peer_rows {
        for i in 0..row.len() {
            let val: Option<String> = row.try_get(i).ok();
            if let Some(s) = val {
                assert_ne!(s, client_priv, "client private key leaked to peers table!");
            }
        }
    }
    let audit_rows = sqlx::query("SELECT details FROM audit_logs")
        .fetch_all(&t.pool)
        .await
        .unwrap();
    for row in &audit_rows {
        let details: String = row.get("details");
        assert!(!details.contains(&client_priv));
    }

    // Create peer 2 -> auto IPAM 10.88.0.3/32
    let (st, _, create_resp2) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "bob-iphone", "enable_preshared_key": false })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(create_resp2["peer"]["tunnel_ip"], "10.88.0.3/32");
    assert_eq!(create_resp2["peer"]["has_preshared_key"], false);
    let bob_id = create_resp2["peer"]["id"].as_str().unwrap().to_string();

    // Duplicate IP -> 409 CONFLICT
    let (st, _, val) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "dup", "tunnel_ip": "10.88.0.2/32" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(val["error"]["code"], "CONFLICT");

    // Inject mock runtime stats for alice so alice is online
    let now_epoch = db::now_utc().timestamp();
    t.wg.set_mock_peer_stats(
        &alice_pub,
        PeerRuntimeStats {
            endpoint: Some("203.0.113.10:54321".to_string()),
            last_handshake_epoch_secs: Some(now_epoch - 30),
            rx_bytes: 1024,
            tx_bytes: 2048,
        },
    );

    // Overview stats reflect online peer & traffic
    let (st, _, ov) = send(&t.app, Method::GET, "/api/v1/overview", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ov["stats"]["total_peers"], 2);
    assert_eq!(ov["stats"]["enabled_peers"], 2);
    assert_eq!(ov["stats"]["online_peers"], 1);
    assert_eq!(ov["stats"]["total_rx_bytes"], 1024);
    assert_eq!(ov["stats"]["total_tx_bytes"], 2048);

    // Filter peers by q and status
    let (st, _, filtered) = send(
        &t.app,
        Method::GET,
        "/api/v1/peers?status=online&q=alice",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(filtered["items"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["items"][0]["alias"], "alice-macbook");
    assert_eq!(filtered["items"][0]["runtime"]["online"], true);

    // Disable alice -> hot-removed from mock wg driver
    let (st, _, updated) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/peers/{alice_id}"),
        Some(&cookie),
        Some(json!({ "enabled": false, "alias": "alice-mbp" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(updated["enabled"], false);
    assert_eq!(updated["alias"], "alice-mbp");
    assert!(!t.wg.active_peer_keys().contains(&alice_pub));

    // Re-enable alice -> hot-added back
    let (st, _, updated) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/peers/{alice_id}"),
        Some(&cookie),
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(updated["enabled"], true);
    assert!(t.wg.active_peer_keys().contains(&alice_pub));

    // Rotate keys with empty body
    let (st, _, rot) = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/peers/{alice_id}/rotate-keys"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let new_alice_pub = rot["peer"]["public_key"].as_str().unwrap().to_string();
    assert_ne!(new_alice_pub, alice_pub);
    assert!(!t.wg.active_peer_keys().contains(&alice_pub));
    assert!(t.wg.active_peer_keys().contains(&new_alice_pub));
    let new_priv = extract_ini_value(
        rot["provisioning"]["client_config"].as_str().unwrap(),
        "PrivateKey",
    )
    .unwrap();
    assert_ne!(new_priv, client_priv);

    // Delete bob
    let (st, _, _) = send(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/peers/{bob_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Audit logs recorded all operations
    let (st, _, logs) = send(
        &t.app,
        Method::GET,
        "/api/v1/audit-logs?limit=10&offset=0",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(logs["total"].as_i64().unwrap() >= 6);
    let actions: Vec<&str> = logs["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["action"].as_str().unwrap())
        .collect();
    assert!(actions.contains(&"peer.delete"));
    assert!(actions.contains(&"peer.rotate_keys"));
    assert!(actions.contains(&"peer.update"));
    assert!(actions.contains(&"peer.create"));
    assert!(actions.contains(&"interface.rebuild"));
    assert!(actions.contains(&"auth.setup"));
}

#[tokio::test]
async fn phase2_flows_aliases_and_summary_filters() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "47.122.104.92",
            "dns": "1.1.1.1",
            "mtu": 1420,
            "nft_isolate_clients": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, status_val) =
        send(&t.app, Method::GET, "/api/v1/flows/status", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_val["mode"], "mock");
    assert_eq!(status_val["attached"], true);
    assert_eq!(status_val["retention_days"], 30);
    assert_eq!(status_val["flush_interval_secs"], 10);

    let (st, _, p1) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "alice-macbook" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let _alice_id = p1["peer"]["id"].as_str().unwrap().to_string();

    let (st, _, p2) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "bob-server" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let bob_id = p2["peer"]["id"].as_str().unwrap().to_string();

    // Invalid alias IP rejected
    let (st, _, err) = send(
        &t.app,
        Method::PUT,
        "/api/v1/aliases",
        Some(&cookie),
        Some(json!({ "ip": "not-an-ip", "alias": "bad" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "VALIDATION_ERROR");

    // Upsert custom IP alias for 10.88.0.1
    let (st, _, alias_val) = send(
        &t.app,
        Method::PUT,
        "/api/v1/aliases",
        Some(&cookie),
        Some(json!({
            "ip": "10.88.0.1",
            "alias": "wg-gateway",
            "remark": "Hub gateway"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(alias_val["alias"], "wg-gateway");

    let (st, _, aliases_list) =
        send(&t.app, Method::GET, "/api/v1/aliases", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(aliases_list["items"].as_array().unwrap().len(), 1);

    // Push deterministic deltas and flush to DB
    let now = db::now_utc();
    let now_ns = now.timestamp_nanos_opt().unwrap() as u64;
    let alice_ip = u32::from(std::net::Ipv4Addr::new(10, 88, 0, 2));
    let bob_ip = u32::from(std::net::Ipv4Addr::new(10, 88, 0, 3));
    let gw_ip = u32::from(std::net::Ipv4Addr::new(10, 88, 0, 1));
    let dns_ip = u32::from(std::net::Ipv4Addr::new(1, 1, 1, 1));

    // SSH flow: alice -> wg-gateway:22
    t.flows.push_delta(RawFlowDelta {
        src_ip: alice_ip,
        dst_ip: gw_ip,
        src_port: 54120,
        dst_port: 22,
        proto: 6,
        direction: 0,
        delta_bytes: 4096,
        delta_packets: 18,
        first_seen_ns: now_ns - 5_000_000_000,
        last_seen_ns: now_ns - 1_000_000_000,
    });
    t.flows.push_delta(RawFlowDelta {
        src_ip: gw_ip,
        dst_ip: alice_ip,
        src_port: 22,
        dst_port: 54120,
        proto: 6,
        direction: 1,
        delta_bytes: 16384,
        delta_packets: 24,
        first_seen_ns: now_ns - 4_000_000_000,
        last_seen_ns: now_ns,
    });
    // Peer-to-peer flow: alice -> bob:8080
    t.flows.push_delta(RawFlowDelta {
        src_ip: alice_ip,
        dst_ip: bob_ip,
        src_port: 55000,
        dst_port: 8080,
        proto: 6,
        direction: 0,
        delta_bytes: 1000,
        delta_packets: 5,
        first_seen_ns: now_ns - 3_000_000_000,
        last_seen_ns: now_ns - 2_000_000_000,
    });
    // DNS flow: alice -> 1.1.1.1:53
    t.flows.push_delta(RawFlowDelta {
        src_ip: alice_ip,
        dst_ip: dns_ip,
        src_port: 51111,
        dst_port: 53,
        proto: 17,
        direction: 0,
        delta_bytes: 128,
        delta_packets: 2,
        first_seen_ns: now_ns - 2_000_000_000,
        last_seen_ns: now_ns - 1_500_000_000,
    });

    let deltas = t.flows.drain_deltas().unwrap();
    let flushed = flush_deltas_to_db(&t.pool, deltas, now).await.unwrap();
    assert_eq!(flushed, 3);

    // Query flows sorted by bytes
    let (st, _, flows_val) = send(
        &t.app,
        Method::GET,
        "/api/v1/flows?sort=bytes&limit=10",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(flows_val["total"], 3);
    let first = &flows_val["items"][0];
    assert_eq!(first["src_ip"], "10.88.0.2");
    assert_eq!(first["src_alias_snapshot"], "alice-macbook");
    assert_eq!(first["dst_ip"], "10.88.0.1");
    assert_eq!(first["dst_alias_snapshot"], "wg-gateway");
    assert_eq!(first["dst_port"], 22);
    assert_eq!(first["proto"], "TCP");
    assert_eq!(first["bytes_sent"], 4096);
    assert_eq!(first["bytes_recv"], 16384);
    assert_eq!(first["total_bytes"], 20480);

    // Filter by peer_id (bob) and proto/port
    let (st, _, bob_flows) = send(
        &t.app,
        Method::GET,
        &format!("/api/v1/flows?peer_id={bob_id}&port=8080"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_flows["total"], 1);
    assert_eq!(bob_flows["items"][0]["dst_alias_snapshot"], "bob-server");

    let (st, _, udp_flows) = send(
        &t.app,
        Method::GET,
        "/api/v1/flows?proto=udp&q=1.1.1.1",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(udp_flows["total"], 1);
    assert_eq!(udp_flows["items"][0]["dst_port"], 53);

    // Summary endpoint
    let (st, _, summary) = send(
        &t.app,
        Method::GET,
        "/api/v1/flows/summary?range=1h",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(summary["range"], "1h");
    assert_eq!(summary["total_flows"], 3);
    assert_eq!(summary["total_bytes_sent"], 4096 + 1000 + 128);
    assert_eq!(summary["total_bytes_recv"], 16384);
    assert!(!summary["timeseries"].as_array().unwrap().is_empty());
    assert_eq!(summary["top_sources"][0]["ip"], "10.88.0.2");
    assert_eq!(summary["top_destinations"][0]["ip"], "10.88.0.1");
    assert_eq!(summary["top_ports"][0]["port"], 22);

    // Delete alias + 404 on second delete
    let (st, _, _) = send(
        &t.app,
        Method::DELETE,
        "/api/v1/aliases/10.88.0.1",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, _, _) = send(
        &t.app,
        Method::DELETE,
        "/api/v1/aliases/10.88.0.1",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _, logs) = send(
        &t.app,
        Method::GET,
        "/api/v1/audit-logs?limit=20&offset=0",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let actions: Vec<&str> = logs["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["action"].as_str().unwrap())
        .collect();
    assert!(actions.contains(&"alias.upsert"));
    assert!(actions.contains(&"alias.delete"));
}

#[tokio::test]
async fn phase2_acls_firewall_sync_and_cascade_delete() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "47.122.104.92",
            "nft_isolate_clients": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, _, p1) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "alice" })),
    )
    .await;
    let alice_id = p1["peer"]["id"].as_str().unwrap().to_string();

    let (_, _, p2) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "bob" })),
    )
    .await;
    let bob_id = p2["peer"]["id"].as_str().unwrap().to_string();

    let (_, _, p3) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "charlie" })),
    )
    .await;
    let charlie_id = p3["peer"]["id"].as_str().unwrap().to_string();

    // Self ACL rejected
    let (st, _, err) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({ "src_peer_id": alice_id, "dst_peer_id": alice_id })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "VALIDATION_ERROR");

    // Missing peer -> 404
    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({ "src_peer_id": alice_id, "dst_peer_id": "nonexistent" })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Create bidirectional ACL alice <-> bob
    let (st, _, acl1) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_peer_id": alice_id,
            "dst_peer_id": bob_id,
            "bidirectional": true,
            "remark": "Alice <-> Bob"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let acl1_id = acl1["id"].as_str().unwrap().to_string();
    assert_eq!(acl1["active_in_firewall"], true);
    assert!(
        t.fw.allowed_pairs()
            .contains(&("10.88.0.2".to_string(), "10.88.0.3".to_string()))
    );
    assert!(
        t.fw.allowed_pairs()
            .contains(&("10.88.0.3".to_string(), "10.88.0.2".to_string()))
    );

    // Duplicate pair -> 409 CONFLICT
    let (st, _, err) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({ "src_peer_id": alice_id, "dst_peer_id": bob_id })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(err["error"]["code"], "CONFLICT");

    // Create one-way ACL alice -> charlie
    let (st, _, acl2) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_peer_id": alice_id,
            "dst_peer_id": charlie_id,
            "bidirectional": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let acl2_id = acl2["id"].as_str().unwrap().to_string();
    assert!(
        t.fw.allowed_pairs()
            .contains(&("10.88.0.2".to_string(), "10.88.0.4".to_string()))
    );
    assert!(
        !t.fw
            .allowed_pairs()
            .contains(&("10.88.0.4".to_string(), "10.88.0.2".to_string()))
    );

    // GET /acls status
    let (st, _, list) = send(&t.app, Method::GET, "/api/v1/acls", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["nft_isolate_clients"], true);
    assert_eq!(list["nft_active"], true);
    assert_eq!(list["ip_forward_enabled"], true);
    assert_eq!(list["items"].as_array().unwrap().len(), 2);

    // Disabling bob removes bob's pairs from firewall
    let (st, _, _) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/peers/{bob_id}"),
        Some(&cookie),
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !t.fw
            .allowed_pairs()
            .contains(&("10.88.0.2".to_string(), "10.88.0.3".to_string()))
    );
    assert!(
        t.fw.allowed_pairs()
            .contains(&("10.88.0.2".to_string(), "10.88.0.4".to_string()))
    );

    // Re-enable bob, then delete bob -> cascade deletes acl1 and syncs firewall
    let (st, _, _) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/peers/{bob_id}"),
        Some(&cookie),
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        t.fw.allowed_pairs()
            .contains(&("10.88.0.2".to_string(), "10.88.0.3".to_string()))
    );

    let (st, _, _) = send(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/peers/{bob_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(
        !t.fw
            .allowed_pairs()
            .contains(&("10.88.0.2".to_string(), "10.88.0.3".to_string()))
    );

    let (st, _, list_after_del) =
        send(&t.app, Method::GET, "/api/v1/acls", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_after_del["items"].as_array().unwrap().len(), 1);
    assert_eq!(list_after_del["items"][0]["id"], acl2_id);

    // PATCH remaining ACL to disabled
    let (st, _, patched) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/acls/{acl2_id}"),
        Some(&cookie),
        Some(json!({ "enabled": false, "remark": "Disabled rule" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(patched["enabled"], false);
    assert_eq!(patched["active_in_firewall"], false);
    assert!(t.fw.allowed_pairs().is_empty());

    // Delete remaining ACL
    let (st, _, _) = send(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/acls/{acl2_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let _ = acl1_id;

    let (st, _, logs) = send(
        &t.app,
        Method::GET,
        "/api/v1/audit-logs?limit=25&offset=0",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let actions: Vec<&str> = logs["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["action"].as_str().unwrap())
        .collect();
    assert!(actions.contains(&"acl.create"));
    assert!(actions.contains(&"acl.update"));
    assert!(actions.contains(&"acl.delete"));
}

#[tokio::test]
async fn phase3_l4_acls_multi_port_validation_and_patch() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "47.122.104.92",
            "nft_isolate_clients": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, _, p1) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "alice" })),
    )
    .await;
    let alice_id = p1["peer"]["id"].as_str().unwrap().to_string();

    let (_, _, p2) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "bob" })),
    )
    .await;
    let bob_id = p2["peer"]["id"].as_str().unwrap().to_string();

    // Validation: invalid proto
    let (st, _, err) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_peer_id": alice_id,
            "dst_peer_id": bob_id,
            "proto": "sctp"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "VALIDATION_ERROR");

    // Validation: dst_port with icmp
    let (st, _, err) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_peer_id": alice_id,
            "dst_peer_id": bob_id,
            "proto": "icmp",
            "dst_port": 22
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "VALIDATION_ERROR");

    // Validation: out-of-range dst_port
    let (st, _, err) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_peer_id": alice_id,
            "dst_peer_id": bob_id,
            "proto": "tcp",
            "dst_port": 70000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "VALIDATION_ERROR");

    // Multi-port rules for the same (alice, bob) pair: TCP:22, TCP:443, UDP:53, ICMP
    let (st, _, ssh_acl) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_peer_id": alice_id,
            "dst_peer_id": bob_id,
            "proto": "TCP",
            "dst_port": 22,
            "bidirectional": false,
            "remark": "SSH"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(ssh_acl["proto"], "tcp");
    assert_eq!(ssh_acl["dst_port"], 22);
    let ssh_id = ssh_acl["id"].as_str().unwrap().to_string();

    let (st, _, https_acl) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_peer_id": alice_id,
            "dst_peer_id": bob_id,
            "proto": "tcp",
            "dst_port": 443,
            "bidirectional": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(https_acl["dst_port"], 443);

    let (st, _, dns_acl) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_peer_id": alice_id,
            "dst_peer_id": bob_id,
            "proto": "udp",
            "dst_port": 53,
            "bidirectional": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(dns_acl["proto"], "udp");
    assert_eq!(dns_acl["dst_port"], 53);

    let (st, _, icmp_acl) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_peer_id": alice_id,
            "dst_peer_id": bob_id,
            "proto": "icmp",
            "bidirectional": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(icmp_acl["proto"], "icmp");
    assert!(icmp_acl["dst_port"].is_null());

    // Duplicate (alice, bob, tcp, 22) -> 409 CONFLICT
    let (st, _, err) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_peer_id": alice_id,
            "dst_peer_id": bob_id,
            "proto": "tcp",
            "dst_port": 22
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(err["error"]["code"], "CONFLICT");

    let fw_policy = t.fw.policy();
    assert!(fw_policy.tcp_port_rules.contains(&("10.88.0.2".into(), "10.88.0.3".into(), 22)));
    assert!(fw_policy.tcp_port_rules.contains(&("10.88.0.2".into(), "10.88.0.3".into(), 443)));
    assert!(fw_policy.udp_port_rules.contains(&("10.88.0.2".into(), "10.88.0.3".into(), 53)));
    assert!(fw_policy.udp_port_rules.contains(&("10.88.0.3".into(), "10.88.0.2".into(), 53)));
    assert!(fw_policy.icmp_pairs.contains(&("10.88.0.2".into(), "10.88.0.3".into())));
    assert!(fw_policy.icmp_pairs.contains(&("10.88.0.3".into(), "10.88.0.2".into())));

    // PATCH ssh_acl to collide with https_acl (tcp:443) -> 409 CONFLICT
    let (st, _, err) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/acls/{ssh_id}"),
        Some(&cookie),
        Some(json!({ "dst_port": 443 })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(err["error"]["code"], "CONFLICT");

    // PATCH ssh_acl to clear dst_port (tcp all ports)
    let (st, _, patched) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/acls/{ssh_id}"),
        Some(&cookie),
        Some(json!({ "dst_port": null })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(patched["proto"], "tcp");
    assert!(patched["dst_port"].is_null());

    let fw_policy = t.fw.policy();
    assert!(!fw_policy.tcp_port_rules.contains(&("10.88.0.2".into(), "10.88.0.3".into(), 22)));
    assert!(fw_policy.tcp_all_ports_pairs.contains(&("10.88.0.2".into(), "10.88.0.3".into())));
}

#[tokio::test]
async fn phase3_peer_expiry_and_persistent_lifetime_traffic() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "47.122.104.92",
            "nft_isolate_clients": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Reject past expires_at on POST
    let past = db::format_utc(db::now_utc() - chrono::Duration::minutes(10));
    let (st, _, err) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "bad-exp", "expires_at": past })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "VALIDATION_ERROR");

    // Create peer with future expires_at
    let future = db::format_utc(db::now_utc() + chrono::Duration::hours(2));
    let (st, _, created) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "temp-alice", "expires_at": future })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let alice_id = created["peer"]["id"].as_str().unwrap().to_string();
    let alice_pub = created["peer"]["public_key"].as_str().unwrap().to_string();
    assert_eq!(created["peer"]["expired"], false);
    assert_eq!(created["peer"]["expires_at"], future);
    assert_eq!(created["peer"]["lifetime_rx_bytes"], 0);
    assert_eq!(created["peer"]["lifetime_tx_bytes"], 0);

    // Simulate live kernel traffic before rebuild
    t.wg.set_mock_peer_stats(
        &alice_pub,
        PeerRuntimeStats {
            endpoint: Some("198.51.100.10:51820".into()),
            last_handshake_epoch_secs: Some(db::now_utc().timestamp() - 10),
            rx_bytes: 5000,
            tx_bytes: 7000,
        },
    );

    // GET /peers & /overview reflect unsynced live traffic in lifetime_rx_bytes/tx_bytes
    let (st, _, peers_list) = send(&t.app, Method::GET, "/api/v1/peers", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(peers_list["items"][0]["lifetime_rx_bytes"], 5000);
    assert_eq!(peers_list["items"][0]["lifetime_tx_bytes"], 7000);

    let (st, _, ov) = send(&t.app, Method::GET, "/api/v1/overview", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ov["stats"]["lifetime_rx_bytes"], 5000);
    assert_eq!(ov["stats"]["lifetime_tx_bytes"], 7000);

    // Rebuild wg0 -> snapshots 5000/7000, clears kernel stats, resets last_kernel_*
    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "47.122.104.92",
            "nft_isolate_clients": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // After rebuild, kernel stats are 0, but lifetime_rx/tx persist at 5000/7000
    let (st, _, peers_after_rebuild) =
        send(&t.app, Method::GET, "/api/v1/peers", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(peers_after_rebuild["items"][0]["runtime"]["rx_bytes"], 0);
    assert_eq!(peers_after_rebuild["items"][0]["lifetime_rx_bytes"], 5000);
    assert_eq!(peers_after_rebuild["items"][0]["lifetime_tx_bytes"], 7000);

    // New traffic after rebuild accumulates on top of persisted totals
    t.wg.set_mock_peer_stats(
        &alice_pub,
        PeerRuntimeStats {
            rx_bytes: 1200,
            tx_bytes: 800,
            ..Default::default()
        },
    );
    let (st, _, ov2) = send(&t.app, Method::GET, "/api/v1/overview", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ov2["stats"]["total_rx_bytes"], 1200);
    assert_eq!(ov2["stats"]["lifetime_rx_bytes"], 6200);
    assert_eq!(ov2["stats"]["lifetime_tx_bytes"], 7800);

    // Rotate keys -> snapshots 1200/800 before swap -> lifetime stays 6200/7800
    let (st, _, rot) = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/peers/{alice_id}/rotate-keys"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rot["peer"]["lifetime_rx_bytes"], 6200);
    assert_eq!(rot["peer"]["lifetime_tx_bytes"], 7800);

    // Force peer into expired state in DB and run sweep_expired_peers
    sqlx::query("UPDATE peers SET expires_at = ? WHERE id = ?")
        .bind(&past)
        .bind(&alice_id)
        .execute(&t.pool)
        .await
        .unwrap();

    let state_for_sweep = AppState {
        db: t.pool.clone(),
        wg: t.wg.clone(),
        firewall: t.fw.clone(),
        flows: t.flows.clone(),
        share_links: Arc::new(ShareLinkStore::new()),
        driver_mode: "mock",
        secure_cookie: false,
        wg_conf_path: PathBuf::from("/tmp/wgscope-test-wg0.conf"),
        flow_retention_days: 30,
        flow_flush_interval_secs: 10,
        peer_expiry_check_secs: 30,
    };
    let swept = wgscoped::peer_expiry::sweep_expired_peers(&state_for_sweep)
        .await
        .unwrap();
    assert_eq!(swept, 1);

    // Filter GET /peers?status=expired
    let (st, _, expired_list) = send(
        &t.app,
        Method::GET,
        "/api/v1/peers?status=expired",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(expired_list["items"].as_array().unwrap().len(), 1);
    assert_eq!(expired_list["items"][0]["expired"], true);
    assert_eq!(expired_list["items"][0]["enabled"], false);

    // Re-enabling expired peer without clearing/extending expires_at -> 400 VALIDATION_ERROR
    let (st, _, err) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/peers/{alice_id}"),
        Some(&cookie),
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "VALIDATION_ERROR");

    // Re-enabling while clearing expires_at: null succeeds
    let (st, _, reenabled) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/peers/{alice_id}"),
        Some(&cookie),
        Some(json!({ "enabled": true, "expires_at": null })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(reenabled["enabled"], true);
    assert_eq!(reenabled["expired"], false);
    assert!(reenabled["expires_at"].is_null());
}

#[tokio::test]
async fn phase3_flows_topology_endpoint() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "47.122.104.92",
            "nft_isolate_clients": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, _, p1) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "alice" })),
    )
    .await;
    let alice_id = p1["peer"]["id"].as_str().unwrap().to_string();
    let alice_pub = p1["peer"]["public_key"].as_str().unwrap().to_string();

    let now = db::now_utc();
    t.wg.set_mock_peer_stats(
        &alice_pub,
        PeerRuntimeStats {
            last_handshake_epoch_secs: Some(now.timestamp() - 15),
            ..Default::default()
        },
    );

    let now_ns = now.timestamp_nanos_opt().unwrap() as u64;
    let alice_ip = u32::from(std::net::Ipv4Addr::new(10, 88, 0, 2));
    let gw_ip = u32::from(std::net::Ipv4Addr::new(10, 88, 0, 1));
    let ext_ip = u32::from(std::net::Ipv4Addr::new(1, 1, 1, 1));

    // Flow 1: alice -> gw:22 (TCP, total 12000)
    t.flows.push_delta(RawFlowDelta {
        src_ip: alice_ip,
        dst_ip: gw_ip,
        src_port: 54000,
        dst_port: 22,
        proto: 6,
        direction: 0,
        delta_bytes: 4000,
        delta_packets: 10,
        first_seen_ns: now_ns - 5_000_000_000,
        last_seen_ns: now_ns - 1_000_000_000,
    });
    t.flows.push_delta(RawFlowDelta {
        src_ip: gw_ip,
        dst_ip: alice_ip,
        src_port: 22,
        dst_port: 54000,
        proto: 6,
        direction: 1,
        delta_bytes: 8000,
        delta_packets: 12,
        first_seen_ns: now_ns - 4_000_000_000,
        last_seen_ns: now_ns,
    });
    // Flow 2: alice -> gw ICMP (total 500)
    t.flows.push_delta(RawFlowDelta {
        src_ip: alice_ip,
        dst_ip: gw_ip,
        src_port: 0,
        dst_port: 0,
        proto: 1,
        direction: 0,
        delta_bytes: 500,
        delta_packets: 5,
        first_seen_ns: now_ns - 3_000_000_000,
        last_seen_ns: now_ns - 2_000_000_000,
    });
    // Flow 3: alice -> 1.1.1.1:53 (UDP, total 256)
    t.flows.push_delta(RawFlowDelta {
        src_ip: alice_ip,
        dst_ip: ext_ip,
        src_port: 51111,
        dst_port: 53,
        proto: 17,
        direction: 0,
        delta_bytes: 256,
        delta_packets: 2,
        first_seen_ns: now_ns - 2_000_000_000,
        last_seen_ns: now_ns - 1_000_000_000,
    });

    let deltas = t.flows.drain_deltas().unwrap();
    flush_deltas_to_db(&t.pool, deltas, now).await.unwrap();

    let (st, _, topo) = send(
        &t.app,
        Method::GET,
        "/api/v1/flows/topology?range=1h",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(topo["range"], "1h");

    let nodes = topo["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 3);

    let hub = nodes.iter().find(|n| n["ip"] == "10.88.0.1").unwrap();
    assert_eq!(hub["role"], "hub");
    assert_eq!(hub["online"], true);
    assert_eq!(hub["bytes_sent"], 8000);
    assert_eq!(hub["bytes_recv"], 4500);
    assert_eq!(hub["total_bytes"], 12500);
    assert_eq!(hub["flow_count"], 2);

    let alice = nodes.iter().find(|n| n["ip"] == "10.88.0.2").unwrap();
    assert_eq!(alice["role"], "peer");
    assert_eq!(alice["peer_id"], alice_id);
    assert_eq!(alice["online"], true);
    assert_eq!(alice["bytes_sent"], 4756);
    assert_eq!(alice["bytes_recv"], 8000);
    assert_eq!(alice["total_bytes"], 12756);
    assert_eq!(alice["flow_count"], 3);

    let ext = nodes.iter().find(|n| n["ip"] == "1.1.1.1").unwrap();
    assert_eq!(ext["role"], "external");
    assert!(ext["peer_id"].is_null());
    assert_eq!(ext["total_bytes"], 256);

    let edges = topo["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2);
    assert_eq!(edges[0]["src_ip"], "10.88.0.2");
    assert_eq!(edges[0]["dst_ip"], "10.88.0.1");
    assert_eq!(edges[0]["total_bytes"], 12500);
    assert_eq!(edges[0]["flow_count"], 2);
    assert_eq!(edges[0]["protocols"], json!(["TCP:22", "ICMP"]));

    assert_eq!(edges[1]["src_ip"], "10.88.0.2");
    assert_eq!(edges[1]["dst_ip"], "1.1.1.1");
    assert_eq!(edges[1]["protocols"], json!(["UDP:53"]));
}

#[tokio::test]
async fn phase4_peer_groups_and_group_acls_expand_dynamically() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "198.51.100.10",
            "nft_isolate_clients": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let create_peer = |alias: &str| {
        let app = t.app.clone();
        let ck = cookie.clone();
        let name = alias.to_string();
        async move {
            let (code, _, body) = send(
                &app,
                Method::POST,
                "/api/v1/peers",
                Some(&ck),
                Some(json!({ "alias": name })),
            )
            .await;
            assert_eq!(code, StatusCode::CREATED);
            body["peer"]["id"].as_str().unwrap().to_string()
        }
    };

    let alice_id = create_peer("alice").await;
    let bob_id = create_peer("bob").await;
    let db_id = create_peer("pg-prod").await;

    // Create groups: devs (alice, bob), databases (pg-prod)
    let (st, _, devs_grp) = send(
        &t.app,
        Method::POST,
        "/api/v1/groups",
        Some(&cookie),
        Some(json!({
            "name": "devs",
            "description": "Engineering laptops",
            "member_peer_ids": [&alice_id, &bob_id]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let devs_id = devs_grp["id"].as_str().unwrap().to_string();
    assert_eq!(devs_grp["member_count"], 2);

    let (st, _, dbs_grp) = send(
        &t.app,
        Method::POST,
        "/api/v1/groups",
        Some(&cookie),
        Some(json!({
            "name": "databases",
            "member_peer_ids": [&db_id]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let dbs_id = dbs_grp["id"].as_str().unwrap().to_string();

    // Filter peers by group_id
    let (st, _, filtered_peers) = send(
        &t.app,
        Method::GET,
        &format!("/api/v1/peers?group_id={devs_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(filtered_peers["items"].as_array().unwrap().len(), 2);

    // Group-to-group ACL: devs -> databases TCP:5432 one-way
    let (st, _, g2g_acl) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_type": "group",
            "src_id": &devs_id,
            "dst_type": "group",
            "dst_id": &dbs_id,
            "proto": "tcp",
            "dst_port": 5432,
            "bidirectional": false,
            "remark": "Devs access Postgres"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(g2g_acl["expanded_pair_count"], 2);
    assert_eq!(g2g_acl["active_in_firewall"], true);

    // Intra-group mesh ACL: devs -> devs ICMP bidirectional
    let (st, _, intra_acl) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_type": "group",
            "src_id": &devs_id,
            "dst_type": "group",
            "dst_id": &devs_id,
            "proto": "icmp",
            "bidirectional": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(intra_acl["expanded_pair_count"], 2);

    let policy = t.fw.policy();
    assert!(
        policy
            .tcp_port_rules
            .contains(&("10.88.0.2".into(), "10.88.0.4".into(), 5432))
    );
    assert!(
        policy
            .tcp_port_rules
            .contains(&("10.88.0.3".into(), "10.88.0.4".into(), 5432))
    );
    assert!(
        policy
            .icmp_pairs
            .contains(&("10.88.0.2".into(), "10.88.0.3".into()))
    );
    assert!(
        !policy
            .icmp_pairs
            .contains(&("10.88.0.2".into(), "10.88.0.2".into()))
    );

    // Disabling bob removes bob's expanded rules from nftables
    let (st, _, _) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/peers/{bob_id}"),
        Some(&cookie),
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let policy_after_disable = t.fw.policy();
    assert_eq!(policy_after_disable.tcp_port_rules.len(), 1);
    assert!(policy_after_disable.icmp_pairs.is_empty());

    // Delete databases group -> cascades its ACL rules
    let (st, _, _) = send(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/groups/{dbs_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(t.fw.policy().tcp_port_rules.is_empty());
}

#[tokio::test]
async fn phase4_subnet_router_and_outbound_nat() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "198.51.100.10",
            "nft_isolate_clients": true,
            "nat_enabled": true,
            "nat_egress_interface": "eth0"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let nat = t.fw.nat_config();
    assert!(nat.enabled);
    assert_eq!(nat.wg_subnet_cidr, "10.88.0.0/24");
    assert_eq!(nat.egress_interface.as_deref(), Some("eth0"));
    assert!(t.fw.is_nat_active().await.unwrap());

    // Reject 0.0.0.0/0 and wg0 overlap
    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({
            "alias": "bad-default",
            "routed_subnets": ["0.0.0.0/0"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({
            "alias": "bad-overlap",
            "routed_subnets": ["10.88.0.0/25"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Create gateway peer advertising office LAN 192.168.10.0/24
    let (st, _, gw_res) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({
            "alias": "office-gw",
            "routed_subnets": ["192.168.10.5/24"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let gw_id = gw_res["peer"]["id"].as_str().unwrap().to_string();
    assert_eq!(gw_res["peer"]["routed_subnets"], json!(["192.168.10.0/24"]));
    // Peer advertising 192.168.10.0/24 does not include its own advertised subnet in default client_allowed_ips
    assert_eq!(gw_res["peer"]["client_allowed_ips"], "10.88.0.0/24");
    assert_eq!(t.wg.active_routes(), vec!["192.168.10.0/24".to_string()]);
    assert!(
        t.wg.last_written_conf()
            .contains("AllowedIPs = 10.88.0.2/32, 192.168.10.0/24")
    );

    // Second peer cannot claim overlapping subnet
    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({
            "alias": "laptop",
            "routed_subnets": ["192.168.10.128/25"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // New peer with omitted client_allowed_ips automatically inherits active advertised subnets
    let (st, _, laptop_res) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "laptop" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let laptop_id = laptop_res["peer"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        laptop_res["peer"]["client_allowed_ips"],
        "10.88.0.0/24, 192.168.10.0/24"
    );
    assert!(
        laptop_res["provisioning"]["client_config"]
            .as_str()
            .unwrap()
            .contains("AllowedIPs = 10.88.0.0/24, 192.168.10.0/24\n")
    );

    // Explicit client_allowed_ips is respected verbatim without force-appending
    let (st, _, explicit_res) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({
            "alias": "restricted-client",
            "client_allowed_ips": "10.88.0.0/24"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(explicit_res["peer"]["client_allowed_ips"], "10.88.0.0/24");
    let restricted_id = explicit_res["peer"]["id"].as_str().unwrap().to_string();

    // Rotate keys with sync_advertised_subnets: false preserves existing client_allowed_ips
    let (st, _, rot_no_sync) = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/peers/{restricted_id}/rotate-keys"),
        Some(&cookie),
        Some(json!({ "sync_advertised_subnets": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rot_no_sync["peer"]["client_allowed_ips"], "10.88.0.0/24");

    // Rotate keys with default body syncs active advertised subnets into client_allowed_ips & config
    let (st, _, rot_sync) = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/peers/{restricted_id}/rotate-keys"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        rot_sync["peer"]["client_allowed_ips"],
        "10.88.0.0/24, 192.168.10.0/24"
    );
    assert!(
        rot_sync["provisioning"]["client_config"]
            .as_str()
            .unwrap()
            .contains("AllowedIPs = 10.88.0.0/24, 192.168.10.0/24\n")
    );

    // Gateway peer rotating its own keys does not pull its own advertised subnet into AllowedIPs
    let (st, _, gw_rot) = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/peers/{gw_id}/rotate-keys"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(gw_rot["peer"]["client_allowed_ips"], "10.88.0.0/24");

    // ACL between laptop and office-gw includes both 10.88.0.2 and 192.168.10.0/24
    let (st, _, acl_res) = send(
        &t.app,
        Method::POST,
        "/api/v1/acls",
        Some(&cookie),
        Some(json!({
            "src_peer_id": &laptop_id,
            "dst_peer_id": &gw_id,
            "proto": "tcp",
            "dst_port": 443,
            "bidirectional": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(acl_res["expanded_pair_count"], 2);

    let policy = t.fw.policy();
    assert!(
        policy
            .tcp_port_rules
            .contains(&("10.88.0.3".into(), "10.88.0.2".into(), 443))
    );
    assert!(
        policy
            .tcp_port_rules
            .contains(&("10.88.0.3".into(), "192.168.10.0/24".into(), 443))
    );

    // Inject flow targeting LAN host 192.168.10.42 behind office-gw and inspect topology attribution
    let now = db::now_utc();
    let now_ns = now.timestamp_nanos_opt().unwrap() as u64;
    t.flows.push_delta(RawFlowDelta {
        src_ip: u32::from(std::net::Ipv4Addr::new(10, 88, 0, 3)),
        dst_ip: u32::from(std::net::Ipv4Addr::new(192, 168, 10, 42)),
        src_port: 52000,
        dst_port: 443,
        proto: 6,
        direction: 0,
        delta_bytes: 4096,
        delta_packets: 8,
        first_seen_ns: now_ns - 1_000_000_000,
        last_seen_ns: now_ns,
    });
    t.flows.push_delta(RawFlowDelta {
        src_ip: u32::from(std::net::Ipv4Addr::new(10, 88, 0, 3)),
        dst_ip: u32::from(std::net::Ipv4Addr::new(10, 88, 0, 255)),
        src_port: 138,
        dst_port: 138,
        proto: 17,
        direction: 0,
        delta_bytes: 256,
        delta_packets: 1,
        first_seen_ns: now_ns - 1_000_000_000,
        last_seen_ns: now_ns,
    });
    let deltas = t.flows.drain_deltas().unwrap();
    flush_deltas_to_db(&t.pool, deltas, now).await.unwrap();

    let (st, _, topo_json) = send(
        &t.app,
        Method::GET,
        "/api/v1/flows/topology?range=1h",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let topo_nodes = topo_json["nodes"].as_array().unwrap();
    let gw_node = topo_nodes.iter().find(|n| n["ip"] == "10.88.0.2").unwrap();
    assert_eq!(gw_node["routed_subnets"], json!(["192.168.10.0/24"]));
    assert_eq!(gw_node["is_broadcast"], false);
    let lan_node = topo_nodes
        .iter()
        .find(|n| n["ip"] == "192.168.10.42")
        .unwrap();
    assert_eq!(lan_node["role"], "external");
    assert_eq!(lan_node["is_broadcast"], false);
    assert_eq!(lan_node["routed_via_ip"], "10.88.0.2");
    assert_eq!(lan_node["routed_via_alias"], "office-gw");
    assert_eq!(lan_node["routed_via_subnet"], "192.168.10.0/24");
    let bcast_node = topo_nodes
        .iter()
        .find(|n| n["ip"] == "10.88.0.255")
        .unwrap();
    assert_eq!(bcast_node["role"], "external");
    assert_eq!(bcast_node["is_broadcast"], true);

    // Flow Audit & Summary attribute routed LAN endpoints and include peer routed_subnets when filtering
    let (st, _, flows_by_peer) = send(
        &t.app,
        Method::GET,
        &format!("/api/v1/flows?peer_id={gw_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let peer_flow_items = flows_by_peer["items"].as_array().unwrap();
    assert_eq!(peer_flow_items.len(), 1);
    assert_eq!(peer_flow_items[0]["dst_ip"], "192.168.10.42");
    assert_eq!(peer_flow_items[0]["dst_routed_via_ip"], "10.88.0.2");
    assert_eq!(peer_flow_items[0]["dst_routed_via_alias"], "office-gw");
    assert_eq!(
        peer_flow_items[0]["dst_routed_via_subnet"],
        "192.168.10.0/24"
    );

    let (st, _, flows_by_gw_q) = send(
        &t.app,
        Method::GET,
        "/api/v1/flows?q=office-gw",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(flows_by_gw_q["items"].as_array().unwrap().len(), 1);

    let (st, _, summary_json) = send(
        &t.app,
        Method::GET,
        "/api/v1/flows/summary?range=1h",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let top_dst = summary_json["top_destinations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ip"] == "192.168.10.42")
        .unwrap();
    assert_eq!(top_dst["routed_via_ip"], "10.88.0.2");
    assert_eq!(top_dst["routed_via_alias"], "office-gw");
    assert_eq!(top_dst["routed_via_subnet"], "192.168.10.0/24");

    // Assigning a custom IP alias updates existing flow queries & summary immediately
    let (st, _, _) = send(
        &t.app,
        Method::PUT,
        "/api/v1/aliases",
        Some(&cookie),
        Some(json!({
            "ip": "192.168.10.42",
            "alias": "Office NAS",
            "remark": "Synology behind office-gw"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, flows_by_alias) = send(
        &t.app,
        Method::GET,
        "/api/v1/flows?q=Office%20NAS",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let alias_items = flows_by_alias["items"].as_array().unwrap();
    assert_eq!(alias_items.len(), 1);
    assert_eq!(alias_items[0]["dst_alias_snapshot"], "Office NAS");
    assert_eq!(alias_items[0]["dst_routed_via_alias"], "office-gw");

    let (st, _, summary_after_alias) = send(
        &t.app,
        Method::GET,
        "/api/v1/flows/summary?range=1h",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let top_dst_after = summary_after_alias["top_destinations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ip"] == "192.168.10.42")
        .unwrap();
    assert_eq!(top_dst_after["alias"], "Office NAS");
    assert_eq!(top_dst_after["routed_via_alias"], "office-gw");

    // Disabling office-gw withdraws its kernel route and excludes its subnet from subsequent new peer defaults
    let (st, _, _) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/peers/{gw_id}"),
        Some(&cookie),
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(t.wg.active_routes().is_empty());

    let (st, _, post_disable_res) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "post-disable-client" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(post_disable_res["peer"]["client_allowed_ips"], "10.88.0.0/24");

    // Interface API exposes active_routed_subnets & NAT controls
    let (st, _, iface_json) = send(
        &t.app,
        Method::GET,
        "/api/v1/interface",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(iface_json["nat_enabled"], true);
    assert_eq!(iface_json["nat_active"], true);
    assert_eq!(iface_json["nat_egress_interface"], "eth0");
}

#[tokio::test]
async fn phase4_firewall_drop_collector_and_api() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "198.51.100.10",
            "nft_isolate_clients": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, _, p1) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "alice" })),
    )
    .await;
    let alice_id = p1["peer"]["id"].as_str().unwrap().to_string();

    let (_, _, p2) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "db-host" })),
    )
    .await;
    let db_id = p2["peer"]["id"].as_str().unwrap().to_string();

    t.fw.push_mock_drop_event(RawFirewallDropEvent {
        occurred_at: "2026-12-07T08:00:00Z".into(),
        src_ip: "10.88.0.2".into(),
        src_port: 55112,
        dst_ip: "10.88.0.3".into(),
        dst_port: 5432,
        proto: "TCP".into(),
        packet_len: 60,
        in_iface: "wg0".into(),
        out_iface: "wg0".into(),
        journal_cursor: Some("cur-1".into()),
    });
    t.fw.push_mock_drop_event(RawFirewallDropEvent {
        occurred_at: "2026-12-07T08:00:05Z".into(),
        src_ip: "10.88.0.2".into(),
        src_port: 0,
        dst_ip: "10.88.0.3".into(),
        dst_port: 0,
        proto: "ICMP".into(),
        packet_len: 84,
        in_iface: "wg0".into(),
        out_iface: "wg0".into(),
        journal_cursor: Some("cur-2".into()),
    });

    let mut cursor = None;
    let count = firewall_drops::poll_and_persist_drops(&t.state, &mut cursor)
        .await
        .unwrap();
    assert_eq!(count, 2);
    assert_eq!(cursor.as_deref(), Some("cur-2"));

    // Duplicate cursor should be ignored safely by UNIQUE index
    t.fw.push_mock_drop_event(RawFirewallDropEvent {
        occurred_at: "2026-12-07T08:00:05Z".into(),
        src_ip: "10.88.0.2".into(),
        src_port: 0,
        dst_ip: "10.88.0.3".into(),
        dst_port: 0,
        proto: "ICMP".into(),
        packet_len: 84,
        in_iface: "wg0".into(),
        out_iface: "wg0".into(),
        journal_cursor: Some("cur-2".into()),
    });
    assert_eq!(
        firewall_drops::poll_and_persist_drops(&t.state, &mut cursor)
            .await
            .unwrap(),
        0
    );

    let (st, _, drops_res) = send(
        &t.app,
        Method::GET,
        "/api/v1/acls/drops?proto=TCP",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(drops_res["total"], 1);
    assert_eq!(drops_res["logging_active"], true);
    assert_eq!(drops_res["counter"]["packets"], 3);
    let item = &drops_res["items"][0];
    assert_eq!(item["src_alias"], "alice");
    assert_eq!(item["src_peer_id"], alice_id);
    assert_eq!(item["dst_alias"], "db-host");
    assert_eq!(item["dst_peer_id"], db_id);
    assert_eq!(item["dst_port"], 5432);

    let (st, _, _) = send(
        &t.app,
        Method::DELETE,
        "/api/v1/acls/drops",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, _, empty_res) = send(
        &t.app,
        Method::GET,
        "/api/v1/acls/drops",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(empty_res["total"], 0);
}

#[tokio::test]
async fn phase5_totp_2fa_setup_login_recovery_and_disable() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    let (st, _, status_before) =
        send(&t.app, Method::GET, "/api/v1/auth/status", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_before["totp_enabled"], false);

    // Setup TOTP
    let (st, _, setup_res) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/totp/setup",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let secret = setup_res["secret"].as_str().unwrap().to_string();
    assert!(
        setup_res["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/WGScope:admin")
    );

    // Compute valid TOTP for current time step
    let raw_secret = totp::base32_decode(&secret).unwrap();
    let now_step = (db::now_utc().timestamp().max(0) as u64) / 30;
    let valid_code = totp::hotp_code(&raw_secret, now_step);

    // Wrong code fails enable
    let (st, _, bad_enable) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/totp/enable",
        Some(&cookie),
        Some(json!({ "code": "000000" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(bad_enable["error"]["code"], "INVALID_TOTP_CODE");

    // Valid code enables 2FA and returns 8 recovery codes
    let (st, _, enable_res) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/totp/enable",
        Some(&cookie),
        Some(json!({ "code": &valid_code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let recovery_codes: Vec<String> = enable_res["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(recovery_codes.len(), 8);

    // Unauthenticated status must NOT leak totp_enabled
    let (st, _, anon_status) = send(&t.app, Method::GET, "/api/v1/auth/status", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(anon_status["totp_enabled"], false);

    // Login without TOTP code gets 401 TOTP_REQUIRED
    let (st, _, no_totp) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(no_totp["error"]["code"], "TOTP_REQUIRED");

    // Login with TOTP succeeds
    let (st, headers2, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({
            "username": "admin",
            "password": "strongpassword123",
            "totp_code": &valid_code
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie2 = extract_cookie(&headers2);

    // Login with one-time recovery code succeeds once and fails the second time
    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({
            "username": "admin",
            "password": "strongpassword123",
            "totp_code": &recovery_codes[0]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, replay) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({
            "username": "admin",
            "password": "strongpassword123",
            "totp_code": &recovery_codes[0]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(replay["error"]["code"], "INVALID_TOTP_CODE");

    // Disable 2FA
    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/totp/disable",
        Some(&cookie2),
        Some(json!({
            "password": "strongpassword123",
            "code": &valid_code
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Login without TOTP succeeds again
    let (st, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn phase5_one_time_share_link_preview_passcode_and_burn() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    let (_, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "198.51.100.10"
        })),
    )
    .await;

    let (st, _, peer_res) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({ "alias": "alice-phone" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let peer_id = peer_res["peer"]["id"].as_str().unwrap();
    let client_config = peer_res["provisioning"]["client_config"].as_str().unwrap();

    // Create passcode-protected one-time share link
    let (st, _, share_res) = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/peers/{peer_id}/share-link"),
        Some(&cookie),
        Some(json!({
            "client_config": client_config,
            "ttl_secs": 600,
            "passcode": "9527"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(share_res["requires_passcode"], true);
    let token = share_res["token"].as_str().unwrap().to_string();

    // Public GET inspects metadata without burning
    let (st, _, meta) = send(
        &t.app,
        Method::GET,
        &format!("/api/v1/share/{token}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(meta["peer_alias"], "alice-phone");
    assert_eq!(meta["requires_passcode"], true);

    // Wrong passcode returns 401 and keeps link alive (for up to 4 failures)
    let (st, _, _) = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/share/{token}/claim"),
        None,
        Some(json!({ "passcode": "0000" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Valid passcode claims config and burns link
    let (st, _, claimed) = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/share/{token}/claim"),
        None,
        Some(json!({ "passcode": "9527" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(claimed["client_config"], client_config);

    // Subsequent inspect or claim returns 404
    let (st, _, _) = send(
        &t.app,
        Method::GET,
        &format!("/api/v1/share/{token}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/share/{token}/claim"),
        None,
        Some(json!({ "passcode": "9527" })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn phase5_peer_quota_auto_revoke_reset_and_rate_limits() {
    let t = setup_test_app().await;
    let (_, headers, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username": "admin", "password": "strongpassword123" })),
    )
    .await;
    let cookie = extract_cookie(&headers);

    let (_, _, _) = send(
        &t.app,
        Method::POST,
        "/api/v1/interface/rebuild",
        Some(&cookie),
        Some(json!({
            "address_cidr": "10.88.0.1/24",
            "listen_port": 51820,
            "endpoint": "198.51.100.10"
        })),
    )
    .await;

    // Create peer with 1000-byte quota and rate limits (20 Mbps down, 10 Mbps up)
    let (st, _, create_res) = send(
        &t.app,
        Method::POST,
        "/api/v1/peers",
        Some(&cookie),
        Some(json!({
            "alias": "metered-laptop",
            "quota_bytes": 1000,
            "rate_limit_down_kbps": 20000,
            "rate_limit_up_kbps": 10000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let peer_id = create_res["peer"]["id"].as_str().unwrap().to_string();
    let pub_key = create_res["peer"]["public_key"].as_str().unwrap().to_string();
    assert_eq!(create_res["peer"]["quota_bytes"], 1000);
    assert_eq!(create_res["peer"]["quota_used_bytes"], 0);
    assert_eq!(create_res["peer"]["quota_exceeded"], false);
    assert_eq!(create_res["peer"]["rate_limit_down_kbps"], 20000);
    assert_eq!(create_res["peer"]["rate_limit_up_kbps"], 10000);

    let limits = t.wg.active_rate_limits();
    assert_eq!(limits.len(), 1);
    assert_eq!(limits[0].down_kbps, Some(20000));
    assert_eq!(limits[0].up_kbps, Some(10000));

    // Inject runtime bytes exceeding 1000-byte quota
    t.wg.set_mock_peer_stats(
        &pub_key,
        PeerRuntimeStats {
            rx_bytes: 700,
            tx_bytes: 500,
            ..Default::default()
        },
    );

    let revoked = peer_expiry::sweep_quota_exceeded_peers(&t.state).await.unwrap();
    assert_eq!(revoked, 1);
    assert!(t.wg.active_rate_limits().is_empty());
    assert!(!t.wg.active_peer_keys().contains(&pub_key));

    // Re-enabling without resetting/raising quota fails 400
    let (st, _, _) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/peers/{peer_id}"),
        Some(&cookie),
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Reset quota & re-enable: lifetime bytes stay 700/500 while quota_used_bytes resets to 0
    let (st, _, reset_res) = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/peers/{peer_id}"),
        Some(&cookie),
        Some(json!({
            "reset_quota": true,
            "enabled": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(reset_res["enabled"], true);
    assert_eq!(reset_res["quota_exceeded"], false);
    assert_eq!(reset_res["quota_used_bytes"], 0);
    assert_eq!(reset_res["lifetime_rx_bytes"], 700);
    assert_eq!(reset_res["lifetime_tx_bytes"], 500);
    assert_eq!(t.wg.active_rate_limits().len(), 1);
}
