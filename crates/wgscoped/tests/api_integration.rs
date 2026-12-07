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
    firewall::{FirewallDriver, mock::MockFirewall},
    state::AppState,
    wg::{PeerRuntimeStats, mock::MockWireGuardDriver},
};

struct TestHarness {
    app: Router,
    pool: SqlitePool,
    wg: Arc<MockWireGuardDriver>,
    fw: Arc<MockFirewall>,
}

async fn setup_test_app() -> TestHarness {
    let pool = db::init_in_memory_db().await.expect("init in-memory db");
    let wg = Arc::new(MockWireGuardDriver::new());
    let fw = Arc::new(MockFirewall::new());
    let state = AppState {
        db: pool.clone(),
        wg: wg.clone(),
        firewall: fw.clone(),
        driver_mode: "mock",
        secure_cookie: false,
        wg_conf_path: PathBuf::from("/tmp/wgscope-test-wg0.conf"),
    };
    let app = build_router(state);
    TestHarness { app, pool, wg, fw }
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
