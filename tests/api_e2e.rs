use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use restic_backup_manager::{
    api::{AppState, build_router},
    auth::ensure_admin_user,
    config::AppConfig,
    crypto::SecretCipher,
    db::init_pool,
    restic::ResticRunner,
    scheduler::Scheduler,
};
use sqlx::SqlitePool;
use std::{
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use tower::ServiceExt;
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse, Url};
use webauthn_rs_proto::AllowCredentials;

fn create_fake_restic_script(dir: &Path) -> PathBuf {
    let script_path = dir.join("fake-restic");
    let script = r#"#!/bin/sh
# Minimal fake restic binary for end-to-end integration tests
# Skip global flags (--compression, --pack-size, --limit-upload, --limit-download, --option)
while [ $# -gt 0 ]; do
  case "$1" in
    --compression|--pack-size|--limit-upload|--limit-download|--option)
      shift 2 ;;
    *)
      break ;;
  esac
done

CMD="$1"
shift

case "$CMD" in
  version)
    echo "restic 0.17.3 (fake-test)"
    exit 0
    ;;
  init)
    echo "created restic repository test1234 at $RESTIC_REPOSITORY"
    exit 0
    ;;
  cat)
    echo '{"version":2,"id":"test1234","chunker_polynomial":"3da3358b4dc173"}'
    exit 0
    ;;
  stats)
    echo '{"total_size":4096,"total_file_count":2}'
    exit 0
    ;;
  backup)
    echo '{"message_type":"status","percent_done":1.0,"total_files":2}'
    echo '{"message_type":"summary","files_new":2,"files_changed":0,"files_unmodified":0,"dirs_new":1,"dirs_changed":0,"dirs_unmodified":0,"data_added":1024,"total_files_processed":2,"total_bytes_processed":1024,"total_duration":0.42,"snapshot_id":"a1b2c3d4e5f60718293a4b5c6d7e8f90"}'
    exit 0
    ;;
  forget)
    echo "Applying Policy: keep 7 daily"
    exit 0
    ;;
  snapshots)
    echo '[{"id":"a1b2c3d4e5f60718293a4b5c6d7e8f90","short_id":"a1b2c3d4","time":"2026-12-05T19:00:00Z","paths":["/sources/docs"],"hostname":"backup-box","tags":["automated"]}]'
    exit 0
    ;;
  ls)
    echo '{"struct_type":"snapshot","id":"a1b2c3d4e5f60718293a4b5c6d7e8f90"}'
    echo '{"struct_type":"node","name":"sources","type":"dir","path":"/sources","permissions":"drwxr-xr-x"}'
    echo '{"struct_type":"node","name":"docs","type":"dir","path":"/sources/docs","permissions":"drwxr-xr-x"}'
    echo '{"struct_type":"node","name":"hello.txt","type":"file","path":"/sources/docs/hello.txt","size":13,"permissions":"-rw-r--r--","mtime":"2026-12-05T18:00:00Z"}'
    exit 0
    ;;
  dump)
    if [ "$2" = "/missing" ]; then
      echo "Fatal: path not found in snapshot" >&2
      exit 1
    fi
    printf "hello restic!"
    exit 0
    ;;
  restore)
    echo "restoring snapshot to target"
    exit 0
    ;;
  *)
    echo "unknown command: $CMD" >&2
    exit 1
    ;;
esac
"#;
    std::fs::write(&script_path, script).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    script_path
}

async fn read_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

fn extract_cookie(resp: &axum::response::Response) -> String {
    resp.headers()
        .get(header::SET_COOKIE)
        .expect("missing Set-Cookie header")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

fn test_config(tmp: &Path, restic_bin: &Path, sources_dir: &Path) -> AppConfig {
    AppConfig {
        bind_addr: "127.0.0.1:0".into(),
        data_dir: tmp.join("data"),
        database_url: "sqlite::memory:".into(),
        restic_bin: restic_bin.display().to_string(),
        restic_cache_dir: tmp.join("cache"),
        backup_roots: vec![sources_dir.to_path_buf()],
        allow_unrestricted_paths: false,
        admin_username: "admin".into(),
        admin_password: None,
        secret_key_hex: None,
        webauthn_rp_id: Some("localhost".into()),
        webauthn_rp_origin: Some("http://localhost:8080".into()),
        webauthn_rp_name: "Restic Backup Manager".into(),
        session_ttl_hours: 24,
        cookie_secure: false,
        trust_proxy_headers: false,
        scheduler_interval_secs: 60,
    }
}

/// Builds the router over a fresh in-memory database.
/// Returns the router and the generated admin password.
async fn build_app(config: AppConfig) -> (Router, String) {
    let (app, initial_pw, _) = build_app_with_pool(config).await;
    (app, initial_pw)
}

/// Like `build_app`, and also returns the database pool.
async fn build_app_with_pool(config: AppConfig) -> (Router, String, SqlitePool) {
    let cipher = SecretCipher::from_key_bytes([9u8; 32]);
    let pool = init_pool("sqlite::memory:").await.unwrap();
    let initial_pw = ensure_admin_user(&pool, &config)
        .await
        .unwrap()
        .expect("expected generated first-start admin password");

    let runner = ResticRunner::new(config.restic_bin.clone(), config.restic_cache_dir.clone());
    let scheduler = Arc::new(Scheduler::new(pool.clone(), cipher.clone(), runner.clone(), 60));
    scheduler.initialize().await.unwrap();

    let app = build_router(AppState {
        pool: pool.clone(),
        config: Arc::new(config),
        cipher,
        runner,
        scheduler,
        limiter: Arc::default(),
    });
    (app, initial_pw, pool)
}

/// Sends a JSON POST and returns the response.
async fn post_json(
    app: &Router,
    uri: &str,
    cookie: Option<&str>,
    body: serde_json::Value,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        req = req.header(header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

async fn login(app: &Router, username: &str, password: &str) -> axum::response::Response {
    let body = serde_json::json!({ "username": username, "password": password });
    post_json(app, "/api/auth/login", None, body).await
}

async fn status_of_me(app: &Router, cookie: &str) -> StatusCode {
    app.clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/me")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn end_to_end_auth_passkey_jobs_and_snapshot_browser() {
    let tmp = std::env::temp_dir().join(format!("rbm-e2e-{}", uuid::Uuid::new_v4()));
    let sources_dir = tmp.join("sources");
    let docs_dir = sources_dir.join("docs");
    std::fs::create_dir_all(&docs_dir).unwrap();
    std::fs::write(docs_dir.join("hello.txt"), "hello restic!").unwrap();

    let fake_restic = create_fake_restic_script(&tmp);

    let config = test_config(&tmp, &fake_restic, &sources_dir);
    let (app, initial_pw) = build_app(config).await;
    assert_eq!(initial_pw.len(), 24);

    // 1. Health check is public; protected endpoint rejects unauthenticated requests
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/repositories").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Password login with first-start generated admin password
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "username": "admin", "password": initial_pw }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let session_cookie = extract_cookie(&resp);
    let login_body = read_json(resp).await;
    assert_eq!(login_body["user"]["username"], "admin");

    // 3. Full WebAuthn Passkey registration & login over HTTP using webauthn-rs + SoftPasskey
    let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let origin_url = Url::parse("http://localhost:8080").unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/passkey/register/start")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let reg_start = read_json(resp).await;
    let reg_state_id = reg_start["stateId"].as_str().unwrap().to_string();
    assert_eq!(
        reg_start["publicKey"]["authenticatorSelection"]["residentKey"],
        "required"
    );
    let mut ccr: CreationChallengeResponse = serde_json::from_value(
        serde_json::json!({ "publicKey": reg_start["publicKey"] }),
    )
    .unwrap();
    // SoftPasskey refuses to create a discoverable credential, so drop the requirement.
    let selection = ccr.public_key.authenticator_selection.as_mut().unwrap();
    selection.resident_key = None;
    selection.require_resident_key = false;
    let reg_cred = authenticator
        .do_registration(origin_url.clone(), ccr)
        .unwrap();
    let cred_id = reg_cred.raw_id.clone();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/passkey/register/finish")
                .header(header::COOKIE, &session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "stateId": reg_state_id,
                        "name": "Test Passkey",
                        "credential": reg_cred,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Sign in with passkey (no session cookie)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/passkey/login/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let auth_start = read_json(resp).await;
    let auth_state_id = auth_start["stateId"].as_str().unwrap().to_string();
    let mut rcr: RequestChallengeResponse = serde_json::from_value(
        serde_json::json!({ "publicKey": auth_start["publicKey"] }),
    )
    .unwrap();
    // SoftPasskey cannot look up discoverable credentials, so name the credential for it and
    // add the user handle that a discoverable authenticator returns.
    assert!(rcr.public_key.allow_credentials.is_empty());
    rcr.public_key.allow_credentials = vec![AllowCredentials {
        type_: "public-key".into(),
        id: cred_id,
        transports: None,
    }];
    let mut auth_cred = authenticator
        .do_authentication(origin_url, rcr)
        .unwrap();
    let admin_id = uuid::Uuid::parse_str(login_body["user"]["id"].as_str().unwrap()).unwrap();
    auth_cred.response.user_handle = Some(admin_id.as_bytes().to_vec().into());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/passkey/login/finish")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "stateId": auth_state_id,
                        "credential": auth_cred,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let passkey_cookie = extract_cookie(&resp);

    // 4. Container mapped path browser respects BACKUP_ROOTS
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/fs/browse")
                .header(header::COOKIE, &passkey_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let fs_body = read_json(resp).await;
    assert_eq!(fs_body["entries"][0]["name"], "docs");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/fs/browse?path=/etc")
                .header(header::COOKIE, &passkey_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 5. Create repository with init=true
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/repositories")
                .header(header::COOKIE, &passkey_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "Local Repo",
                        "uri": "/backups/local",
                        "password": "repo-secret-password",
                        "env": { "AWS_ACCESS_KEY_ID": "AKIA_TEST" },
                        "compression": "auto",
                        "init": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let repo_body = read_json(resp).await;
    let repo_id = repo_body["repository"]["id"].as_str().unwrap().to_string();
    assert!(repo_body["init_output"].as_str().unwrap().contains("created restic repository"));
    assert!(repo_body["repository"].get("password").is_none());

    // 6. Create scheduled backup job with retention policy and run it manually
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/jobs")
                .header(header::COOKIE, &passkey_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "Nightly Docs",
                        "repository_id": repo_id,
                        "paths": [docs_dir.display().to_string()],
                        "schedule": "0 2 * * *",
                        "enabled": true,
                        "tags": ["automated"],
                        "excludes": ["*.tmp"],
                        "exclude_caches": true,
                        "retention_enabled": true,
                        "keep_daily": 7,
                        "auto_prune": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let job_body = read_json(resp).await;
    let job_id = job_body["id"].as_str().unwrap().to_string();
    assert!(job_body["next_run_at"].is_string());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/jobs/{job_id}/run"))
                .header(header::COOKIE, &passkey_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let run_body = read_json(resp).await;
    let run_id = run_body["id"].as_str().unwrap().to_string();

    // Poll until background job finishes
    let mut final_run = serde_json::Value::Null;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/runs/{run_id}"))
                    .header(header::COOKIE, &passkey_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        final_run = read_json(resp).await;
        if final_run["status"] != "running" {
            break;
        }
    }
    assert_eq!(final_run["status"], "succeeded");
    assert_eq!(final_run["snapshot_id"], "a1b2c3d4e5f60718293a4b5c6d7e8f90");
    assert_eq!(final_run["files_new"], 2);
    assert_eq!(final_run["data_added"], 1024);
    assert!(
        final_run["log_output"]
            .as_str()
            .unwrap()
            .contains("Applying Policy: keep 7 daily")
    );

    // 7. List snapshots, browse snapshot directory contents, and dump file
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/repositories/{repo_id}/snapshots"))
                .header(header::COOKIE, &passkey_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let snaps = read_json(resp).await;
    let snap_id = snaps[0]["id"].as_str().unwrap().to_string();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/repositories/{repo_id}/snapshots/{snap_id}/ls?path=/sources/docs"
                ))
                .header(header::COOKIE, &passkey_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ls_body = read_json(resp).await;
    assert_eq!(ls_body["entries"][0]["name"], "hello.txt");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/repositories/{repo_id}/snapshots/{snap_id}/dump?path=/sources/docs/hello.txt"
                ))
                .header(header::COOKIE, &passkey_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let dumped = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&dumped[..], b"hello restic!");

    // A dump that fails before it writes output is an error, not an empty download
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/repositories/{repo_id}/snapshots/{snap_id}/dump?path=/missing"
                ))
                .header(header::COOKIE, &passkey_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        read_json(resp).await["error"],
        "Fatal: path not found in snapshot"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Returns a config for tests that never run restic or touch the filesystem.
fn bare_config() -> AppConfig {
    let none = Path::new("/nonexistent");
    test_config(none, none, none)
}

#[tokio::test]
async fn responses_carry_a_csp_that_blocks_inline_script() {
    let (app, _) = build_app(bare_config()).await;

    for uri in ["/", "/app.js", "/api/health", "/api/repositories"] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap_or_else(|| panic!("{uri}: missing Content-Security-Policy"))
            .to_str()
            .unwrap();
        let script_src = csp
            .split(';')
            .map(str::trim)
            .find(|d| d.starts_with("script-src "))
            .unwrap_or_else(|| panic!("{uri}: no script-src directive in {csp}"));
        assert_eq!(script_src, "script-src 'self'", "{uri}");
    }
}

/// Returns each inline event handler attribute, such as `onclick="`, found in `source`.
fn inline_event_handlers(source: &str) -> Vec<&str> {
    source
        .match_indices(" on")
        .filter_map(|(start, _)| {
            let rest = &source[start + 1..];
            let name_len = rest.find(|c: char| !c.is_ascii_lowercase())?;
            (name_len > 2 && rest[name_len..].starts_with("=\"")).then(|| &rest[..name_len + 2])
        })
        .collect()
}

#[test]
fn web_ui_has_no_inline_event_handlers() {
    assert_eq!(
        inline_event_handlers(r#"<b onclick="f()"> a.onclick = f; on = "x""#),
        vec![r#"onclick=""#]
    );

    for (name, source) in [
        ("web/app.js", include_str!("../web/app.js")),
        ("web/index.html", include_str!("../web/index.html")),
    ] {
        assert_eq!(inline_event_handlers(source), Vec::<&str>::new(), "{name}");
        assert!(!source.contains("javascript:"), "{name}");
    }
    assert!(!include_str!("../web/index.html").contains("<script>"));
}

async fn passkey_login_start(app: &Router) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/passkey/login/start")
                .header(header::ORIGIN, "https://evil.example")
                .header("x-forwarded-host", "evil.example")
                .header(header::HOST, "evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn passkey_relying_party_ignores_request_headers() {
    let (app, _) = build_app(bare_config()).await;

    let resp = passkey_login_start(&app).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["publicKey"]["rpId"], "localhost");
}

#[tokio::test]
async fn passkeys_are_disabled_without_relying_party_config() {
    let config = AppConfig {
        webauthn_rp_id: None,
        webauthn_rp_origin: None,
        ..bare_config()
    };
    let (app, initial_pw) = build_app(config).await;

    let resp = passkey_login_start(&app).await;
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(read_json(resp).await["code"], "not_configured");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "username": "admin", "password": initial_pw }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let session_cookie = extract_cookie(&resp);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/passkey/register/start")
                .header(header::COOKIE, &session_cookie)
                .header(header::ORIGIN, "https://evil.example")
                .header(header::HOST, "evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
}

#[test]
fn webauthn_config_requires_both_variables() {
    let both = bare_config();
    assert_eq!(
        both.webauthn_rp().unwrap(),
        Some(("localhost", "http://localhost:8080"))
    );

    let neither = AppConfig {
        webauthn_rp_id: None,
        webauthn_rp_origin: None,
        ..bare_config()
    };
    assert_eq!(neither.webauthn_rp().unwrap(), None);

    let id_only = AppConfig {
        webauthn_rp_origin: None,
        ..bare_config()
    };
    assert!(id_only.webauthn_rp().is_err());

    let origin_only = AppConfig {
        webauthn_rp_id: None,
        ..bare_config()
    };
    assert!(origin_only.webauthn_rp().is_err());
}

#[tokio::test]
async fn login_is_throttled_per_username() {
    let (app, initial_pw) = build_app(bare_config()).await;

    for _ in 0..5 {
        let resp = login(&app, "Admin", "wrong-password").await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // The limit applies even to the correct password, and ignores username case
    let resp = login(&app, "admin", &initial_pw).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = resp.headers()[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=15 * 60).contains(&retry_after));
    assert_eq!(read_json(resp).await["code"], "too_many_requests");

    // An unknown username is throttled the same way, so the limit is not a user oracle
    for _ in 0..5 {
        let resp = login(&app, "nobody", "wrong-password").await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let resp = login(&app, "nobody", "wrong-password").await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn successful_login_resets_the_username_count() {
    let (app, initial_pw) = build_app(bare_config()).await;

    for _ in 0..2 {
        for _ in 0..4 {
            let resp = login(&app, "admin", "wrong-password").await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        let resp = login(&app, "admin", &initial_pw).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

async fn passkey_start_from(
    app: &Router,
    peer: &str,
    forwarded_for: Option<&str>,
) -> StatusCode {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/passkey/login/start");
    if let Some(value) = forwarded_for {
        req = req.header("x-forwarded-for", value);
    }
    let mut req = req.body(Body::empty()).unwrap();
    let peer: SocketAddr = format!("{peer}:40000").parse().unwrap();
    req.extensions_mut().insert(ConnectInfo(peer));
    app.clone().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn passkey_starts_are_limited_per_peer_address() {
    let (app, _) = build_app(bare_config()).await;

    for i in 0..30 {
        // A client cannot evade the limit with X-Forwarded-For unless the server trusts it
        let spoofed = format!("10.9.9.{i}");
        let status = passkey_start_from(&app, "10.0.0.1", Some(&spoofed)).await;
        assert_eq!(status, StatusCode::OK);
    }
    let status = passkey_start_from(&app, "10.0.0.1", Some("10.9.9.99")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    let status = passkey_start_from(&app, "10.0.0.2", None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn trusted_proxy_header_supplies_the_client_address() {
    let config = AppConfig {
        trust_proxy_headers: true,
        ..bare_config()
    };
    let (app, _) = build_app(config).await;

    // The last entry is the address the proxy saw. Earlier entries come from the client.
    for i in 0..30 {
        let header = format!("10.9.9.{i}, 192.0.2.7");
        let status = passkey_start_from(&app, "10.0.0.1", Some(&header)).await;
        assert_eq!(status, StatusCode::OK);
    }
    let status = passkey_start_from(&app, "10.0.0.1", Some("192.0.2.7")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    let status = passkey_start_from(&app, "10.0.0.1", Some("192.0.2.8")).await;
    assert_eq!(status, StatusCode::OK);
}

async fn logout_with(app: &Router, headers: &[(&str, &str)]) -> StatusCode {
    let mut req = Request::builder().method(Method::POST).uri("/api/auth/logout");
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    app.clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn cross_origin_writes_are_rejected() {
    let config = AppConfig {
        webauthn_rp_origin: Some("https://backups.example.com".into()),
        webauthn_rp_id: Some("backups.example.com".into()),
        ..bare_config()
    };
    let (app, _) = build_app(config).await;
    let ok = StatusCode::OK;
    let forbidden = StatusCode::FORBIDDEN;

    // Sec-Fetch-Site decides when present
    assert_eq!(logout_with(&app, &[("sec-fetch-site", "same-origin")]).await, ok);
    assert_eq!(logout_with(&app, &[("sec-fetch-site", "none")]).await, ok);
    assert_eq!(logout_with(&app, &[("sec-fetch-site", "same-site")]).await, forbidden);
    assert_eq!(logout_with(&app, &[("sec-fetch-site", "cross-site")]).await, forbidden);
    let spoofed_origin = [
        ("sec-fetch-site", "same-site"),
        ("origin", "https://backups.example.com"),
    ];
    assert_eq!(logout_with(&app, &spoofed_origin).await, forbidden);

    // Without it, Origin must equal the configured origin or match Host
    assert_eq!(
        logout_with(&app, &[("origin", "https://backups.example.com")]).await,
        ok
    );
    let same_host = [("origin", "http://192.168.1.5:8080"), ("host", "192.168.1.5:8080")];
    assert_eq!(logout_with(&app, &same_host).await, ok);
    let other_port = [("origin", "http://192.168.1.5:9000"), ("host", "192.168.1.5:8080")];
    assert_eq!(logout_with(&app, &other_port).await, forbidden);

    // A client that is not a browser sends neither header
    assert_eq!(logout_with(&app, &[]).await, ok);

    // Reads are never rejected
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), ok);
}

#[tokio::test]
async fn password_change_revokes_other_sessions_and_clears_the_change_flag() {
    let (app, initial_pw) = build_app(bare_config()).await;

    let resp = login(&app, "admin", &initial_pw).await;
    let current = extract_cookie(&resp);
    assert_eq!(read_json(resp).await["user"]["must_change_password"], true);
    let other = extract_cookie(&login(&app, "admin", &initial_pw).await);

    // A wrong current password is 403, which the UI does not treat as an expired session
    let body = serde_json::json!({ "current_password": "wrong", "new_password": "new-password-1" });
    let resp = post_json(&app, "/api/auth/password", Some(&current), body).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(status_of_me(&app, &other).await, StatusCode::OK);

    let body = serde_json::json!({ "current_password": initial_pw, "new_password": "new-password-1" });
    let resp = post_json(&app, "/api/auth/password", Some(&current), body).await;
    assert_eq!(resp.status(), StatusCode::OK);

    assert_eq!(status_of_me(&app, &current).await, StatusCode::OK);
    assert_eq!(status_of_me(&app, &other).await, StatusCode::UNAUTHORIZED);

    let resp = login(&app, "admin", "new-password-1").await;
    assert_eq!(read_json(resp).await["user"]["must_change_password"], false);
}

#[tokio::test]
async fn admin_operations_require_the_current_password() {
    let (app, initial_pw, pool) = build_app_with_pool(bare_config()).await;
    let admin = extract_cookie(&login(&app, "admin", &initial_pw).await);

    // Creating an administrator needs the caller's password; a plain user does not
    let new_admin = serde_json::json!({ "username": "eve", "password": "password-1", "is_admin": true });
    let resp = post_json(&app, "/api/users", Some(&admin), new_admin.clone()).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let mut with_wrong = new_admin.clone();
    with_wrong["current_password"] = "wrong".into();
    let resp = post_json(&app, "/api/users", Some(&admin), with_wrong).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let mut with_right = new_admin;
    with_right["current_password"] = initial_pw.clone().into();
    let resp = post_json(&app, "/api/users", Some(&admin), with_right).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let plain = serde_json::json!({ "username": "bob", "password": "password-1" });
    let resp = post_json(&app, "/api/users", Some(&admin), plain).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bob_id = read_json(resp).await["id"].as_str().unwrap().to_string();

    // Give bob a session and a passkey row
    let bob = extract_cookie(&login(&app, "bob", "password-1").await);
    sqlx::query(
        "INSERT INTO passkeys (id, user_id, credential_id, name, passkey_json, created_at)
         VALUES ('pk1', ?, x'01', 'key', '{}', '2026-01-01T00:00:00+00:00')",
    )
    .bind(&bob_id)
    .execute(&pool)
    .await
    .unwrap();

    let uri = format!("/api/users/{bob_id}/password");
    let body = serde_json::json!({ "new_password": "password-2", "current_password": "wrong" });
    let resp = post_json(&app, &uri, Some(&admin), body).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(status_of_me(&app, &bob).await, StatusCode::OK);

    let body = serde_json::json!({ "new_password": "password-2", "current_password": initial_pw });
    let resp = post_json(&app, &uri, Some(&admin), body).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // The reset revokes bob's sessions and passkeys
    assert_eq!(status_of_me(&app, &bob).await, StatusCode::UNAUTHORIZED);
    let (passkeys,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM passkeys WHERE user_id = ?")
        .bind(&bob_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(passkeys, 0);
    assert_eq!(login(&app, "bob", "password-2").await.status(), StatusCode::OK);
}

#[tokio::test]
async fn path_browser_is_empty_without_backup_roots() {
    let config = AppConfig {
        backup_roots: Vec::new(),
        ..bare_config()
    };
    let (app, initial_pw) = build_app(config).await;
    let cookie = extract_cookie(&login(&app, "admin", &initial_pw).await);

    for (uri, expected) in [
        ("/api/fs/browse", StatusCode::OK),
        ("/api/fs/browse?path=/", StatusCode::FORBIDDEN),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), expected, "{uri}");
        if expected == StatusCode::OK {
            assert_eq!(read_json(resp).await["entries"], serde_json::json!([]));
        }
    }
}

#[tokio::test]
async fn passkey_challenge_cannot_be_reused() {
    let (app, _) = build_app(bare_config()).await;

    let resp = passkey_login_start(&app).await;
    let state_id = read_json(resp).await["stateId"].as_str().unwrap().to_string();
    let bogus = serde_json::json!({
        "stateId": state_id,
        "credential": {
            "id": "AQ", "rawId": "AQ", "type": "public-key",
            "response": { "authenticatorData": "AQ", "clientDataJSON": "AQ", "signature": "AQ", "userHandle": null },
        },
    });

    // The first attempt consumes the challenge even though verification fails
    let resp = post_json(&app, "/api/auth/passkey/login/finish", None, bogus.clone()).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_ne!(
        read_json(resp).await["error"],
        "invalid or already used WebAuthn challenge"
    );
    let resp = post_json(&app, "/api/auth/passkey/login/finish", None, bogus).await;
    assert_eq!(
        read_json(resp).await["error"],
        "invalid or already used WebAuthn challenge"
    );
}
