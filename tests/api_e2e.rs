use axum::{
    Router,
    body::Body,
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
use std::{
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
        pool,
        config: Arc::new(config),
        cipher,
        runner,
        scheduler,
        limiter: Arc::default(),
    });
    (app, initial_pw)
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
