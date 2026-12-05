use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use http_body_util::BodyExt;
use p256::ecdsa::{SigningKey, signature::Signer};
use restic_backup_manager::{
    api::{AppState, build_router},
    auth::{
        cbor::{self, CborValue},
        ensure_admin_user,
    },
    config::AppConfig,
    crypto::SecretCipher,
    db::init_pool,
    restic::ResticRunner,
    scheduler::Scheduler,
};
use sha2::{Digest, Sha256};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use tower::ServiceExt;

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

#[tokio::test]
async fn end_to_end_auth_passkey_jobs_and_snapshot_browser() {
    let tmp = std::env::temp_dir().join(format!("rbm-e2e-{}", uuid::Uuid::new_v4()));
    let sources_dir = tmp.join("sources");
    let docs_dir = sources_dir.join("docs");
    std::fs::create_dir_all(&docs_dir).unwrap();
    std::fs::write(docs_dir.join("hello.txt"), "hello restic!").unwrap();

    let fake_restic = create_fake_restic_script(&tmp);

    let config = AppConfig {
        bind_addr: "127.0.0.1:0".into(),
        data_dir: tmp.join("data"),
        database_url: "sqlite::memory:".into(),
        restic_bin: fake_restic.display().to_string(),
        restic_cache_dir: tmp.join("cache"),
        backup_roots: vec![sources_dir.clone()],
        allow_unrestricted_paths: false,
        admin_username: "admin".into(),
        admin_password: None,
        secret_key_hex: None,
        webauthn_rp_id: Some("localhost".into()),
        webauthn_rp_origin: Some("http://localhost:8080".into()),
        webauthn_rp_name: "Restic Backup Manager".into(),
        session_ttl_hours: 24,
        cookie_secure: false,
        scheduler_interval_secs: 60,
    };

    let cipher = SecretCipher::from_key_bytes([9u8; 32]);
    let pool = init_pool("sqlite::memory:").await.unwrap();
    let initial_pw = ensure_admin_user(&pool, &config)
        .await
        .unwrap()
        .expect("expected generated first-start admin password");
    assert_eq!(initial_pw.len(), 24);

    let runner = ResticRunner::new(config.restic_bin.clone(), config.restic_cache_dir.clone());
    let scheduler = Arc::new(Scheduler::new(pool.clone(), cipher.clone(), runner.clone(), 60));
    scheduler.initialize().await.unwrap();

    let app = build_router(AppState {
        pool,
        config: Arc::new(config),
        cipher,
        runner,
        scheduler,
    });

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

    // 3. Full WebAuthn Passkey registration & passwordless login over HTTP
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
    let reg_opts = read_json(resp).await;
    let reg_challenge = reg_opts["challenge"].as_str().unwrap().to_string();

    let signing_key = SigningKey::random(&mut rand::rngs::OsRng);
    let point = signing_key.verifying_key().to_encoded_point(false);
    let cose_bytes = cbor::encode(&CborValue::Map(vec![
        (CborValue::Unsigned(1), CborValue::Unsigned(2)),
        (CborValue::Unsigned(3), CborValue::Negative(-7)),
        (CborValue::Negative(-1), CborValue::Unsigned(1)),
        (CborValue::Negative(-2), CborValue::Bytes(point.x().unwrap().to_vec())),
        (CborValue::Negative(-3), CborValue::Bytes(point.y().unwrap().to_vec())),
    ]));
    let cred_id = b"e2e-passkey-cred-1".to_vec();
    let rp_hash = Sha256::digest(b"localhost");
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(0x41); // UP | AT
    auth_data.extend_from_slice(&1u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id);
    auth_data.extend_from_slice(&cose_bytes);
    let att_obj = cbor::encode(&CborValue::Map(vec![
        (CborValue::Text("fmt".into()), CborValue::Text("none".into())),
        (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
        (CborValue::Text("authData".into()), CborValue::Bytes(auth_data)),
    ]));
    let reg_client_data = serde_json::json!({
        "type": "webauthn.create",
        "challenge": reg_challenge,
        "origin": "http://localhost:8080",
    })
    .to_string();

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
                        "name": "Test Passkey",
                        "rawId": B64URL.encode(&cred_id),
                        "response": {
                            "clientDataJSON": B64URL.encode(reg_client_data.as_bytes()),
                            "attestationObject": B64URL.encode(&att_obj),
                            "transports": ["internal"]
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Sign in with discoverable passkey (no session cookie, no username)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/passkey/login/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let auth_opts = read_json(resp).await;
    let auth_challenge = auth_opts["challenge"].as_str().unwrap().to_string();

    let login_cd = serde_json::json!({
        "type": "webauthn.get",
        "challenge": auth_challenge,
        "origin": "http://localhost:8080",
    })
    .to_string();
    let mut assertion_ad = Vec::new();
    assertion_ad.extend_from_slice(&rp_hash);
    assertion_ad.push(0x01); // UP
    assertion_ad.extend_from_slice(&2u32.to_be_bytes());
    let mut signed_payload = assertion_ad.clone();
    signed_payload.extend_from_slice(&Sha256::digest(login_cd.as_bytes()));
    let sig: p256::ecdsa::DerSignature = signing_key.sign(&signed_payload);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/passkey/login/finish")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "rawId": B64URL.encode(&cred_id),
                        "response": {
                            "clientDataJSON": B64URL.encode(login_cd.as_bytes()),
                            "authenticatorData": B64URL.encode(&assertion_ad),
                            "signature": B64URL.encode(sig.as_bytes()),
                        }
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
