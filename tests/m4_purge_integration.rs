use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request as HttpRequest, StatusCode, header};
use chrono::Utc;
use secrecy::SecretString;
use serde_json::Value;
use tempfile::{TempDir, tempdir};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, watch};
use tokio::task::JoinHandle;
use tower::ServiceExt;

use sentinel_guard::application::purge_isolated_file::PurgeIsolatedFileUseCase;
use sentinel_guard::application::update_config::UpdateConfigUseCase;
use sentinel_guard::domain::entities::{
    FileArtifact, InspectionReport, RuntimeConfig, SecurityVerdict,
};
use sentinel_guard::domain::ports::{ConfigStore, QuarantineMover, QuarantineRepo};
use sentinel_guard::infrastructure::fs_watcher::FsQuarantineMover;
use sentinel_guard::infrastructure::sqlite_repo::SqliteStore;
use sentinel_guard::infrastructure::suricata_tail::SuricataCorrelator;
use sentinel_guard::presentation::api_routes::{ApiState, build_api_router};
use sentinel_guard::presentation::sse_broadcaster::SseBroadcaster;

const TEST_ADMIN_TOKEN: &str = "m4_purge_test_admin_token_64_chars_0123456789abcdef0123456789ab";

struct TestServer {
    _temp_dir: TempDir,
    quarantine_dir: PathBuf,
    approved_dir: PathBuf,
    db_path: PathBuf,
    store: Arc<SqliteStore>,
    mover: Arc<FsQuarantineMover>,
    state: Arc<ApiState>,
    addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    server_handle: Option<JoinHandle<std::io::Result<()>>>,
}

impl TestServer {
    async fn start() -> Self {
        let dir = tempdir().expect("create tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonical tempdir");
        let quarantine_dir = root.join("quarantine");
        let approved_dir = root.join("approved");
        std::fs::create_dir_all(&quarantine_dir).expect("create quarantine_dir");
        std::fs::create_dir_all(&approved_dir).expect("create approved_dir");

        let db_path = root.join("sentinel_m4.db");
        let db_url = format!("sqlite://{}", db_path.display());
        let store = Arc::new(
            SqliteStore::connect_and_migrate(&db_url)
                .await
                .expect("connect and migrate sqlite"),
        );

        let defaults = RuntimeConfig {
            quarantine_dir: quarantine_dir.clone(),
            approved_dir: approved_dir.clone(),
            clamd_socket_path: root.join("clamd.ctl"),
            suricata_eve_path: root.join("eve.json"),
            updated_at: Utc::now(),
        };
        let initial_config = store.load_or_seed(&defaults).await.expect("seed config");
        let runtime_config = Arc::new(RwLock::new(initial_config));
        let (watcher_tx, _watcher_rx) = watch::channel(quarantine_dir.clone());

        let mover = Arc::new(FsQuarantineMover::new());
        let update_config_use_case = Arc::new(UpdateConfigUseCase::new(
            store.clone(),
            runtime_config.clone(),
            watcher_tx,
        ));
        let purge_isolated_file_use_case = Arc::new(PurgeIsolatedFileUseCase::new(
            store.clone(),
            mover.clone(),
            runtime_config.clone(),
        ));
        let suricata_correlator = Arc::new(SuricataCorrelator::new(runtime_config.clone()));
        let sse_broadcaster = Arc::new(SseBroadcaster::new());

        let state = Arc::new(ApiState {
            config_store: store.clone(),
            quarantine_repo: store.clone(),
            runtime_config,
            update_config_use_case,
            purge_isolated_file_use_case,
            suricata_correlator,
            sse_broadcaster: sse_broadcaster.clone(),
            admin_api_token: SecretString::from(TEST_ADMIN_TOKEN.to_string()),
        });

        let app = build_api_router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral listener");
        let addr = listener.local_addr().expect("listener local_addr");

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let server_handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    while !*shutdown_rx.borrow_and_update() {
                        if shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await
        });

        Self {
            _temp_dir: dir,
            quarantine_dir,
            approved_dir,
            db_path,
            store,
            mover,
            state,
            addr,
            shutdown_tx,
            server_handle: Some(server_handle),
        }
    }

    async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        self.state.sse_broadcaster.shutdown();
        if let Some(handle) = self.server_handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
        }
    }
}

fn build_report(
    quarantine_dir: &Path,
    file_name: &str,
    verdict: SecurityVerdict,
    destination_path: Option<PathBuf>,
) -> InspectionReport {
    InspectionReport {
        id: None,
        artifact: FileArtifact {
            path: quarantine_dir.join(file_name),
            sanitized_name: file_name.to_string(),
            extension: FileArtifact::normalize_extension(Path::new(file_name)),
            size_bytes: 128,
            sha256_hash: "c".repeat(64),
            detected_mime: Some("application/x-executable".to_string()),
        },
        verdict,
        destination_path,
        inspected_at: Utc::now(),
        purged_at: None,
    }
}

async fn read_sse_frame(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    timeout: Duration,
) -> (Option<String>, String) {
    tokio::time::timeout(timeout, async {
        let mut event_name: Option<String> = None;
        let mut data_lines: Vec<String> = Vec::new();
        let mut line = String::new();

        loop {
            line.clear();
            let read = reader.read_line(&mut line).await.expect("read SSE line");
            assert!(read > 0, "SSE stream closed before expected frame");
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                if !data_lines.is_empty() {
                    return (event_name, data_lines.join("\n"));
                }
                continue;
            }
            if trimmed.starts_with(':') {
                continue;
            }
            if let Some(val) = trimmed.strip_prefix("event:") {
                event_name = Some(val.trim().to_string());
            } else if let Some(val) = trimmed.strip_prefix("data:") {
                data_lines.push(val.trim().to_string());
            }
        }
    })
    .await
    .expect("timed out waiting for SSE frame")
}

#[tokio::test]
async fn purge_isolated_file_removes_physical_file_updates_sqlite_and_emits_sse() {
    let server = TestServer::start().await;

    // Create and isolate a real malicious file in .isolated/
    let incoming = server.quarantine_dir.join("spoofed_invoice.pdf");
    std::fs::write(&incoming, b"\x7fELF_FAKE_PAYLOAD").expect("write incoming file");
    let isolated_path = server
        .mover
        .isolate_rejected(&incoming, &server.quarantine_dir)
        .await
        .expect("isolate rejected file");
    assert!(isolated_path.exists());

    let report = build_report(
        &server.quarantine_dir,
        "spoofed_invoice.pdf",
        SecurityVerdict::MaliciousSpoofing {
            expected_ext: "pdf".to_string(),
            actual_mime: "application/x-executable".to_string(),
        },
        Some(isolated_path.clone()),
    );
    let report_id = server
        .store
        .save_report(&report)
        .await
        .expect("save report");

    // Connect live SSE client over TCP
    let stream = TcpStream::connect(server.addr)
        .await
        .expect("connect SSE TCP");
    let (read_half, mut write_half) = stream.into_split();
    let sse_req = format!(
        "GET /api/v1/events/stream HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nAccept: text/event-stream\r\n\r\n",
        server.addr, TEST_ADMIN_TOKEN
    );
    write_half
        .write_all(sse_req.as_bytes())
        .await
        .expect("write SSE request");

    let mut reader = BufReader::new(read_half);
    let mut header_line = String::new();
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .expect("read status");
    assert!(
        status_line.contains("200 OK"),
        "unexpected SSE status: {status_line}"
    );
    loop {
        header_line.clear();
        reader.read_line(&mut header_line).await.expect("read hdr");
        if header_line == "\r\n" || header_line == "\n" {
            break;
        }
    }

    // Trigger DELETE /api/v1/reports/{id}/file
    let app = build_api_router(server.state.clone());
    let response = app
        .oneshot(
            HttpRequest::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/reports/{report_id}/file"))
                .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
                .body(Body::empty())
                .expect("build DELETE request"),
        )
        .await
        .expect("execute DELETE request");

    assert_eq!(response.status(), StatusCode::OK);
    let body_bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("read body");
    let json: Value = serde_json::from_slice(&body_bytes).expect("parse JSON");
    assert_eq!(json["report_id"], report_id);
    assert_eq!(json["status"], "purged");
    let purged_at = json["purged_at"].as_str().expect("purged_at string");
    assert!(!purged_at.is_empty());

    // 1. Physical file in .isolated/ must be gone
    assert!(!isolated_path.exists(), "isolated file must be deleted");

    // 2. SQLite record must have purged_at and purged_by = "admin_api"
    let stored = server
        .store
        .find_report_by_id(report_id)
        .await
        .expect("find report")
        .expect("report exists");
    assert_eq!(stored.purged_at.as_deref(), Some(purged_at));

    let conn = tokio_rusqlite::Connection::open(&server.db_path)
        .await
        .expect("open db");
    let purged_by: Option<String> = conn
        .call(move |raw| {
            raw.query_row(
                "SELECT purged_by FROM quarantine_logs WHERE id = ?1",
                [report_id],
                |row| row.get(0),
            )
            .map_err(tokio_rusqlite::Error::from)
        })
        .await
        .expect("query purged_by");
    assert_eq!(purged_by.as_deref(), Some("admin_api"));

    // 3. SSE event `file_purged` must be received
    let (event_name, data) = read_sse_frame(&mut reader, Duration::from_secs(3)).await;
    assert_eq!(event_name.as_deref(), Some("file_purged"));
    let sse_json: Value = serde_json::from_str(&data).expect("parse SSE JSON");
    assert_eq!(sse_json["event_type"], "file_purged");
    assert_eq!(sse_json["report_id"], report_id);
    assert_eq!(sse_json["file_name"], "spoofed_invoice.pdf");
    assert_eq!(sse_json["purged_at"], purged_at);

    server.shutdown().await;
}

#[tokio::test]
async fn purge_rejects_clean_report_with_409_conflict() {
    let server = TestServer::start().await;

    let clean_path = server.approved_dir.join("clean_doc.pdf");
    std::fs::write(&clean_path, b"%PDF-1.4\n").expect("write clean file");

    let report = build_report(
        &server.quarantine_dir,
        "clean_doc.pdf",
        SecurityVerdict::Clean,
        Some(clean_path.clone()),
    );
    let report_id = server
        .store
        .save_report(&report)
        .await
        .expect("save clean report");

    let app = build_api_router(server.state.clone());
    let response = app
        .oneshot(
            HttpRequest::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/reports/{report_id}/file"))
                .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
                .body(Body::empty())
                .expect("build DELETE request"),
        )
        .await
        .expect("execute DELETE request");

    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(
        clean_path.exists(),
        "clean approved file must never be deleted"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn purge_rejects_missing_or_invalid_bearer_token_with_401() {
    let server = TestServer::start().await;

    let app = build_api_router(server.state.clone());
    let unauth_res = app
        .clone()
        .oneshot(
            HttpRequest::builder()
                .method(Method::DELETE)
                .uri("/api/v1/reports/1/file")
                .body(Body::empty())
                .expect("build unauth request"),
        )
        .await
        .expect("execute unauth request");
    assert_eq!(unauth_res.status(), StatusCode::UNAUTHORIZED);

    let wrong_token_res = app
        .oneshot(
            HttpRequest::builder()
                .method(Method::DELETE)
                .uri("/api/v1/reports/1/file")
                .header(header::AUTHORIZATION, "Bearer wrong_token")
                .body(Body::empty())
                .expect("build wrong token request"),
        )
        .await
        .expect("execute wrong token request");
    assert_eq!(wrong_token_res.status(), StatusCode::UNAUTHORIZED);

    server.shutdown().await;
}

#[tokio::test]
async fn purge_is_idempotent_when_file_already_deleted_manually_or_previously_purged() {
    let server = TestServer::start().await;

    // Report exists in DB, but physical file in .isolated/ was already removed manually.
    let report = build_report(
        &server.quarantine_dir,
        "already_gone.exe",
        SecurityVerdict::MaliciousSignature {
            threat_name: "Eicar-Test-Signature".to_string(),
        },
        Some(
            server
                .quarantine_dir
                .join(".isolated")
                .join("already_gone.exe"),
        ),
    );
    let report_id = server
        .store
        .save_report(&report)
        .await
        .expect("save report");

    let app = build_api_router(server.state.clone());
    let first_res = app
        .clone()
        .oneshot(
            HttpRequest::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/reports/{report_id}/file"))
                .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
                .body(Body::empty())
                .expect("build first DELETE"),
        )
        .await
        .expect("execute first DELETE");

    assert_eq!(first_res.status(), StatusCode::OK);
    let first_bytes = to_bytes(first_res.into_body(), 64 * 1024)
        .await
        .expect("read first body");
    let first_json: Value = serde_json::from_slice(&first_bytes).expect("parse first JSON");
    let first_purged_at = first_json["purged_at"]
        .as_str()
        .expect("purged_at")
        .to_string();

    // Second DELETE call must remain idempotent and return the same purged_at timestamp.
    let second_res = app
        .oneshot(
            HttpRequest::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/reports/{report_id}/file"))
                .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
                .body(Body::empty())
                .expect("build second DELETE"),
        )
        .await
        .expect("execute second DELETE");

    assert_eq!(second_res.status(), StatusCode::OK);
    let second_bytes = to_bytes(second_res.into_body(), 64 * 1024)
        .await
        .expect("read second body");
    let second_json: Value = serde_json::from_slice(&second_bytes).expect("parse second JSON");
    assert_eq!(second_json["purged_at"], first_purged_at);
    assert_eq!(second_json["status"], "purged");

    server.shutdown().await;
}

#[tokio::test]
async fn purge_blocks_path_traversal_and_symlink_inside_isolated_dir() {
    let server = TestServer::start().await;

    // 1. Path traversal attempt via tampered file_name in SQLite
    let outside_secret = server
        .quarantine_dir
        .parent()
        .expect("parent dir")
        .join("outside_secret.txt");
    std::fs::write(&outside_secret, b"DO_NOT_DELETE").expect("write outside secret");

    let traversal_report = build_report(
        &server.quarantine_dir,
        "../../outside_secret.txt",
        SecurityVerdict::MaliciousSignature {
            threat_name: "Test.Trojan".to_string(),
        },
        None,
    );
    let traversal_id = server
        .store
        .save_report(&traversal_report)
        .await
        .expect("save traversal report");

    let app = build_api_router(server.state.clone());
    let traversal_res = app
        .clone()
        .oneshot(
            HttpRequest::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/reports/{traversal_id}/file"))
                .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
                .body(Body::empty())
                .expect("build traversal DELETE"),
        )
        .await
        .expect("execute traversal DELETE");

    assert_eq!(traversal_res.status(), StatusCode::FORBIDDEN);
    assert!(
        outside_secret.exists(),
        "outside file must NOT be deleted on traversal attempt"
    );

    // 2. Symlink planted inside .isolated/ pointing to outside_secret.txt
    #[cfg(unix)]
    {
        let isolated_dir = server.quarantine_dir.join(".isolated");
        std::fs::create_dir_all(&isolated_dir).expect("create .isolated");
        let symlink_path = isolated_dir.join("evil_link.exe");
        std::os::unix::fs::symlink(&outside_secret, &symlink_path).expect("create symlink");

        let symlink_report = build_report(
            &server.quarantine_dir,
            "evil_link.exe",
            SecurityVerdict::MaliciousSignature {
                threat_name: "Test.Symlink".to_string(),
            },
            Some(symlink_path.clone()),
        );
        let symlink_id = server
            .store
            .save_report(&symlink_report)
            .await
            .expect("save symlink report");

        let symlink_res = app
            .oneshot(
                HttpRequest::builder()
                    .method(Method::DELETE)
                    .uri(format!("/api/v1/reports/{symlink_id}/file"))
                    .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
                    .body(Body::empty())
                    .expect("build symlink DELETE"),
            )
            .await
            .expect("execute symlink DELETE");

        assert_eq!(symlink_res.status(), StatusCode::FORBIDDEN);
        assert!(
            outside_secret.exists(),
            "symlink target must NOT be deleted"
        );
        assert!(
            std::fs::symlink_metadata(&symlink_path).is_ok(),
            "symlink itself must remain untouched when rejected"
        );
    }

    server.shutdown().await;
}
