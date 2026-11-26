//! Composition root and daemon entrypoint for Sentinel Guard.

use std::collections::HashSet;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};

use tokio::sync::{RwLock, mpsc, watch};
use tracing_subscriber::EnvFilter;

use sentinel_guard::application::inspect_file::InspectFileUseCase;
use sentinel_guard::application::purge_isolated_file::PurgeIsolatedFileUseCase;
use sentinel_guard::application::update_config::{UpdateConfigUseCase, validate_auxiliary_path};
use sentinel_guard::domain::entities::RuntimeConfig;
use sentinel_guard::domain::errors::DomainError;
use sentinel_guard::domain::path_policy::{ISOLATED_SUBDIR_NAME, ensure_distinct_non_nested_dirs};
use sentinel_guard::domain::ports::{ConfigStore, FileScanner};
use sentinel_guard::infrastructure::clamav_client::{
    ClamAvScanner, DEFAULT_CLAMD_MAX_STREAM_BYTES, DEFAULT_CLAMD_TIMEOUT,
};
use sentinel_guard::infrastructure::config_env::BootstrapConfig;
use sentinel_guard::infrastructure::fs_watcher::{
    FsQuarantineMover, InotifyWatcher, validate_real_directory,
};
use sentinel_guard::infrastructure::magic_bytes::{MagicBytesInspector, StreamingHasher};
use sentinel_guard::infrastructure::sqlite_repo::SqliteStore;
use sentinel_guard::infrastructure::suricata_tail::SuricataCorrelator;
use sentinel_guard::presentation::api_routes::{ApiState, build_api_router};
use sentinel_guard::presentation::sse_broadcaster::{SseBroadcaster, SseEvent};

const WATCHER_EVENT_CHANNEL_CAPACITY: usize = 4096;
const MAX_CONCURRENT_INSPECTIONS: usize = 4;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing()?;

    let bootstrap = BootstrapConfig::from_env()?;
    let bind_addr = parse_bind_address(&bootstrap.bind_address)?;
    let clamd_max_stream_bytes =
        parse_clamd_max_stream_bytes(std::env::var("CLAMD_MAX_STREAM_BYTES").ok().as_deref())?;
    let store = Arc::new(SqliteStore::connect_and_migrate(&bootstrap.database_url).await?);

    let default_runtime_config = bootstrap.to_default_runtime_config();
    let mut initial_config = store.load_or_seed(&default_runtime_config).await?;

    let (dir_tx, dir_rx) = watch::channel(initial_config.quarantine_dir.clone());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (event_tx, mut event_rx) = mpsc::channel::<PathBuf>(WATCHER_EVENT_CHANNEL_CAPACITY);

    let watcher =
        validate_startup_config_and_watcher(&mut initial_config, dir_rx, event_tx).await?;

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .map_err(|err| anyhow::anyhow!("Failed to bind HTTP listener to {bind_addr}: {err}"))?;
    let local_addr = listener.local_addr()?;

    let runtime_config = Arc::new(RwLock::new(initial_config));

    let hasher = Arc::new(StreamingHasher::new());
    let magic_inspector = Arc::new(MagicBytesInspector::new());
    let clamav_scanner = Arc::new(ClamAvScanner::with_limits(
        runtime_config.clone(),
        DEFAULT_CLAMD_TIMEOUT,
        clamd_max_stream_bytes,
    ));
    let suricata_correlator = Arc::new(SuricataCorrelator::new(runtime_config.clone()));
    let scanners: Vec<Arc<dyn FileScanner>> = vec![
        magic_inspector.clone(),
        clamav_scanner,
        suricata_correlator.clone(),
    ];
    let quarantine_mover = Arc::new(FsQuarantineMover::new());

    let inspect_use_case = Arc::new(InspectFileUseCase::new(
        hasher,
        magic_inspector,
        scanners,
        quarantine_mover.clone(),
        store.clone(),
        runtime_config.clone(),
    ));

    let purge_isolated_file_use_case = Arc::new(PurgeIsolatedFileUseCase::new(
        store.clone(),
        quarantine_mover,
        runtime_config.clone(),
    ));

    let update_config_use_case = Arc::new(UpdateConfigUseCase::new(
        store.clone(),
        runtime_config.clone(),
        dir_tx,
    ));

    let sse_broadcaster = Arc::new(SseBroadcaster::new());
    let api_state = Arc::new(ApiState {
        config_store: store.clone(),
        quarantine_repo: store,
        runtime_config: runtime_config.clone(),
        update_config_use_case,
        purge_isolated_file_use_case,
        suricata_correlator,
        sse_broadcaster: sse_broadcaster.clone(),
        admin_api_token: bootstrap.admin_api_token.clone(),
    });
    let app = build_api_router(api_state);

    {
        let cfg = runtime_config.read().await;
        tracing::info!(
            app_env = %bootstrap.app_env,
            bind_address = %local_addr,
            quarantine_dir = %cfg.quarantine_dir.display(),
            approved_dir = %cfg.approved_dir.display(),
            clamd_socket_path = %cfg.clamd_socket_path.display(),
            suricata_eve_path = %cfg.suricata_eve_path.display(),
            "Sentinel Guard daemon initialized"
        );
    }

    let mut watcher_handle = tokio::spawn(async move { watcher.run(shutdown_rx).await });

    let mut http_shutdown_rx = shutdown_tx.subscribe();
    let mut http_handle = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                while !*http_shutdown_rx.borrow_and_update() {
                    if http_shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
    });

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    let mut watcher_result: Option<Result<Result<(), DomainError>, tokio::task::JoinError>> = None;
    let mut http_result: Option<Result<std::io::Result<()>, tokio::task::JoinError>> = None;
    let in_flight: Arc<StdMutex<HashSet<PathBuf>>> = Arc::new(StdMutex::new(HashSet::new()));
    let mut inspection_tasks = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            signal_result = &mut ctrl_c => {
                match signal_result {
                    Ok(()) => tracing::info!("Received Ctrl+C signal; initiating graceful shutdown"),
                    Err(err) => tracing::error!(error = %err, "Failed listening for Ctrl+C; initiating shutdown"),
                }
                let _ = shutdown_tx.send(true);
                sse_broadcaster.shutdown();
                event_rx.close();
                break;
            }
            join_result = &mut watcher_handle => {
                watcher_result = Some(join_result);
                tracing::warn!("Filesystem watcher task exited; stopping daemon event loop");
                let _ = shutdown_tx.send(true);
                sse_broadcaster.shutdown();
                event_rx.close();
                break;
            }
            join_result = &mut http_handle => {
                http_result = Some(join_result);
                tracing::warn!("HTTP API server task exited; stopping daemon event loop");
                let _ = shutdown_tx.send(true);
                sse_broadcaster.shutdown();
                event_rx.close();
                break;
            }
            maybe_path = event_rx.recv(), if inspection_tasks.len() < MAX_CONCURRENT_INSPECTIONS => {
                let Some(path) = maybe_path else {
                    tracing::info!("Watcher event channel closed; stopping daemon event loop");
                    let _ = shutdown_tx.send(true);
                    sse_broadcaster.shutdown();
                    break;
                };

                let runtime_config_task = Arc::clone(&runtime_config);
                let inspect_use_case_task = Arc::clone(&inspect_use_case);
                let sse_broadcaster_task = Arc::clone(&sse_broadcaster);
                let in_flight_task = Arc::clone(&in_flight);
                inspection_tasks.spawn(async move {
                    process_watcher_event(
                        &path,
                        &runtime_config_task,
                        &inspect_use_case_task,
                        &sse_broadcaster_task,
                        &in_flight_task,
                    )
                    .await;
                });
            }
            Some(join_res) = inspection_tasks.join_next(), if !inspection_tasks.is_empty() => {
                if let Err(err) = join_res {
                    tracing::error!(error = %err, "File inspection task failed");
                }
            }
        }
    }

    while let Some(res) = inspection_tasks.join_next().await {
        if let Err(err) = res {
            tracing::error!(error = %err, "In-flight inspection task failed during shutdown");
        }
    }

    let final_watcher_result = match watcher_result {
        Some(res) => res,
        None => watcher_handle.await,
    };

    let final_http_result = match http_result {
        Some(res) => res,
        None => http_handle.await,
    };

    let watcher_outcome = match final_watcher_result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => {
            tracing::error!(error = %err, "Filesystem watcher terminated with domain error");
            Err(anyhow::Error::from(err))
        }
        Err(join_err) => {
            tracing::error!(error = %join_err, "Filesystem watcher task panicked or was cancelled");
            Err(anyhow::anyhow!(
                "Filesystem watcher task failed: {join_err}"
            ))
        }
    };

    let http_outcome = match final_http_result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => {
            tracing::error!(error = %err, "HTTP API server terminated with I/O error");
            Err(anyhow::anyhow!("HTTP API server error: {err}"))
        }
        Err(join_err) => {
            tracing::error!(error = %join_err, "HTTP API server task panicked or was cancelled");
            Err(anyhow::anyhow!("HTTP API server task failed: {join_err}"))
        }
    };

    watcher_outcome?;
    http_outcome?;

    tracing::info!("Sentinel Guard daemon shut down gracefully");
    Ok(())
}

fn parse_bind_address(raw: &str) -> Result<SocketAddr, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::ConfigError(
            "BIND_ADDRESS must not be empty".to_string(),
        ));
    }

    trimmed
        .parse::<SocketAddr>()
        .map_err(|err| DomainError::ConfigError(format!("Invalid BIND_ADDRESS '{trimmed}': {err}")))
}

fn parse_clamd_max_stream_bytes(raw: Option<&str>) -> Result<Option<u64>, DomainError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Some(DEFAULT_CLAMD_MAX_STREAM_BYTES));
    };

    let parsed = trimmed.parse::<u64>().map_err(|err| {
        DomainError::ConfigError(format!("Invalid CLAMD_MAX_STREAM_BYTES '{trimmed}': {err}"))
    })?;

    Ok((parsed > 0).then_some(parsed))
}

fn init_tracing() -> anyhow::Result<()> {
    let filter = match EnvFilter::try_from_default_env() {
        Ok(env_filter) => env_filter,
        Err(_) => EnvFilter::new("info"),
    };

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .try_init()
        .map_err(|err| anyhow::anyhow!("Failed to initialize tracing subscriber: {err}"))?;

    Ok(())
}

struct InFlightGuard {
    in_flight: Arc<StdMutex<HashSet<PathBuf>>>,
    path: PathBuf,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut guard = match self.in_flight.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.remove(&self.path);
    }
}

fn try_acquire_in_flight(
    in_flight: &Arc<StdMutex<HashSet<PathBuf>>>,
    path: &Path,
) -> Option<InFlightGuard> {
    let key = path.to_path_buf();
    let inserted = {
        let mut guard = match in_flight.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(key.clone())
    };
    inserted.then_some(InFlightGuard {
        in_flight: Arc::clone(in_flight),
        path: key,
    })
}

async fn process_watcher_event(
    path: &Path,
    runtime_config: &RwLock<RuntimeConfig>,
    inspect_use_case: &InspectFileUseCase,
    sse_broadcaster: &SseBroadcaster,
    in_flight: &Arc<StdMutex<HashSet<PathBuf>>>,
) {
    let current_quarantine_dir = {
        let guard = runtime_config.read().await;
        guard.quarantine_dir.clone()
    };

    let Ok(rel_path) = path.strip_prefix(&current_quarantine_dir) else {
        tracing::debug!(
            path = %path.display(),
            quarantine_dir = %current_quarantine_dir.display(),
            "Ignoring filesystem event outside active quarantine directory"
        );
        return;
    };

    let is_isolated = matches!(
        rel_path.components().next(),
        Some(Component::Normal(first)) if first == ISOLATED_SUBDIR_NAME
    );
    if rel_path.as_os_str().is_empty() || is_isolated {
        tracing::debug!(
            path = %path.display(),
            quarantine_dir = %current_quarantine_dir.display(),
            "Ignoring filesystem event for quarantine root or isolated subdirectory"
        );
        return;
    }

    let Some(_in_flight_guard) = try_acquire_in_flight(in_flight, path) else {
        tracing::debug!(
            path = %path.display(),
            "Skipping duplicate filesystem event; file is already under inspection"
        );
        return;
    };

    match inspect_use_case.execute(path).await {
        Ok(report) => {
            tracing::info!(
                report_id = report.id,
                file_name = %report.artifact.sanitized_name,
                size_bytes = report.artifact.size_bytes,
                verdict = ?report.verdict,
                destination = ?report.destination_path,
                "Inspection pipeline finished for file"
            );
            let _ = sse_broadcaster.publish(SseEvent::InspectionCompleted { report });
        }
        Err(DomainError::IoError(ref io_err)) if io_err.kind() == ErrorKind::NotFound => {
            tracing::debug!(
                path = %path.display(),
                "File vanished before inspection (likely already moved by an earlier event)"
            );
        }
        Err(err) => {
            tracing::error!(
                path = %path.display(),
                error = %err,
                "File inspection failed; continuing daemon loop"
            );
        }
    }
}

async fn validate_startup_config_and_watcher(
    initial_config: &mut RuntimeConfig,
    dir_rx: watch::Receiver<PathBuf>,
    event_tx: mpsc::Sender<PathBuf>,
) -> Result<InotifyWatcher, DomainError> {
    let raw_approved_dir = initial_config.approved_dir.clone();
    let raw_clamd_socket_path = initial_config.clamd_socket_path.clone();
    let raw_suricata_eve_path = initial_config.suricata_eve_path.clone();

    let (canonical_approved_dir, canonical_clamd_path, canonical_eve_path) =
        tokio::task::spawn_blocking(
            move || -> Result<(PathBuf, PathBuf, PathBuf), DomainError> {
                let approved = validate_real_directory(&raw_approved_dir, "approved_dir")?;
                let clamd =
                    validate_startup_auxiliary_path(&raw_clamd_socket_path, "clamd_socket_path")?;
                let suricata =
                    validate_startup_auxiliary_path(&raw_suricata_eve_path, "suricata_eve_path")?;
                Ok((approved, clamd, suricata))
            },
        )
        .await
        .map_err(|err| {
            DomainError::ConfigError(format!("Startup path validation task failed: {err}"))
        })??;

    initial_config.approved_dir = canonical_approved_dir;
    initial_config.clamd_socket_path = canonical_clamd_path;
    initial_config.suricata_eve_path = canonical_eve_path;

    let watcher = InotifyWatcher::new(initial_config.quarantine_dir.clone(), dir_rx, event_tx)?;
    initial_config.quarantine_dir = watcher.current_dir().to_path_buf();

    ensure_distinct_non_nested_dirs(&initial_config.quarantine_dir, &initial_config.approved_dir)?;

    Ok(watcher)
}

fn validate_startup_auxiliary_path(raw_path: &Path, label: &str) -> Result<PathBuf, DomainError> {
    let canonical = validate_auxiliary_path(raw_path, label)?;

    let normalized_raw: PathBuf = raw_path.components().collect();
    match std::fs::symlink_metadata(&normalized_raw) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "{label} must not be a symlink: {}",
                    raw_path.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) if err.kind() == ErrorKind::NotADirectory => {
            return Err(DomainError::InvalidPath(format!(
                "{label} path traverses through a non-directory component: {}",
                raw_path.display()
            )));
        }
        Err(err) => return Err(DomainError::IoError(err)),
    }

    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use tempfile::tempdir;

    use super::*;

    fn sample_config(quarantine_dir: PathBuf, approved_dir: PathBuf) -> RuntimeConfig {
        RuntimeConfig {
            quarantine_dir,
            approved_dir,
            clamd_socket_path: PathBuf::from("/var/run/clamav/clamd.ctl"),
            suricata_eve_path: PathBuf::from("/var/log/suricata/eve.json"),
            updated_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn startup_validation_canonicalizes_valid_dirs_and_fails_fast_on_invalid_approved_dir() {
        let root = tempdir().expect("tempdir");
        let q_dir = root.path().join("quarantine");
        let a_dir = root.path().join("approved");
        let nested_in_q = q_dir.join("nested_approved");
        let nested_in_a = a_dir.join("nested_quarantine");
        let regular_file = root.path().join("not_a_dir.txt");

        std::fs::create_dir_all(&nested_in_q).expect("create nested_in_q");
        std::fs::create_dir_all(&nested_in_a).expect("create nested_in_a");
        std::fs::write(&regular_file, b"hello").expect("write regular file");

        let approved_symlink = root.path().join("approved_symlink");
        std::os::unix::fs::symlink(&a_dir, &approved_symlink).expect("symlink approved");

        let etc_symlink = root.path().join("etc_symlink");
        std::os::unix::fs::symlink("/etc", &etc_symlink).expect("symlink /etc");

        // 1. Valid distinct directories succeed and canonicalize (including trailing slash).
        let mut valid_cfg = sample_config(
            q_dir.clone(),
            PathBuf::from(format!("{}/", a_dir.display())),
        );
        let (_dir_tx, dir_rx) = watch::channel(valid_cfg.quarantine_dir.clone());
        let (event_tx, _event_rx) = mpsc::channel(8);
        let watcher = validate_startup_config_and_watcher(&mut valid_cfg, dir_rx, event_tx)
            .await
            .expect("valid startup dirs should succeed");
        assert_eq!(
            valid_cfg.quarantine_dir,
            std::fs::canonicalize(&q_dir).expect("canonical q_dir")
        );
        assert_eq!(
            valid_cfg.approved_dir,
            std::fs::canonicalize(&a_dir).expect("canonical a_dir")
        );
        drop(watcher);

        // 2. Missing approved_dir fails fast.
        let mut missing_cfg = sample_config(q_dir.clone(), root.path().join("missing_approved"));
        let (_dir_tx, dir_rx) = watch::channel(missing_cfg.quarantine_dir.clone());
        let (event_tx, _event_rx) = mpsc::channel(8);
        let err = validate_startup_config_and_watcher(&mut missing_cfg, dir_rx, event_tx)
            .await
            .err()
            .expect("missing approved_dir must fail fast");
        assert!(matches!(err, DomainError::InvalidPath(_)));

        // 3. Regular file as approved_dir fails fast.
        let mut file_cfg = sample_config(q_dir.clone(), regular_file);
        let (_dir_tx, dir_rx) = watch::channel(file_cfg.quarantine_dir.clone());
        let (event_tx, _event_rx) = mpsc::channel(8);
        let err = validate_startup_config_and_watcher(&mut file_cfg, dir_rx, event_tx)
            .await
            .err()
            .expect("regular file approved_dir must fail fast");
        assert!(matches!(err, DomainError::InvalidPath(_)));

        // 4. Leaf symlinks (to approved or /etc) as approved_dir fail fast.
        for sym_path in [approved_symlink, etc_symlink] {
            let mut sym_cfg = sample_config(q_dir.clone(), sym_path);
            let (_dir_tx, dir_rx) = watch::channel(sym_cfg.quarantine_dir.clone());
            let (event_tx, _event_rx) = mpsc::channel(8);
            let err = validate_startup_config_and_watcher(&mut sym_cfg, dir_rx, event_tx)
                .await
                .err()
                .expect("leaf symlink approved_dir must fail fast");
            assert!(matches!(err, DomainError::PathTraversalAttempt(_)));
        }

        // 5. Forbidden system directories fail fast.
        for forbidden in [PathBuf::from("/"), PathBuf::from("/etc")] {
            let mut sys_cfg = sample_config(q_dir.clone(), forbidden);
            let (_dir_tx, dir_rx) = watch::channel(sys_cfg.quarantine_dir.clone());
            let (event_tx, _event_rx) = mpsc::channel(8);
            let err = validate_startup_config_and_watcher(&mut sys_cfg, dir_rx, event_tx)
                .await
                .err()
                .expect("forbidden approved_dir must fail fast");
            assert!(matches!(err, DomainError::ForbiddenSystemDirectory(_)));
        }

        // 6. Equal or nested quarantine_dir and approved_dir fail fast.
        for (q, a) in [
            (q_dir.clone(), q_dir.clone()),
            (q_dir.clone(), nested_in_q),
            (nested_in_a, a_dir),
        ] {
            let mut overlap_cfg = sample_config(q, a);
            let (_dir_tx, dir_rx) = watch::channel(overlap_cfg.quarantine_dir.clone());
            let (event_tx, _event_rx) = mpsc::channel(8);
            let err = validate_startup_config_and_watcher(&mut overlap_cfg, dir_rx, event_tx)
                .await
                .err()
                .expect("equal or nested dirs must fail fast");
            assert!(matches!(err, DomainError::InvalidPath(_)));
        }
    }

    #[tokio::test]
    async fn startup_validation_rejects_unsafe_auxiliary_paths_and_allows_missing_valid_targets() {
        let root = tempdir().expect("tempdir");
        let q_dir = root.path().join("quarantine");
        let a_dir = root.path().join("approved");
        std::fs::create_dir_all(&q_dir).expect("create q_dir");
        std::fs::create_dir_all(&a_dir).expect("create a_dir");

        // 1. Non-existent clamd.ctl and eve.json under safe ancestors succeed at startup.
        let mut future_cfg = sample_config(q_dir.clone(), a_dir.clone());
        future_cfg.clamd_socket_path = root.path().join("future_run/clamd.ctl");
        future_cfg.suricata_eve_path = root.path().join("future_logs/eve.json");
        let (_dir_tx, dir_rx) = watch::channel(future_cfg.quarantine_dir.clone());
        let (event_tx, _event_rx) = mpsc::channel(8);
        let watcher = validate_startup_config_and_watcher(&mut future_cfg, dir_rx, event_tx)
            .await
            .expect("missing auxiliary targets under safe parents should succeed at startup");
        drop(watcher);

        // 2. Forbidden system paths fail fast.
        for (clamd, eve) in [
            (
                PathBuf::from("/etc/passwd"),
                root.path().join("safe_eve.json"),
            ),
            (
                root.path().join("safe_clamd.ctl"),
                PathBuf::from("/etc/passwd"),
            ),
            (
                PathBuf::from("/etc/clamav/clamd.ctl"),
                root.path().join("safe_eve.json"),
            ),
            (
                root.path().join("safe_clamd.ctl"),
                PathBuf::from("/proc/1/status"),
            ),
        ] {
            let mut cfg = sample_config(q_dir.clone(), a_dir.clone());
            cfg.clamd_socket_path = clamd;
            cfg.suricata_eve_path = eve;
            let (_dir_tx, dir_rx) = watch::channel(cfg.quarantine_dir.clone());
            let (event_tx, _event_rx) = mpsc::channel(8);
            let err = validate_startup_config_and_watcher(&mut cfg, dir_rx, event_tx)
                .await
                .err()
                .expect("forbidden auxiliary path must fail startup");
            assert!(matches!(err, DomainError::ForbiddenSystemDirectory(_)));
        }

        // 3. Relative, empty, and trailing-slash auxiliary paths fail with InvalidPath.
        for (clamd, eve) in [
            (PathBuf::from("clamd.ctl"), root.path().join("eve.json")),
            (
                root.path().join("clamd.ctl"),
                PathBuf::from("relative/eve.json"),
            ),
            (PathBuf::new(), root.path().join("eve.json")),
            (root.path().join("clamd.ctl"), PathBuf::new()),
            (
                root.path().join("clamd.ctl"),
                PathBuf::from(format!("{}/", root.path().join("eve.json").display())),
            ),
        ] {
            let mut cfg = sample_config(q_dir.clone(), a_dir.clone());
            cfg.clamd_socket_path = clamd;
            cfg.suricata_eve_path = eve;
            let (_dir_tx, dir_rx) = watch::channel(cfg.quarantine_dir.clone());
            let (event_tx, _event_rx) = mpsc::channel(8);
            let err = validate_startup_config_and_watcher(&mut cfg, dir_rx, event_tx)
                .await
                .err()
                .expect("invalid auxiliary path must fail startup");
            assert!(matches!(err, DomainError::InvalidPath(_)));
        }

        // 4. Traversal '..' and null bytes fail with PathTraversalAttempt.
        for (clamd, eve) in [
            (
                root.path().join("../clamd.ctl"),
                root.path().join("eve.json"),
            ),
            (
                root.path().join("clamd.ctl"),
                root.path().join("../eve.json"),
            ),
            (
                PathBuf::from("/tmp/clam\0.ctl"),
                root.path().join("eve.json"),
            ),
            (
                root.path().join("clamd.ctl"),
                PathBuf::from("/tmp/eve\0.json"),
            ),
        ] {
            let mut cfg = sample_config(q_dir.clone(), a_dir.clone());
            cfg.clamd_socket_path = clamd;
            cfg.suricata_eve_path = eve;
            let (_dir_tx, dir_rx) = watch::channel(cfg.quarantine_dir.clone());
            let (event_tx, _event_rx) = mpsc::channel(8);
            let err = validate_startup_config_and_watcher(&mut cfg, dir_rx, event_tx)
                .await
                .err()
                .expect("traversal auxiliary path must fail startup");
            assert!(matches!(err, DomainError::PathTraversalAttempt(_)));
        }

        #[cfg(unix)]
        {
            let real_eve = root.path().join("real_eve.json");
            std::fs::write(&real_eve, b"").expect("write real_eve");
            let sym_eve = root.path().join("sym_eve.json");
            std::os::unix::fs::symlink(&real_eve, &sym_eve).expect("symlink eve");

            let sym_clamd = root.path().join("sym_clamd.ctl");
            std::os::unix::fs::symlink(root.path().join("real_clamd.ctl"), &sym_clamd)
                .expect("symlink clamd");

            for (clamd, eve) in [
                (root.path().join("clamd.ctl"), sym_eve),
                (sym_clamd, root.path().join("eve.json")),
            ] {
                let mut cfg = sample_config(q_dir.clone(), a_dir.clone());
                cfg.clamd_socket_path = clamd;
                cfg.suricata_eve_path = eve;
                let (_dir_tx, dir_rx) = watch::channel(cfg.quarantine_dir.clone());
                let (event_tx, _event_rx) = mpsc::channel(8);
                let err = validate_startup_config_and_watcher(&mut cfg, dir_rx, event_tx)
                    .await
                    .err()
                    .expect("leaf symlink auxiliary path must fail startup");
                assert!(matches!(err, DomainError::PathTraversalAttempt(_)));
            }

            let etc_link = root.path().join("etc_link");
            std::os::unix::fs::symlink("/etc", &etc_link).expect("symlink /etc");
            let mut etc_cfg = sample_config(q_dir.clone(), a_dir.clone());
            etc_cfg.suricata_eve_path = etc_link.join("eve.json");
            let (_dir_tx, dir_rx) = watch::channel(etc_cfg.quarantine_dir.clone());
            let (event_tx, _event_rx) = mpsc::channel(8);
            let err = validate_startup_config_and_watcher(&mut etc_cfg, dir_rx, event_tx)
                .await
                .err()
                .expect("symlink ancestor to /etc must fail startup");
            assert!(matches!(err, DomainError::ForbiddenSystemDirectory(_)));

            // 5. Real socket + real regular file succeed, whereas type confusion and directories fail fast.
            let real_socket_path = root.path().join("real_clamd.ctl");
            let _listener =
                std::os::unix::net::UnixListener::bind(&real_socket_path).expect("bind socket");
            let mut live_cfg = sample_config(q_dir.clone(), a_dir.clone());
            live_cfg.clamd_socket_path = real_socket_path.clone();
            live_cfg.suricata_eve_path = real_eve.clone();
            let (_dir_tx, dir_rx) = watch::channel(live_cfg.quarantine_dir.clone());
            let (event_tx, _event_rx) = mpsc::channel(8);
            let live_watcher = validate_startup_config_and_watcher(&mut live_cfg, dir_rx, event_tx)
                .await
                .expect("real unix socket and regular eve.json should pass startup validation");
            drop(live_watcher);

            let existing_dir = root.path().join("existing_dir");
            std::fs::create_dir_all(&existing_dir).expect("mkdir existing_dir");
            for (clamd, eve) in [
                (real_eve.clone(), real_eve.clone()),
                (real_socket_path.clone(), real_socket_path),
                (existing_dir.clone(), real_eve),
                (root.path().join("missing_clamd.ctl"), existing_dir),
            ] {
                let mut type_cfg = sample_config(q_dir.clone(), a_dir.clone());
                type_cfg.clamd_socket_path = clamd;
                type_cfg.suricata_eve_path = eve;
                let (_dir_tx, dir_rx) = watch::channel(type_cfg.quarantine_dir.clone());
                let (event_tx, _event_rx) = mpsc::channel(8);
                let err = validate_startup_config_and_watcher(&mut type_cfg, dir_rx, event_tx)
                    .await
                    .err()
                    .expect("wrong file type or directory for auxiliary path must fail startup");
                assert!(matches!(err, DomainError::InvalidPath(_)));
            }
        }
    }

    #[test]
    fn parse_bind_address_parses_valid_socket_addrs_and_rejects_invalid_inputs() {
        assert_eq!(
            parse_bind_address("127.0.0.1:8080").expect("valid IPv4"),
            "127.0.0.1:8080".parse::<SocketAddr>().expect("SocketAddr")
        );
        assert_eq!(
            parse_bind_address("  0.0.0.0:9090 \n").expect("trimmed IPv4"),
            "0.0.0.0:9090".parse::<SocketAddr>().expect("SocketAddr")
        );
        assert_eq!(
            parse_bind_address("[::1]:8443").expect("valid IPv6"),
            "[::1]:8443".parse::<SocketAddr>().expect("SocketAddr")
        );

        for invalid in [
            "",
            "   ",
            "127.0.0.1",
            "localhost:8080",
            "127.0.0.1:99999",
            "not-an-address",
        ] {
            let err = parse_bind_address(invalid).expect_err("invalid bind address must fail");
            assert!(
                matches!(err, DomainError::ConfigError(_)),
                "expected ConfigError for {invalid:?}, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn process_watcher_event_publishes_inspection_completed_on_success() {
        let root = tempdir().expect("tempdir");
        let canonical_root = std::fs::canonicalize(root.path()).expect("canonical root");
        let q_dir = canonical_root.join("quarantine");
        let a_dir = canonical_root.join("approved");
        std::fs::create_dir_all(q_dir.join("curso_rust")).expect("mkdir q_dir/curso_rust");
        std::fs::create_dir_all(q_dir.join(".isolated")).expect("mkdir .isolated");
        std::fs::create_dir_all(&a_dir).expect("mkdir a_dir");

        let file_path = q_dir.join("curso_rust/note.txt");
        std::fs::write(&file_path, b"hello sentinel guard").expect("write test file");

        let iso_path = q_dir.join(".isolated/ignored.txt");
        std::fs::write(&iso_path, b"ignored").expect("write iso_path");

        let store = Arc::new(
            SqliteStore::connect_and_migrate("sqlite::memory:")
                .await
                .expect("in-memory sqlite"),
        );
        let runtime_config = Arc::new(RwLock::new(sample_config(q_dir.clone(), a_dir.clone())));
        let hasher = Arc::new(StreamingHasher::new());
        let magic_inspector = Arc::new(MagicBytesInspector::new());
        let scanners: Vec<Arc<dyn FileScanner>> = vec![magic_inspector.clone()];
        let mover = Arc::new(FsQuarantineMover::new());
        let inspect_use_case = Arc::new(InspectFileUseCase::new(
            hasher,
            magic_inspector,
            scanners,
            mover,
            store,
            runtime_config.clone(),
        ));

        let broadcaster = SseBroadcaster::new();
        let mut rx = broadcaster.subscribe();
        let in_flight = Arc::new(StdMutex::new(HashSet::new()));

        // Event outside active quarantine directory is ignored without publishing SSE.
        process_watcher_event(
            &canonical_root.join("outside.txt"),
            &runtime_config,
            &inspect_use_case,
            &broadcaster,
            &in_flight,
        )
        .await;
        assert!(rx.try_recv().is_err());

        // Event inside .isolated is ignored without publishing SSE.
        process_watcher_event(
            &iso_path,
            &runtime_config,
            &inspect_use_case,
            &broadcaster,
            &in_flight,
        )
        .await;
        assert!(rx.try_recv().is_err());

        // Event inside nested quarantine subdirectory inspects and publishes InspectionCompleted.
        process_watcher_event(
            &file_path,
            &runtime_config,
            &inspect_use_case,
            &broadcaster,
            &in_flight,
        )
        .await;
        let event = rx.recv().await.expect("receive InspectionCompleted");
        assert!(matches!(
            event,
            SseEvent::InspectionCompleted { report }
                if report.artifact.sanitized_name == "curso_rust/note.txt"
        ));
        assert!(a_dir.join("curso_rust/note.txt").exists());

        // Duplicate event after file already moved (NotFound) is handled quietly without publishing SSE.
        process_watcher_event(
            &file_path,
            &runtime_config,
            &inspect_use_case,
            &broadcaster,
            &in_flight,
        )
        .await;
        assert!(rx.try_recv().is_err());
        assert!(in_flight.lock().expect("in_flight lock").is_empty());
    }

    #[tokio::test]
    async fn process_watcher_event_deduplicates_concurrent_duplicate_events_for_same_path() {
        use async_trait::async_trait;
        use sentinel_guard::domain::entities::{FileArtifact, SecurityVerdict};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        struct BlockingScanner {
            calls: Arc<AtomicUsize>,
            started: Arc<Notify>,
            release: Arc<Notify>,
        }

        #[async_trait]
        impl FileScanner for BlockingScanner {
            fn name(&self) -> &'static str {
                "blocking_test_scanner"
            }

            async fn scan(&self, _artifact: &FileArtifact) -> Result<SecurityVerdict, DomainError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.started.notify_one();
                self.release.notified().await;
                Ok(SecurityVerdict::Clean)
            }
        }

        let root = tempdir().expect("tempdir");
        let canonical_root = std::fs::canonicalize(root.path()).expect("canonical root");
        let q_dir = canonical_root.join("quarantine");
        let a_dir = canonical_root.join("approved");
        std::fs::create_dir_all(q_dir.join("curso_rust")).expect("mkdir q_dir/curso_rust");
        std::fs::create_dir_all(&a_dir).expect("mkdir a_dir");

        let file_path = q_dir.join("curso_rust/dup.txt");
        std::fs::write(&file_path, b"concurrent duplicate test").expect("write test file");

        let store = Arc::new(
            SqliteStore::connect_and_migrate("sqlite::memory:")
                .await
                .expect("in-memory sqlite"),
        );
        let runtime_config = Arc::new(RwLock::new(sample_config(q_dir, a_dir.clone())));
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let hasher = Arc::new(StreamingHasher::new());
        let magic_inspector = Arc::new(MagicBytesInspector::new());
        let blocking_scanner: Arc<dyn FileScanner> = Arc::new(BlockingScanner {
            calls: calls.clone(),
            started: started.clone(),
            release: release.clone(),
        });
        let scanners: Vec<Arc<dyn FileScanner>> = vec![magic_inspector.clone(), blocking_scanner];
        let mover = Arc::new(FsQuarantineMover::new());
        let inspect_use_case = Arc::new(InspectFileUseCase::new(
            hasher,
            magic_inspector,
            scanners,
            mover,
            store,
            runtime_config.clone(),
        ));

        let broadcaster = Arc::new(SseBroadcaster::new());
        let mut rx = broadcaster.subscribe();
        let in_flight = Arc::new(StdMutex::new(HashSet::new()));

        let path_1 = file_path.clone();
        let cfg_1 = runtime_config.clone();
        let uc_1 = inspect_use_case.clone();
        let sse_1 = broadcaster.clone();
        let inflight_1 = in_flight.clone();
        let first_task = tokio::spawn(async move {
            process_watcher_event(&path_1, &cfg_1, &uc_1, &sse_1, &inflight_1).await;
        });

        started.notified().await;

        // Second concurrent duplicate event must return immediately without scanning again.
        process_watcher_event(
            &file_path,
            &runtime_config,
            &inspect_use_case,
            &broadcaster,
            &in_flight,
        )
        .await;

        release.notify_one();
        first_task.await.expect("first task join");

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let event = rx.recv().await.expect("receive single InspectionCompleted");
        assert!(matches!(
            event,
            SseEvent::InspectionCompleted { report }
                if report.artifact.sanitized_name == "curso_rust/dup.txt"
        ));
        assert!(rx.try_recv().is_err());
        assert!(a_dir.join("curso_rust/dup.txt").exists());
        assert!(in_flight.lock().expect("in_flight lock").is_empty());
    }

    #[test]
    fn parse_clamd_max_stream_bytes_handles_defaults_zero_positive_and_invalid_values() {
        assert_eq!(
            parse_clamd_max_stream_bytes(None).expect("default None"),
            Some(DEFAULT_CLAMD_MAX_STREAM_BYTES)
        );
        assert_eq!(
            parse_clamd_max_stream_bytes(Some("   ")).expect("blank uses default"),
            Some(DEFAULT_CLAMD_MAX_STREAM_BYTES)
        );
        assert_eq!(
            parse_clamd_max_stream_bytes(Some("0")).expect("zero disables limit"),
            None
        );
        assert_eq!(
            parse_clamd_max_stream_bytes(Some(" 52428800 ")).expect("positive integer"),
            Some(52_428_800)
        );

        for invalid in ["-1", "25M", "abc"] {
            let err =
                parse_clamd_max_stream_bytes(Some(invalid)).expect_err("invalid limit must fail");
            assert!(matches!(err, DomainError::ConfigError(_)));
        }
    }
}
