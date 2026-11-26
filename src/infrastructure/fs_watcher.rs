//! Linux `inotify` recursive directory watcher and atomic/streaming quarantine file mover.

use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use notify::event::{AccessKind, AccessMode, CreateKind, ModifyKind, RenameMode};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};

use crate::domain::errors::DomainError;
use crate::domain::path_policy::{
    ISOLATED_SUBDIR_NAME, ensure_distinct_non_nested_dirs, reject_forbidden_system_dir,
    resolve_isolated_file_path, sanitize_file_name, sanitize_relative_subpath,
    validate_no_symlinks_in_subpath,
};
use crate::domain::ports::{IsolatedFilePurger, QuarantineMover};
use crate::infrastructure::magic_bytes::STREAM_CHUNK_SIZE;

const WRITE_PROBE_PREFIX: &str = ".sentinel_guard_write_probe_";
const MODE_ISOLATED_FILE: u32 = 0o600;
const MODE_APPROVED_FILE: u32 = 0o640;
#[cfg(unix)]
const MODE_ISOLATED_DIR: u32 = 0o700;
#[cfg(unix)]
const MODE_APPROVED_SUBDIR: u32 = 0o750;
const MAX_COLLISION_ATTEMPTS: usize = 128;
const SCAN_CHANNEL_CAPACITY: usize = 1024;
const DIR_CREATE_SCAN_DELAY: Duration = Duration::from_millis(150);
const SCAN_STABILITY_INTERVAL: Duration = Duration::from_millis(200);
const UNSTABLE_RESCAN_DELAY: Duration = Duration::from_millis(500);
const MAX_UNSTABLE_RESCANS: u8 = 5;
const ACTIVE_WRITE_TTL: Duration = Duration::from_secs(300);
const MAX_ACTIVE_WRITES_TRACKED: usize = 4096;
const MAX_SCAN_DEPTH: usize = 64;
const MAX_SCAN_FILES: usize = 100_000;
const MAX_ISOLATED_BASE_NAME_BYTES: usize = 180;

static COLLISION_SEQ: AtomicU64 = AtomicU64::new(0);

/// Recursive filesystem watcher emitting file paths for the active quarantine directory.
pub struct InotifyWatcher {
    watcher: RecommendedWatcher,
    current_dir: PathBuf,
    shared_current_dir: Arc<StdRwLock<PathBuf>>,
    active_writes: Arc<StdMutex<HashMap<PathBuf, Instant>>>,
    dir_rx: watch::Receiver<PathBuf>,
    event_tx: mpsc::Sender<PathBuf>,
    scan_rx: mpsc::Receiver<PathBuf>,
}

impl InotifyWatcher {
    /// Validates `initial_dir`, initializes `RecommendedWatcher` (without following symlinks),
    /// and immediately registers a recursive watch.
    pub fn new(
        initial_dir: PathBuf,
        dir_rx: watch::Receiver<PathBuf>,
        event_tx: mpsc::Sender<PathBuf>,
    ) -> Result<Self, DomainError> {
        let canonical_dir = validate_watch_dir(&initial_dir)?;
        let shared_current_dir = Arc::new(StdRwLock::new(canonical_dir.clone()));
        let active_writes = Arc::new(StdMutex::new(HashMap::new()));
        let callback_dir = Arc::clone(&shared_current_dir);
        let callback_active_writes = Arc::clone(&active_writes);
        let callback_event_tx = event_tx.clone();
        let (scan_tx, scan_rx) = mpsc::channel::<PathBuf>(SCAN_CHANNEL_CAPACITY);

        let mut watcher = RecommendedWatcher::new(
            move |res: notify::Result<Event>| {
                handle_notify_event(
                    res,
                    &callback_dir,
                    &callback_active_writes,
                    &callback_event_tx,
                    &scan_tx,
                );
            },
            Config::default().with_follow_symlinks(false),
        )
        .map_err(map_notify_error)?;

        watcher
            .watch(&canonical_dir, RecursiveMode::Recursive)
            .map_err(map_notify_error)?;

        tracing::info!(
            quarantine_dir = %canonical_dir.display(),
            "Registered recursive inotify watcher"
        );

        Ok(Self {
            watcher,
            current_dir: canonical_dir,
            shared_current_dir,
            active_writes,
            dir_rx,
            event_tx,
            scan_rx,
        })
    }

    /// Returns the canonical directory currently being monitored.
    pub fn current_dir(&self) -> &Path {
        &self.current_dir
    }

    /// Runs the watcher control loop for startup/directory-create scans, dynamic hot-reloading, and graceful shutdown.
    pub async fn run(mut self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), DomainError> {
        if *shutdown_rx.borrow_and_update() {
            self.unwatch_current();
            return Ok(());
        }

        let mut dir_updates_open = true;
        let mut scan_channel_open = true;
        let scan_dispatcher = ScanDispatcher {
            pending_scans: Arc::new(StdMutex::new(HashSet::new())),
            shared_current_dir: Arc::clone(&self.shared_current_dir),
            active_writes: Arc::clone(&self.active_writes),
            event_tx: self.event_tx.clone(),
        };
        let mut scan_tasks = tokio::task::JoinSet::new();

        // Enqueue any preexisting regular files in quarantine_dir or its subdirectories on startup.
        scan_dispatcher.spawn(
            &mut scan_tasks,
            self.current_dir.clone(),
            self.current_dir.clone(),
            Duration::ZERO,
            &shutdown_rx,
        );

        loop {
            tokio::select! {
                shutdown_changed = shutdown_rx.changed() => {
                    match shutdown_changed {
                        Ok(()) => {
                            if *shutdown_rx.borrow_and_update() {
                                tracing::info!("Shutdown requested; stopping inotify watcher");
                                scan_tasks.abort_all();
                                while scan_tasks.join_next().await.is_some() {}
                                self.unwatch_current();
                                return Ok(());
                            }
                        }
                        Err(_) => {
                            tracing::info!("Shutdown channel closed; stopping inotify watcher");
                            scan_tasks.abort_all();
                            while scan_tasks.join_next().await.is_some() {}
                            self.unwatch_current();
                            return Ok(());
                        }
                    }
                }
                dir_changed = self.dir_rx.changed(), if dir_updates_open => {
                    match dir_changed {
                        Ok(()) => {
                            let candidate_dir = self.dir_rx.borrow_and_update().clone();
                            if self.reload_watched_dir(candidate_dir).await {
                                scan_dispatcher.spawn(
                                    &mut scan_tasks,
                                    self.current_dir.clone(),
                                    self.current_dir.clone(),
                                    Duration::ZERO,
                                    &shutdown_rx,
                                );
                            }
                        }
                        Err(_) => {
                            tracing::debug!(
                                "Directory update watch channel closed; keeping active watch"
                            );
                            dir_updates_open = false;
                        }
                    }
                }
                scan_target = self.scan_rx.recv(), if scan_channel_open => {
                    match scan_target {
                        Some(target_dir) => {
                            scan_dispatcher.spawn(
                                &mut scan_tasks,
                                self.current_dir.clone(),
                                target_dir,
                                DIR_CREATE_SCAN_DELAY,
                                &shutdown_rx,
                            );
                        }
                        None => {
                            scan_channel_open = false;
                        }
                    }
                }
                Some(join_res) = scan_tasks.join_next(), if !scan_tasks.is_empty() => {
                    if let Err(err) = join_res
                        && !err.is_cancelled()
                    {
                        tracing::warn!(error = %err, "Directory scan task failed");
                    }
                }
            }
        }
    }

    async fn reload_watched_dir(&mut self, candidate_dir: PathBuf) -> bool {
        let candidate_for_task = candidate_dir.clone();
        let validation =
            tokio::task::spawn_blocking(move || validate_watch_dir(&candidate_for_task)).await;

        let canonical_new = match validation {
            Ok(Ok(dir)) => dir,
            Ok(Err(err)) => {
                tracing::warn!(
                    path = %candidate_dir.display(),
                    error = %err,
                    "Ignoring invalid quarantine directory reload; preserving active watch"
                );
                return false;
            }
            Err(join_err) => {
                tracing::warn!(
                    path = %candidate_dir.display(),
                    error = %join_err,
                    "Quarantine directory validation task failed; preserving active watch"
                );
                return false;
            }
        };

        if canonical_new == self.current_dir {
            tracing::debug!(
                quarantine_dir = %self.current_dir.display(),
                "Updated quarantine directory matches active watch; skipping reload"
            );
            return false;
        }

        // Update shared filter before adding the new watch so immediate events are not dropped,
        // and restore it if registering the new watch fails.
        let previous_dir = self.current_dir.clone();
        set_shared_dir(&self.shared_current_dir, canonical_new.clone());

        if let Err(err) = self.watcher.watch(&canonical_new, RecursiveMode::Recursive) {
            set_shared_dir(&self.shared_current_dir, previous_dir);
            tracing::warn!(
                new_dir = %canonical_new.display(),
                error = %err,
                "Failed to register recursive inotify watch on updated directory; keeping current watch"
            );
            return false;
        }

        self.current_dir = canonical_new;

        if let Err(err) = self.watcher.unwatch(&previous_dir) {
            tracing::warn!(
                old_dir = %previous_dir.display(),
                error = %err,
                "Failed to unwatch previous quarantine directory after reload"
            );
        }

        tracing::info!(
            old_dir = %previous_dir.display(),
            new_dir = %self.current_dir.display(),
            "Hot-reloaded recursive inotify watch directory"
        );
        true
    }

    fn unwatch_current(&mut self) {
        if let Err(err) = self.watcher.unwatch(&self.current_dir) {
            tracing::debug!(
                quarantine_dir = %self.current_dir.display(),
                error = %err,
                "Failed to unwatch quarantine directory during shutdown"
            );
        }
    }
}

/// Hardens file permissions and performs collision-free atomic/streaming file disposition.
#[derive(Debug, Default, Clone, Copy)]
pub struct FsQuarantineMover;

impl FsQuarantineMover {
    /// Creates a new [`FsQuarantineMover`] instance.
    pub fn new() -> Self {
        Self
    }

    async fn safe_move_approved(
        &self,
        source: &Path,
        quarantine_dir: &Path,
        approved_dir: &Path,
    ) -> Result<PathBuf, DomainError> {
        let source_owned = source.to_path_buf();
        let quarantine_owned = quarantine_dir.to_path_buf();
        let approved_owned = approved_dir.to_path_buf();

        tokio::task::spawn_blocking(move || {
            let canonical_quarantine = validate_dest_dir(&quarantine_owned, "quarantine_dir")?;
            let canonical_approved = validate_dest_dir(&approved_owned, "approved_dir")?;
            ensure_distinct_non_nested_dirs(
                &canonical_quarantine.canonical_path,
                &canonical_approved.canonical_path,
            )?;

            let (rel_subpath, canonical_source_expected) = resolve_quarantine_relative_subpath(
                &quarantine_owned,
                &canonical_quarantine.canonical_path,
                &source_owned,
            )?;

            let validated_source = validate_source_file(&canonical_source_expected)?;
            if validated_source.canonical_path != canonical_source_expected {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "Canonical source path mismatch for {}: {}",
                    source_owned.display(),
                    validated_source.canonical_path.display()
                )));
            }
            apply_permissions_safely(&validated_source, MODE_APPROVED_FILE, true)?;

            let target_dir = match rel_subpath.parent().filter(|p| !p.as_os_str().is_empty()) {
                Some(rel_parent) => ensure_approved_subdirs(&canonical_approved, rel_parent)?,
                None => canonical_approved,
            };

            let revalidated = validate_source_file(&validated_source.canonical_path)?;
            #[cfg(unix)]
            if revalidated.dev_ino != validated_source.dev_ino {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "Source file identity changed before disposition (TOCTOU): {}",
                    validated_source.canonical_path.display()
                )));
            }

            let dest_path =
                move_validated_file_blocking(&revalidated, &target_dir, MODE_APPROVED_FILE)?;
            prune_empty_quarantine_parents(&canonical_quarantine.canonical_path, &rel_subpath);
            Ok(dest_path)
        })
        .await
        .map_err(|err| {
            DomainError::QuarantineError(format!("File disposition task failed: {err}"))
        })?
    }

    async fn safe_isolate_rejected(
        &self,
        source: &Path,
        quarantine_dir: &Path,
    ) -> Result<PathBuf, DomainError> {
        let source_owned = source.to_path_buf();
        let quarantine_owned = quarantine_dir.to_path_buf();

        tokio::task::spawn_blocking(move || {
            let canonical_quarantine = validate_dest_dir(&quarantine_owned, "quarantine_dir")?;
            let (rel_subpath, canonical_source_expected) = resolve_quarantine_relative_subpath(
                &quarantine_owned,
                &canonical_quarantine.canonical_path,
                &source_owned,
            )?;

            let validated_source = validate_source_file(&canonical_source_expected)?;
            if validated_source.canonical_path != canonical_source_expected {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "Canonical source path mismatch for {}: {}",
                    source_owned.display(),
                    validated_source.canonical_path.display()
                )));
            }
            apply_permissions_safely(&validated_source, MODE_ISOLATED_FILE, true)?;

            let isolated_base_name =
                build_isolated_base_name(&rel_subpath, &validated_source.sanitized_name);
            let target_dir = ensure_isolated_dir(&canonical_quarantine.canonical_path)?;

            let mut revalidated = validate_source_file(&validated_source.canonical_path)?;
            #[cfg(unix)]
            if revalidated.dev_ino != validated_source.dev_ino {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "Source file identity changed before disposition (TOCTOU): {}",
                    validated_source.canonical_path.display()
                )));
            }
            revalidated.sanitized_name = isolated_base_name;

            let dest_path =
                move_validated_file_blocking(&revalidated, &target_dir, MODE_ISOLATED_FILE)?;
            prune_empty_quarantine_parents(&canonical_quarantine.canonical_path, &rel_subpath);
            Ok(dest_path)
        })
        .await
        .map_err(|err| {
            DomainError::QuarantineError(format!("File disposition task failed: {err}"))
        })?
    }
}

#[async_trait]
impl QuarantineMover for FsQuarantineMover {
    async fn harden_permissions(&self, path: &Path, isolated: bool) -> Result<(), DomainError> {
        let path_owned = path.to_path_buf();
        let mode = mode_for_isolated(isolated);

        tokio::task::spawn_blocking(move || {
            let validated = validate_source_file(&path_owned)?;
            apply_permissions_safely(&validated, mode, true)
        })
        .await
        .map_err(|err| {
            DomainError::QuarantineError(format!("Permission hardening task failed: {err}"))
        })?
    }

    async fn move_to_approved(
        &self,
        source: &Path,
        quarantine_dir: &Path,
        approved_dir: &Path,
    ) -> Result<PathBuf, DomainError> {
        self.safe_move_approved(source, quarantine_dir, approved_dir)
            .await
    }

    async fn isolate_rejected(
        &self,
        source: &Path,
        quarantine_dir: &Path,
    ) -> Result<PathBuf, DomainError> {
        self.safe_isolate_rejected(source, quarantine_dir).await
    }
}

#[async_trait]
impl IsolatedFilePurger for FsQuarantineMover {
    async fn purge_isolated_file(
        &self,
        quarantine_dir: &Path,
        sanitized_name: &str,
    ) -> Result<(), DomainError> {
        let _ = resolve_isolated_file_path(quarantine_dir, sanitized_name)?;
        let quarantine_dir_owned = quarantine_dir.to_path_buf();
        let sanitized_name_owned = sanitized_name.to_owned();

        tokio::task::spawn_blocking(move || -> Result<(), DomainError> {
            let canonical_quarantine =
                validate_real_directory(&quarantine_dir_owned, "quarantine_dir")?;
            let isolated_dir = canonical_quarantine.join(ISOLATED_SUBDIR_NAME);

            match std::fs::symlink_metadata(&isolated_dir) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(DomainError::PathTraversalAttempt(format!(
                            "Isolated directory must not be a symlink: {}",
                            isolated_dir.display()
                        )));
                    }
                    if !meta.is_dir() {
                        return Err(DomainError::InvalidPath(format!(
                            "Isolated path is not a directory: {}",
                            isolated_dir.display()
                        )));
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(DomainError::IoError(err)),
            }

            let canonical_isolated = std::fs::canonicalize(&isolated_dir)?;
            reject_forbidden_system_dir(&canonical_isolated)?;
            if canonical_isolated != isolated_dir {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "Canonical isolated directory mismatch: {}",
                    canonical_isolated.display()
                )));
            }

            let target_path =
                resolve_isolated_file_path(&canonical_quarantine, &sanitized_name_owned)?;

            match std::fs::symlink_metadata(&target_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(DomainError::PathTraversalAttempt(format!(
                            "Refusing to purge symlink inside isolated directory: {}",
                            target_path.display()
                        )));
                    }
                    if meta.is_dir() || !meta.file_type().is_file() {
                        return Err(DomainError::InvalidPath(format!(
                            "Refusing to purge non-regular file inside isolated directory: {}",
                            target_path.display()
                        )));
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(DomainError::IoError(err)),
            }

            match std::fs::remove_file(&target_path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
                Err(err) => Err(DomainError::IoError(err)),
            }
        })
        .await
        .map_err(|err| DomainError::QuarantineError(format!("File purge task failed: {err}")))?
    }
}

struct ValidatedSourceFile {
    sanitized_name: String,
    canonical_path: PathBuf,
    #[cfg(unix)]
    dev_ino: (u64, u64),
}

struct ValidatedTargetDir {
    canonical_path: PathBuf,
    #[cfg(unix)]
    dev_ino: (u64, u64),
}

/// Validates that `dir` is an existing non-symlink directory outside forbidden system paths and returns its canonical path.
pub fn validate_real_directory(dir: &Path, label: &str) -> Result<PathBuf, DomainError> {
    validate_dest_dir(dir, label).map(|validated| validated.canonical_path)
}

struct PartialFileCleanupGuard {
    path: Option<PathBuf>,
}

impl Drop for PartialFileCleanupGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

enum StreamingMoveOutcome {
    Moved,
    DestAlreadyExists,
}

fn mode_for_isolated(isolated: bool) -> u32 {
    if isolated {
        MODE_ISOLATED_FILE
    } else {
        MODE_APPROVED_FILE
    }
}

fn set_shared_dir(shared: &StdRwLock<PathBuf>, new_dir: PathBuf) {
    match shared.write() {
        Ok(mut guard) => *guard = new_dir,
        Err(poisoned) => *poisoned.into_inner() = new_dir,
    }
}

fn read_shared_dir(shared: &StdRwLock<PathBuf>) -> PathBuf {
    match shared.read() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

fn record_active_write(active_writes: &StdMutex<HashMap<PathBuf, Instant>>, path: &Path) {
    let now = Instant::now();
    let mut guard = match active_writes.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.len() > MAX_ACTIVE_WRITES_TRACKED {
        guard.retain(|_, ts| now.saturating_duration_since(*ts) < ACTIVE_WRITE_TTL);
    }
    guard.insert(path.to_path_buf(), now);
}

fn clear_active_write(active_writes: &StdMutex<HashMap<PathBuf, Instant>>, path: &Path) {
    let mut guard = match active_writes.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.remove(path);
}

fn is_path_actively_writing(
    active_writes: &StdMutex<HashMap<PathBuf, Instant>>,
    path: &Path,
) -> bool {
    let now = Instant::now();
    let mut guard = match active_writes.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    match guard.get(path).copied() {
        Some(ts) if now.saturating_duration_since(ts) < ACTIVE_WRITE_TTL => true,
        Some(_) => {
            guard.remove(path);
            false
        }
        None => false,
    }
}

fn try_enqueue_watcher_file(
    event_tx: &mpsc::Sender<PathBuf>,
    scan_tx: &mpsc::Sender<PathBuf>,
    current_dir: &Path,
    path: PathBuf,
) -> bool {
    match event_tx.try_send(path) {
        Ok(()) => true,
        Err(TrySendError::Full(dropped_path)) => {
            tracing::warn!(
                path = %dropped_path.display(),
                "Watcher event channel full; scheduling fallback directory scan"
            );
            let _ = scan_tx.try_send(current_dir.to_path_buf());
            true
        }
        Err(TrySendError::Closed(_)) => false,
    }
}

fn handle_notify_event(
    res: notify::Result<Event>,
    shared_current_dir: &StdRwLock<PathBuf>,
    active_writes: &StdMutex<HashMap<PathBuf, Instant>>,
    event_tx: &mpsc::Sender<PathBuf>,
    scan_tx: &mpsc::Sender<PathBuf>,
) {
    let event = match res {
        Ok(event) => event,
        Err(err) => {
            tracing::warn!(error = %err, "Filesystem watcher received error notification");
            return;
        }
    };

    let current_dir = read_shared_dir(shared_current_dir);
    if event.need_rescan() {
        tracing::warn!(
            watched_dir = %current_dir.display(),
            "Filesystem watcher signaled rescan; queuing full directory scan"
        );
        let _ = scan_tx.try_send(current_dir.clone());
    }

    let is_close_write = event.kind == EventKind::Access(AccessKind::Close(AccessMode::Write));
    let is_write_activity = matches!(
        event.kind,
        EventKind::Create(CreateKind::File) | EventKind::Modify(ModifyKind::Data(_))
    );
    let is_removed = matches!(
        event.kind,
        EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(RenameMode::From))
    );
    let is_dir_create = matches!(
        event.kind,
        EventKind::Create(CreateKind::Folder | CreateKind::Any)
    );
    let is_rename_to = matches!(
        event.kind,
        EventKind::Modify(ModifyKind::Name(RenameMode::To))
    );

    if !is_close_write && !is_write_activity && !is_removed && !is_dir_create && !is_rename_to {
        return;
    }

    for path in event.paths {
        let Ok(rel_path) = path.strip_prefix(&current_dir) else {
            tracing::debug!(
                path = %path.display(),
                watched_dir = %current_dir.display(),
                "Ignoring filesystem event outside currently watched directory"
            );
            continue;
        };

        if rel_path.as_os_str().is_empty()
            || is_isolated_relative_path(rel_path)
            || is_write_probe(&path)
        {
            continue;
        }

        if is_write_activity {
            record_active_write(active_writes, &path);
        } else if is_removed {
            clear_active_write(active_writes, &path);
        } else if is_close_write {
            clear_active_write(active_writes, &path);
            match std::fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if meta.is_dir() || meta.file_type().is_symlink() {
                        continue;
                    }
                }
                Err(_) => continue,
            }
            if !try_enqueue_watcher_file(event_tx, scan_tx, &current_dir, path) {
                break;
            }
        } else if is_dir_create {
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && !meta.file_type().is_symlink()
                && meta.file_type().is_dir()
                && let Err(err) = scan_tx.try_send(path)
            {
                tracing::debug!(
                    error = %err,
                    "Skipped queuing recursive scan for newly created directory"
                );
            }
        } else if is_rename_to
            && let Ok(meta) = std::fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
        {
            if meta.file_type().is_dir() {
                let _ = scan_tx.try_send(path);
            } else if meta.file_type().is_file() {
                clear_active_write(active_writes, &path);
                if !try_enqueue_watcher_file(event_tx, scan_tx, &current_dir, path) {
                    break;
                }
            }
        }
    }
}

fn is_isolated_relative_path(rel_path: &Path) -> bool {
    matches!(
        rel_path.components().next(),
        Some(Component::Normal(first)) if first == ISOLATED_SUBDIR_NAME
    )
}

fn is_write_probe(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with(WRITE_PROBE_PREFIX))
}

struct ScanTargetGuard {
    pending_scans: Arc<StdMutex<HashSet<PathBuf>>>,
    target: PathBuf,
}

impl Drop for ScanTargetGuard {
    fn drop(&mut self) {
        let mut guard = match self.pending_scans.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.remove(&self.target);
    }
}

struct ScanDispatcher {
    pending_scans: Arc<StdMutex<HashSet<PathBuf>>>,
    shared_current_dir: Arc<StdRwLock<PathBuf>>,
    active_writes: Arc<StdMutex<HashMap<PathBuf, Instant>>>,
    event_tx: mpsc::Sender<PathBuf>,
}

impl ScanDispatcher {
    fn spawn(
        &self,
        scan_tasks: &mut tokio::task::JoinSet<()>,
        expected_root: PathBuf,
        scan_target: PathBuf,
        delay: Duration,
        shutdown_rx: &watch::Receiver<bool>,
    ) {
        let inserted = {
            let mut guard = match self.pending_scans.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.insert(scan_target.clone())
        };
        if !inserted {
            return;
        }

        let pending_clone = Arc::clone(&self.pending_scans);
        let shared_clone = Arc::clone(&self.shared_current_dir);
        let active_writes_clone = Arc::clone(&self.active_writes);
        let tx_clone = self.event_tx.clone();
        let mut shutdown_clone = shutdown_rx.clone();

        scan_tasks.spawn(async move {
            let _scan_guard = ScanTargetGuard {
                pending_scans: pending_clone,
                target: scan_target.clone(),
            };

            if !delay.is_zero() && !wait_or_shutdown(delay, &mut shutdown_clone).await {
                return;
            }

            for attempt in 0..=MAX_UNSTABLE_RESCANS {
                if read_shared_dir(&shared_clone) != expected_root || *shutdown_clone.borrow() {
                    return;
                }

                let root_for_task = expected_root.clone();
                let target_for_task = scan_target.clone();
                let writes_for_collect = Arc::clone(&active_writes_clone);
                let candidates = match tokio::task::spawn_blocking(move || {
                    collect_candidate_files(&root_for_task, &target_for_task, &writes_for_collect)
                })
                .await
                {
                    Ok(candidates) => candidates,
                    Err(err) => {
                        tracing::warn!(
                            scan_target = %scan_target.display(),
                            error = %err,
                            "Recursive quarantine directory scan task failed"
                        );
                        return;
                    }
                };

                if candidates.is_empty() {
                    break;
                }

                if !wait_or_shutdown(SCAN_STABILITY_INTERVAL, &mut shutdown_clone).await {
                    return;
                }

                if read_shared_dir(&shared_clone) != expected_root || *shutdown_clone.borrow() {
                    return;
                }

                let writes_for_verify = Arc::clone(&active_writes_clone);
                let (stable_files, saw_unstable) = match tokio::task::spawn_blocking(move || {
                    filter_stable_files(candidates, &writes_for_verify)
                })
                .await
                {
                    Ok(result) => result,
                    Err(err) => {
                        tracing::warn!(
                            scan_target = %scan_target.display(),
                            error = %err,
                            "Stability verification task failed during quarantine scan"
                        );
                        return;
                    }
                };

                for file_path in stable_files {
                    if read_shared_dir(&shared_clone) != expected_root || *shutdown_clone.borrow() {
                        return;
                    }
                    tokio::select! {
                        send_res = tx_clone.send(file_path) => {
                            if send_res.is_err() {
                                return;
                            }
                        }
                        _ = shutdown_clone.changed() => {
                            if *shutdown_clone.borrow_and_update() {
                                return;
                            }
                        }
                    }
                }

                if !saw_unstable || attempt == MAX_UNSTABLE_RESCANS {
                    break;
                }

                if !wait_or_shutdown(UNSTABLE_RESCAN_DELAY, &mut shutdown_clone).await {
                    return;
                }
            }
        });
    }
}

async fn wait_or_shutdown(delay: Duration, shutdown_rx: &mut watch::Receiver<bool>) -> bool {
    if *shutdown_rx.borrow_and_update() {
        return false;
    }
    tokio::select! {
        _ = tokio::time::sleep(delay) => !*shutdown_rx.borrow(),
        _ = shutdown_rx.changed() => !*shutdown_rx.borrow_and_update(),
    }
}

type FileSnapshot = (PathBuf, u64, Option<SystemTime>);

fn collect_candidate_files(
    root_quarantine: &Path,
    scan_target: &Path,
    active_writes: &StdMutex<HashMap<PathBuf, Instant>>,
) -> Vec<FileSnapshot> {
    if scan_target != root_quarantine {
        let Ok(rel) = scan_target.strip_prefix(root_quarantine) else {
            return Vec::new();
        };
        if rel.as_os_str().is_empty() || is_isolated_relative_path(rel) {
            return Vec::new();
        }
        if validate_no_symlinks_in_subpath(root_quarantine, rel, false).is_err() {
            return Vec::new();
        }
    }

    match std::fs::symlink_metadata(scan_target) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
        _ => return Vec::new(),
    }

    let mut files = Vec::new();
    let mut stack = vec![(scan_target.to_path_buf(), 0usize)];

    while let Some((dir, depth)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => {
                tracing::debug!(
                    dir = %dir.display(),
                    error = %err,
                    "Unable to read directory during recursive quarantine scan"
                );
                continue;
            }
        };

        for entry_res in entries {
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(err) => {
                    tracing::debug!(error = %err, "Error iterating directory entry during scan");
                    continue;
                }
            };

            let entry_path = entry.path();
            let Ok(rel) = entry_path.strip_prefix(root_quarantine) else {
                continue;
            };
            if is_isolated_relative_path(rel) || is_write_probe(&entry_path) {
                continue;
            }

            let meta = match std::fs::symlink_metadata(&entry_path) {
                Ok(meta) => meta,
                Err(err) => {
                    tracing::debug!(
                        path = %entry_path.display(),
                        error = %err,
                        "Unable to stat entry during recursive quarantine scan"
                    );
                    continue;
                }
            };

            if meta.file_type().is_symlink() {
                tracing::warn!(
                    path = %entry_path.display(),
                    "Skipping symbolic link during recursive quarantine scan"
                );
                continue;
            }

            if meta.file_type().is_dir() {
                if depth < MAX_SCAN_DEPTH {
                    stack.push((entry_path, depth + 1));
                } else {
                    tracing::warn!(
                        path = %entry_path.display(),
                        max_depth = MAX_SCAN_DEPTH,
                        "Skipping directory exceeding maximum recursive scan depth"
                    );
                }
            } else if meta.file_type().is_file() {
                if is_path_actively_writing(active_writes, &entry_path) {
                    tracing::debug!(
                        path = %entry_path.display(),
                        "Deferring file still open for writing during directory scan"
                    );
                    continue;
                }
                files.push((entry_path, meta.len(), meta.modified().ok()));
                if files.len() >= MAX_SCAN_FILES {
                    tracing::warn!(
                        max_files = MAX_SCAN_FILES,
                        "Reached recursive quarantine scan file limit"
                    );
                    files.sort_by(|a, b| a.0.cmp(&b.0));
                    return files;
                }
            }
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

fn filter_stable_files(
    candidates: Vec<FileSnapshot>,
    active_writes: &StdMutex<HashMap<PathBuf, Instant>>,
) -> (Vec<PathBuf>, bool) {
    let mut stable = Vec::with_capacity(candidates.len());
    let mut saw_unstable = false;

    for (path, initial_len, initial_mtime) in candidates {
        if is_path_actively_writing(active_writes, &path) {
            saw_unstable = true;
            continue;
        }

        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }

        if meta.len() != initial_len || meta.modified().ok() != initial_mtime {
            tracing::debug!(
                path = %path.display(),
                initial_len,
                current_len = meta.len(),
                "Deferring file whose size or mtime changed during stability window"
            );
            saw_unstable = true;
            continue;
        }

        stable.push(path);
    }

    (stable, saw_unstable)
}

fn resolve_quarantine_relative_subpath(
    quarantine_owned: &Path,
    canonical_quarantine: &Path,
    source_owned: &Path,
) -> Result<(PathBuf, PathBuf), DomainError> {
    let strip_base = if source_owned.starts_with(canonical_quarantine) {
        canonical_quarantine
    } else {
        quarantine_owned
    };
    let rel_subpath = sanitize_relative_subpath(strip_base, source_owned)?;
    let canonical_source_expected = canonical_quarantine.join(&rel_subpath);
    let _ = sanitize_relative_subpath(canonical_quarantine, &canonical_source_expected)?;
    Ok((rel_subpath, canonical_source_expected))
}

fn ensure_approved_subdirs(
    canonical_approved: &ValidatedTargetDir,
    rel_parent: &Path,
) -> Result<ValidatedTargetDir, DomainError> {
    validate_no_symlinks_in_subpath(&canonical_approved.canonical_path, rel_parent, false)?;

    let mut current_dir = canonical_approved.canonical_path.clone();
    let mut current_target = ValidatedTargetDir {
        canonical_path: current_dir.clone(),
        #[cfg(unix)]
        dev_ino: canonical_approved.dev_ino,
    };

    for component in rel_parent.components() {
        let Component::Normal(segment) = component else {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Non-normal component in approved subdirectory path: {}",
                rel_parent.display()
            )));
        };

        current_dir.push(segment);
        reject_forbidden_system_dir(&current_dir)?;

        let mut created_now = false;
        let link_meta = match std::fs::symlink_metadata(&current_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(MODE_APPROVED_SUBDIR);
                }
                match builder.create(&current_dir) {
                    Ok(()) => {
                        created_now = true;
                        std::fs::symlink_metadata(&current_dir)?
                    }
                    Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                        std::fs::symlink_metadata(&current_dir)?
                    }
                    Err(create_err) => return Err(DomainError::IoError(create_err)),
                }
            }
            Err(err) => return Err(DomainError::IoError(err)),
        };

        if link_meta.file_type().is_symlink() {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Approved subdirectory must not be a symlink: {}",
                current_dir.display()
            )));
        }
        if !link_meta.file_type().is_dir() {
            return Err(DomainError::InvalidPath(format!(
                "Approved path component is not a directory: {}",
                current_dir.display()
            )));
        }

        let canonical_sub = std::fs::canonicalize(&current_dir)?;
        reject_forbidden_system_dir(&canonical_sub)?;
        if canonical_sub != current_dir {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Canonical approved subdirectory mismatch: {}",
                canonical_sub.display()
            )));
        }

        let canonical_meta = std::fs::symlink_metadata(&canonical_sub)?;
        if canonical_meta.file_type().is_symlink() || !canonical_meta.file_type().is_dir() {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Canonical approved subdirectory is not a regular directory: {}",
                canonical_sub.display()
            )));
        }

        #[cfg(unix)]
        let dev_ino = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let link_id = (link_meta.dev(), link_meta.ino());
            let canonical_id = (canonical_meta.dev(), canonical_meta.ino());
            if link_id != canonical_id {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "Approved subdirectory identity changed during validation (TOCTOU): {}",
                    current_dir.display()
                )));
            }
            if created_now {
                std::fs::set_permissions(
                    &canonical_sub,
                    std::fs::Permissions::from_mode(MODE_APPROVED_SUBDIR),
                )?;
                let post_meta = std::fs::symlink_metadata(&canonical_sub)?;
                if post_meta.file_type().is_symlink()
                    || !post_meta.file_type().is_dir()
                    || (post_meta.dev(), post_meta.ino()) != canonical_id
                {
                    return Err(DomainError::PathTraversalAttempt(format!(
                        "Approved subdirectory identity changed after chmod (TOCTOU): {}",
                        canonical_sub.display()
                    )));
                }
            }
            canonical_id
        };

        #[cfg(not(unix))]
        let _ = created_now;

        current_target = ValidatedTargetDir {
            canonical_path: canonical_sub,
            #[cfg(unix)]
            dev_ino,
        };
    }

    Ok(current_target)
}

fn build_isolated_base_name(rel_subpath: &Path, fallback_leaf: &str) -> String {
    let segments: Vec<&str> = rel_subpath
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect();

    if segments.len() <= 1 {
        return fallback_leaf.to_string();
    }

    let joined = segments.join("__");
    if joined.len() <= MAX_ISOLATED_BASE_NAME_BYTES
        && sanitize_file_name(Path::new(&joined)).is_ok()
    {
        joined
    } else {
        fallback_leaf.to_string()
    }
}

fn prune_empty_quarantine_parents(canonical_quarantine: &Path, rel_subpath: &Path) {
    let mut current_rel = rel_subpath.parent();
    while let Some(rel_dir) = current_rel {
        if rel_dir.as_os_str().is_empty() || is_isolated_relative_path(rel_dir) {
            break;
        }
        let candidate = canonical_quarantine.join(rel_dir);
        if candidate == canonical_quarantine {
            break;
        }
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {
                match std::fs::remove_dir(&candidate) {
                    Ok(()) => {
                        tracing::debug!(
                            removed_dir = %candidate.display(),
                            "Removed empty quarantine subdirectory"
                        );
                        current_rel = rel_dir.parent();
                    }
                    Err(err) => {
                        tracing::debug!(
                            dir = %candidate.display(),
                            error = %err,
                            "Skipping quarantine subdirectory cleanup (likely non-empty)"
                        );
                        break;
                    }
                }
            }
            Ok(_) | Err(_) => break,
        }
    }
}

fn map_notify_error(err: notify::Error) -> DomainError {
    DomainError::QuarantineError(format!("Filesystem watcher error: {err}"))
}

fn check_basic_dir_path(path: &Path, label: &str) -> Result<(), DomainError> {
    if path.as_os_str().is_empty() {
        return Err(DomainError::InvalidPath(format!(
            "{label} path must not be empty"
        )));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(DomainError::PathTraversalAttempt(format!(
            "{label} path contains null byte"
        )));
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Parent directory traversal ('..') is not allowed in {label}: {}",
                path.display()
            )));
        }
    }
    reject_forbidden_system_dir(path)
}

fn map_dir_io_error(path: &Path, label: &str, err: std::io::Error) -> DomainError {
    match err.kind() {
        ErrorKind::NotFound => DomainError::InvalidPath(format!(
            "{label} directory does not exist: {}",
            path.display()
        )),
        ErrorKind::NotADirectory => DomainError::InvalidPath(format!(
            "{label} path is not a directory: {}",
            path.display()
        )),
        _ => DomainError::IoError(err),
    }
}

fn validate_watch_dir(dir: &Path) -> Result<PathBuf, DomainError> {
    check_basic_dir_path(dir, "watch_dir")?;

    let canonical =
        std::fs::canonicalize(dir).map_err(|err| map_dir_io_error(dir, "watch_dir", err))?;
    reject_forbidden_system_dir(&canonical)?;

    let metadata = std::fs::metadata(&canonical)?;
    if !metadata.is_dir() {
        return Err(DomainError::InvalidPath(format!(
            "watch_dir path is not a directory: {}",
            canonical.display()
        )));
    }

    Ok(canonical)
}

fn validate_source_file(source: &Path) -> Result<ValidatedSourceFile, DomainError> {
    let sanitized_name = sanitize_file_name(source)?;
    reject_forbidden_system_dir(source)?;

    let link_meta = std::fs::symlink_metadata(source)?;
    if link_meta.file_type().is_symlink() {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Symlinks are not permitted: {}",
            source.display()
        )));
    }
    if !link_meta.file_type().is_file() {
        return Err(DomainError::InvalidPath(format!(
            "Source path is not a regular file: {}",
            source.display()
        )));
    }

    let canonical_path = std::fs::canonicalize(source)?;
    reject_forbidden_system_dir(&canonical_path)?;

    let canonical_meta = std::fs::symlink_metadata(&canonical_path)?;
    if canonical_meta.file_type().is_symlink() {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Canonical source path must not be a symlink: {}",
            canonical_path.display()
        )));
    }
    if !canonical_meta.file_type().is_file() {
        return Err(DomainError::InvalidPath(format!(
            "Canonical source path is not a regular file: {}",
            canonical_path.display()
        )));
    }

    #[cfg(unix)]
    let dev_ino = {
        use std::os::unix::fs::MetadataExt;
        let link_id = (link_meta.dev(), link_meta.ino());
        let canonical_id = (canonical_meta.dev(), canonical_meta.ino());
        if link_id != canonical_id {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Source file identity changed during validation (TOCTOU): {}",
                source.display()
            )));
        }
        link_id
    };

    Ok(ValidatedSourceFile {
        sanitized_name,
        canonical_path,
        #[cfg(unix)]
        dev_ino,
    })
}

fn validate_dest_dir(dest_dir: &Path, label: &str) -> Result<ValidatedTargetDir, DomainError> {
    check_basic_dir_path(dest_dir, label)?;

    // Strip any trailing slash before lstat so POSIX does not follow a leaf symlink.
    let normalized_dest: PathBuf = dest_dir.components().collect();
    reject_forbidden_system_dir(&normalized_dest)?;

    let link_meta = std::fs::symlink_metadata(&normalized_dest)
        .map_err(|err| map_dir_io_error(&normalized_dest, label, err))?;
    if link_meta.file_type().is_symlink() {
        return Err(DomainError::PathTraversalAttempt(format!(
            "{label} must not be a symlink: {}",
            normalized_dest.display()
        )));
    }
    if !link_meta.file_type().is_dir() {
        return Err(DomainError::InvalidPath(format!(
            "{label} is not a directory: {}",
            normalized_dest.display()
        )));
    }

    let canonical_dest = std::fs::canonicalize(&normalized_dest)
        .map_err(|err| map_dir_io_error(&normalized_dest, label, err))?;
    reject_forbidden_system_dir(&canonical_dest)?;

    let canonical_meta = std::fs::symlink_metadata(&canonical_dest)?;
    if canonical_meta.file_type().is_symlink() {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Canonical {label} must not be a symlink: {}",
            canonical_dest.display()
        )));
    }
    if !canonical_meta.file_type().is_dir() {
        return Err(DomainError::InvalidPath(format!(
            "Canonical {label} is not a directory: {}",
            canonical_dest.display()
        )));
    }

    #[cfg(unix)]
    let dev_ino = {
        use std::os::unix::fs::MetadataExt;
        let link_id = (link_meta.dev(), link_meta.ino());
        let canonical_id = (canonical_meta.dev(), canonical_meta.ino());
        if link_id != canonical_id {
            return Err(DomainError::PathTraversalAttempt(format!(
                "{label} identity changed during validation (TOCTOU): {}",
                dest_dir.display()
            )));
        }
        canonical_id
    };

    Ok(ValidatedTargetDir {
        canonical_path: canonical_dest,
        #[cfg(unix)]
        dev_ino,
    })
}

fn ensure_isolated_dir(canonical_quarantine: &Path) -> Result<ValidatedTargetDir, DomainError> {
    let isolated_dir = canonical_quarantine.join(ISOLATED_SUBDIR_NAME);
    let mut created_now = false;

    let link_meta = match std::fs::symlink_metadata(&isolated_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(MODE_ISOLATED_DIR);
            }
            match builder.create(&isolated_dir) {
                Ok(()) => {
                    created_now = true;
                    std::fs::symlink_metadata(&isolated_dir)?
                }
                Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                    std::fs::symlink_metadata(&isolated_dir)?
                }
                Err(create_err) => return Err(DomainError::IoError(create_err)),
            }
        }
        Err(err) => return Err(DomainError::IoError(err)),
    };

    if link_meta.file_type().is_symlink() {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Isolated directory must not be a symlink: {}",
            isolated_dir.display()
        )));
    }
    if !link_meta.file_type().is_dir() {
        return Err(DomainError::InvalidPath(format!(
            "Isolated path exists and is not a directory: {}",
            isolated_dir.display()
        )));
    }

    let canonical_isolated = std::fs::canonicalize(&isolated_dir)?;
    reject_forbidden_system_dir(&canonical_isolated)?;

    let canonical_meta = std::fs::symlink_metadata(&canonical_isolated)?;
    if canonical_meta.file_type().is_symlink() || !canonical_meta.file_type().is_dir() {
        return Err(DomainError::InvalidPath(format!(
            "Canonical isolated path is not a regular directory: {}",
            canonical_isolated.display()
        )));
    }

    #[cfg(unix)]
    let dev_ino = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let link_id = (link_meta.dev(), link_meta.ino());
        let canonical_id = (canonical_meta.dev(), canonical_meta.ino());
        if link_id != canonical_id {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Isolated directory identity changed during validation (TOCTOU): {}",
                isolated_dir.display()
            )));
        }
        if created_now || (canonical_meta.permissions().mode() & 0o777) != MODE_ISOLATED_DIR {
            std::fs::set_permissions(
                &canonical_isolated,
                std::fs::Permissions::from_mode(MODE_ISOLATED_DIR),
            )?;
        }
        canonical_id
    };

    #[cfg(not(unix))]
    let _ = created_now;

    Ok(ValidatedTargetDir {
        canonical_path: canonical_isolated,
        #[cfg(unix)]
        dev_ino,
    })
}

fn verify_target_dir_identity(target_dir: &ValidatedTargetDir) -> Result<(), DomainError> {
    reject_forbidden_system_dir(&target_dir.canonical_path)?;

    let meta = std::fs::symlink_metadata(&target_dir.canonical_path)?;
    if meta.file_type().is_symlink() {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Destination directory became a symlink (TOCTOU): {}",
            target_dir.canonical_path.display()
        )));
    }
    if !meta.file_type().is_dir() {
        return Err(DomainError::InvalidPath(format!(
            "Destination path is no longer a regular directory: {}",
            target_dir.canonical_path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != target_dir.dev_ino {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Destination directory identity changed before disposition (TOCTOU): {}",
                target_dir.canonical_path.display()
            )));
        }
    }

    Ok(())
}

#[cfg(unix)]
fn is_foreign_owner_eperm(err: &std::io::Error, file_uid: u32) -> bool {
    if err.raw_os_error() != Some(libc::EPERM) {
        return false;
    }
    // SAFETY: `libc::geteuid()` has no preconditions and is always safe on Unix.
    let current_euid = unsafe { libc::geteuid() };
    file_uid != current_euid
}

#[cfg(unix)]
fn apply_permissions_safely(
    validated: &ValidatedSourceFile,
    mode: u32,
    allow_foreign_owner_eperm: bool,
) -> Result<(), DomainError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);

    match opts.open(&validated.canonical_path) {
        Ok(file) => {
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(DomainError::InvalidPath(format!(
                    "Opened handle is not a regular file: {}",
                    validated.canonical_path.display()
                )));
            }
            if (meta.dev(), meta.ino()) != validated.dev_ino {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "File identity changed before hardening permissions (TOCTOU): {}",
                    validated.canonical_path.display()
                )));
            }
            match file.set_permissions(std::fs::Permissions::from_mode(mode)) {
                Ok(()) => Ok(()),
                Err(err)
                    if allow_foreign_owner_eperm && is_foreign_owner_eperm(&err, meta.uid()) =>
                {
                    tracing::warn!(
                        path = %validated.canonical_path.display(),
                        file_uid = meta.uid(),
                        "Skipping in-place chmod on foreign-owned source file; restrictive permissions will be enforced on destination copy"
                    );
                    Ok(())
                }
                Err(err) => Err(DomainError::IoError(err)),
            }
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            // An incoming file may be write-only or 0o000 before quarantine hardening.
            let pre_meta = std::fs::symlink_metadata(&validated.canonical_path)?;
            if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "File became symlink or non-regular before chmod: {}",
                    validated.canonical_path.display()
                )));
            }
            if (pre_meta.dev(), pre_meta.ino()) != validated.dev_ino {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "File identity changed before chmod (TOCTOU): {}",
                    validated.canonical_path.display()
                )));
            }
            std::fs::set_permissions(
                &validated.canonical_path,
                std::fs::Permissions::from_mode(mode),
            )?;
            let post_meta = std::fs::symlink_metadata(&validated.canonical_path)?;
            if (post_meta.dev(), post_meta.ino()) != validated.dev_ino {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "File identity changed during chmod (TOCTOU): {}",
                    validated.canonical_path.display()
                )));
            }
            Ok(())
        }
        Err(err) => Err(DomainError::IoError(err)),
    }
}

#[cfg(not(unix))]
fn apply_permissions_safely(
    validated: &ValidatedSourceFile,
    _mode: u32,
    _allow_foreign_owner_eperm: bool,
) -> Result<(), DomainError> {
    let mut perms = std::fs::metadata(&validated.canonical_path)?.permissions();
    perms.set_readonly(false);
    std::fs::set_permissions(&validated.canonical_path, perms)?;
    Ok(())
}

fn build_collision_file_name(sanitized_name: &str, attempt: usize) -> String {
    if attempt == 0 {
        return sanitized_name.to_string();
    }

    let unix_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = COLLISION_SEQ.fetch_add(1, Ordering::Relaxed);

    let path = Path::new(sanitized_name);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(sanitized_name);
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty());

    match ext {
        Some(ext_str) => format!("{stem}_{unix_nanos}_{pid}_{seq}.{ext_str}"),
        None => format!("{stem}_{unix_nanos}_{pid}_{seq}"),
    }
}

fn is_cross_device_error(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::CrossesDevices {
        return true;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::EXDEV) {
        return true;
    }
    false
}

fn should_fallback_to_streaming_copy(err: &std::io::Error) -> bool {
    if is_cross_device_error(err) || err.kind() == ErrorKind::PermissionDenied {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(libc::EPERM | libc::EACCES | libc::EOPNOTSUPP)
    ) {
        return true;
    }
    false
}

fn move_validated_file_blocking(
    validated_source: &ValidatedSourceFile,
    target_dir: &ValidatedTargetDir,
    target_mode: u32,
) -> Result<PathBuf, DomainError> {
    verify_target_dir_identity(target_dir)?;
    move_validated_file_with_linker(validated_source, target_dir, target_mode, |src, dst| {
        std::fs::hard_link(src, dst)
    })
}

fn move_validated_file_with_linker<F>(
    validated_source: &ValidatedSourceFile,
    target_dir: &ValidatedTargetDir,
    target_mode: u32,
    mut hard_linker: F,
) -> Result<PathBuf, DomainError>
where
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    for attempt in 0..MAX_COLLISION_ATTEMPTS {
        verify_target_dir_identity(target_dir)?;

        let candidate_name = build_collision_file_name(&validated_source.sanitized_name, attempt);
        let dest_path = target_dir.canonical_path.join(&candidate_name);

        match std::fs::symlink_metadata(&dest_path) {
            Ok(_) => continue,
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(DomainError::IoError(err)),
        }

        match hard_linker(&validated_source.canonical_path, &dest_path) {
            Ok(()) => {
                let dest_meta = match std::fs::symlink_metadata(&dest_path) {
                    Ok(meta) => meta,
                    Err(err) => {
                        let _ = std::fs::remove_file(&dest_path);
                        return Err(DomainError::IoError(err));
                    }
                };
                if dest_meta.file_type().is_symlink() || !dest_meta.file_type().is_file() {
                    let _ = std::fs::remove_file(&dest_path);
                    return Err(DomainError::PathTraversalAttempt(format!(
                        "Hard-linked destination is not a regular file: {}",
                        dest_path.display()
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if (dest_meta.dev(), dest_meta.ino()) != validated_source.dev_ino {
                        let _ = std::fs::remove_file(&dest_path);
                        return Err(DomainError::PathTraversalAttempt(format!(
                            "Source file identity changed before hard-link (TOCTOU): {}",
                            validated_source.canonical_path.display()
                        )));
                    }
                }

                let dest_validated = ValidatedSourceFile {
                    sanitized_name: candidate_name,
                    canonical_path: dest_path.clone(),
                    #[cfg(unix)]
                    dev_ino: validated_source.dev_ino,
                };
                match apply_permissions_safely(&dest_validated, target_mode, false) {
                    Ok(()) => {}
                    Err(DomainError::IoError(ref io_err))
                        if should_fallback_to_streaming_copy(io_err) =>
                    {
                        let _ = std::fs::remove_file(&dest_path);
                        match stream_copy_and_remove_source(
                            validated_source,
                            &dest_path,
                            target_mode,
                        )? {
                            StreamingMoveOutcome::Moved => return Ok(dest_path),
                            StreamingMoveOutcome::DestAlreadyExists => continue,
                        }
                    }
                    Err(err) => {
                        let _ = std::fs::remove_file(&dest_path);
                        return Err(err);
                    }
                }

                if let Err(err) = std::fs::remove_file(&validated_source.canonical_path) {
                    let _ = std::fs::remove_file(&dest_path);
                    return Err(DomainError::IoError(err));
                }

                return Ok(dest_path);
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) if should_fallback_to_streaming_copy(&err) => {
                match stream_copy_and_remove_source(validated_source, &dest_path, target_mode)? {
                    StreamingMoveOutcome::Moved => return Ok(dest_path),
                    StreamingMoveOutcome::DestAlreadyExists => continue,
                }
            }
            Err(err) => return Err(DomainError::IoError(err)),
        }
    }

    Err(DomainError::QuarantineError(format!(
        "Failed to find collision-free destination name after {MAX_COLLISION_ATTEMPTS} attempts in {}",
        target_dir.canonical_path.display()
    )))
}

fn stream_copy_and_remove_source(
    validated_source: &ValidatedSourceFile,
    dest_path: &Path,
    target_mode: u32,
) -> Result<StreamingMoveOutcome, DomainError> {
    let mut src_opts = std::fs::OpenOptions::new();
    src_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        src_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let mut src_file = src_opts.open(&validated_source.canonical_path)?;
    let src_meta = src_file.metadata()?;
    if !src_meta.file_type().is_file() {
        return Err(DomainError::InvalidPath(format!(
            "Opened source handle is not a regular file: {}",
            validated_source.canonical_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (src_meta.dev(), src_meta.ino()) != validated_source.dev_ino {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Source file identity changed before streaming copy (TOCTOU): {}",
                validated_source.canonical_path.display()
            )));
        }
    }

    let mut dst_opts = std::fs::OpenOptions::new();
    dst_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        dst_opts.mode(target_mode);
    }

    let mut dst_file = match dst_opts.open(dest_path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            return Ok(StreamingMoveOutcome::DestAlreadyExists);
        }
        Err(err) => return Err(DomainError::IoError(err)),
    };

    let mut cleanup_guard = PartialFileCleanupGuard {
        path: Some(dest_path.to_path_buf()),
    };

    let mut buffer = vec![0u8; STREAM_CHUNK_SIZE];
    loop {
        let bytes_read = match src_file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(DomainError::IoError(err)),
        };
        dst_file.write_all(&buffer[..bytes_read])?;
    }

    dst_file.sync_all()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        dst_file.set_permissions(std::fs::Permissions::from_mode(target_mode))?;
    }
    #[cfg(not(unix))]
    let _ = target_mode;

    drop(dst_file);
    drop(src_file);

    let current_src_meta = std::fs::symlink_metadata(&validated_source.canonical_path)?;
    if current_src_meta.file_type().is_symlink() || !current_src_meta.file_type().is_file() {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Source path became symlink or non-regular before removal: {}",
            validated_source.canonical_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (current_src_meta.dev(), current_src_meta.ino()) != validated_source.dev_ino {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Source file identity changed before removal (TOCTOU): {}",
                validated_source.canonical_path.display()
            )));
        }
    }

    std::fs::remove_file(&validated_source.canonical_path)?;
    cleanup_guard.path = None;

    Ok(StreamingMoveOutcome::Moved)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use tempfile::tempdir;

    use crate::domain::path_policy::FORBIDDEN_SYSTEM_DIRS;

    use super::*;

    #[tokio::test]
    async fn inotify_watcher_emits_close_write_recursively_and_filters_probes_and_isolated() {
        let root = tempdir().expect("tempdir");
        let quarantine = root.path().join("quarantine");
        let nested_sub = quarantine.join("nested");
        let isolated_dir = quarantine.join(".isolated");
        std::fs::create_dir_all(&nested_sub).expect("create nested");
        std::fs::create_dir_all(&isolated_dir).expect("create .isolated");

        let (_dir_tx, dir_rx) = watch::channel(quarantine.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (event_tx, mut event_rx) = mpsc::channel(32);

        let watcher = InotifyWatcher::new(quarantine.clone(), dir_rx, event_tx)
            .expect("watcher initialization should succeed");
        let canonical_q = watcher.current_dir().to_path_buf();
        let watcher_handle = tokio::spawn(async move { watcher.run(shutdown_rx).await });

        // Give inotify task a moment to enter select loop.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Ignored entries: probe file and .isolated entry.
        {
            let probe = canonical_q.join(".sentinel_guard_write_probe_999_0");
            std::fs::write(&probe, b"probe").expect("write probe");
            let _ = std::fs::remove_file(&probe);
        }
        {
            let iso_file = isolated_dir.join("already_isolated.bin");
            std::fs::write(&iso_file, b"ignored").expect("write isolated file");
        }

        // Valid upload in subdirectory AND directly in watched quarantine directory.
        let sub_file = canonical_q.join("nested/inside_subdir.txt");
        {
            let mut file = std::fs::File::create(&sub_file).expect("create sub file");
            file.write_all(b"nested content").expect("write sub file");
            file.sync_all().expect("sync sub file");
        }

        let valid_file = canonical_q.join("report_2026.pdf");
        {
            let mut file = std::fs::File::create(&valid_file).expect("create valid file");
            file.write_all(b"%PDF-1.5\ncontent")
                .expect("write valid file");
            file.sync_all().expect("sync valid file");
        }

        let mut received = std::collections::HashSet::new();
        for _ in 0..2 {
            let item = tokio::time::timeout(Duration::from_secs(3), event_rx.recv())
                .await
                .expect("timeout waiting for recursive IN_CLOSE_WRITE event")
                .expect("event channel should stay open");
            received.insert(item);
        }
        assert!(received.contains(&sub_file));
        assert!(received.contains(&valid_file));

        // Ensure no spurious ignored events arrived.
        let extra = tokio::time::timeout(Duration::from_millis(150), event_rx.recv()).await;
        assert!(extra.is_err(), "expected no extra events, got {extra:?}");

        shutdown_tx.send(true).expect("send shutdown");
        watcher_handle
            .await
            .expect("watcher task join")
            .expect("watcher clean exit");
    }

    #[tokio::test]
    async fn inotify_watcher_hot_reloads_and_preserves_watch_on_invalid_reload() {
        let root = tempdir().expect("tempdir");
        let dir_a = root.path().join("q_a");
        let dir_b = root.path().join("q_b");
        std::fs::create_dir_all(&dir_a).expect("create dir_a");
        std::fs::create_dir_all(&dir_b).expect("create dir_b");

        let (dir_tx, dir_rx) = watch::channel(dir_a.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (event_tx, mut event_rx) = mpsc::channel(32);

        let watcher = InotifyWatcher::new(dir_a.clone(), dir_rx, event_tx)
            .expect("watcher initialization should succeed");
        let canonical_a = watcher.current_dir().to_path_buf();
        let canonical_b = std::fs::canonicalize(&dir_b).expect("canonical dir_b");
        let watcher_handle = tokio::spawn(async move { watcher.run(shutdown_rx).await });

        tokio::time::sleep(Duration::from_millis(50)).await;

        // Invalid reloads (/etc and nonexistent path) must NOT crash or drop dir_a watch.
        dir_tx.send(PathBuf::from("/etc")).expect("send /etc");
        tokio::time::sleep(Duration::from_millis(60)).await;
        dir_tx
            .send(root.path().join("missing_dir"))
            .expect("send missing");
        tokio::time::sleep(Duration::from_millis(60)).await;

        let file_a = canonical_a.join("still_watched.txt");
        std::fs::write(&file_a, b"hello a").expect("write file_a");
        let got_a = tokio::time::timeout(Duration::from_secs(3), event_rx.recv())
            .await
            .expect("timeout waiting for file_a")
            .expect("channel open");
        assert_eq!(got_a, file_a);

        // Reload to dir_b.
        dir_tx.send(dir_b.clone()).expect("send dir_b");
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Old directory must no longer trigger events; new directory must trigger events.
        let ignored_a = canonical_a.join("after_reload_a.txt");
        std::fs::write(&ignored_a, b"ignored").expect("write ignored_a");

        let file_b = canonical_b.join("arrived_b.txt");
        std::fs::write(&file_b, b"hello b").expect("write file_b");

        let got_b = tokio::time::timeout(Duration::from_secs(3), event_rx.recv())
            .await
            .expect("timeout waiting for file_b")
            .expect("channel open");
        assert_eq!(got_b, file_b);

        // Re-sending the exact same dir_b must be a no-op and keep dir_b watched.
        dir_tx.send(canonical_b.clone()).expect("send same dir_b");
        tokio::time::sleep(Duration::from_millis(80)).await;

        let file_b2 = canonical_b.join("second_b.txt");
        std::fs::write(&file_b2, b"hello b2").expect("write file_b2");
        let got_b2 = tokio::time::timeout(Duration::from_secs(3), event_rx.recv())
            .await
            .expect("timeout waiting for file_b2")
            .expect("channel open");
        assert_eq!(got_b2, file_b2);

        shutdown_tx.send(true).expect("send shutdown");
        watcher_handle
            .await
            .expect("join watcher")
            .expect("clean watcher exit");
    }

    #[test]
    fn inotify_watcher_new_rejects_forbidden_missing_non_dir_and_symlinks_to_system() {
        let root = tempdir().expect("tempdir");
        let file_path = root.path().join("regular.txt");
        std::fs::write(&file_path, b"not a dir").expect("write file");
        let etc_link = root.path().join("etc_link");
        std::os::unix::fs::symlink("/etc", &etc_link).expect("symlink /etc");

        for forbidden in FORBIDDEN_SYSTEM_DIRS {
            let (_dtx, drx) = watch::channel(PathBuf::from(forbidden));
            let (etx, _erx) = mpsc::channel(4);
            let err = InotifyWatcher::new(PathBuf::from(forbidden), drx, etx)
                .err()
                .expect("forbidden system dir must fail");
            assert!(matches!(err, DomainError::ForbiddenSystemDirectory(_)));
        }

        let (_dtx, drx) = watch::channel(etc_link.clone());
        let (etx, _erx) = mpsc::channel(4);
        let err = InotifyWatcher::new(etc_link, drx, etx)
            .err()
            .expect("symlink to /etc must fail");
        assert!(matches!(err, DomainError::ForbiddenSystemDirectory(_)));

        let (_dtx, drx) = watch::channel(file_path.clone());
        let (etx, _erx) = mpsc::channel(4);
        let err = InotifyWatcher::new(file_path, drx, etx)
            .err()
            .expect("regular file must fail");
        assert!(matches!(err, DomainError::InvalidPath(_)));

        let missing = root.path().join("does_not_exist");
        let (_dtx, drx) = watch::channel(missing.clone());
        let (etx, _erx) = mpsc::channel(4);
        let err = InotifyWatcher::new(missing, drx, etx)
            .err()
            .expect("missing dir must fail");
        assert!(matches!(err, DomainError::InvalidPath(_)));
    }

    #[tokio::test]
    async fn fs_quarantine_mover_harden_permissions_strips_exec_and_rejects_symlinks() {
        let root = tempdir().expect("tempdir");
        let mover = FsQuarantineMover::new();

        let file_path = root.path().join("script.sh");
        std::fs::write(&file_path, b"#!/bin/sh\necho hi\n").expect("write file");
        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");

        mover
            .harden_permissions(&file_path, false)
            .await
            .expect("harden 0640");
        let mode_640 = std::fs::metadata(&file_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode_640, 0o640);

        mover
            .harden_permissions(&file_path, true)
            .await
            .expect("harden 0600");
        let mode_600 = std::fs::metadata(&file_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode_600, 0o600);

        // Even 0o000 file owned by user can be hardened to 0o640.
        let locked_file = root.path().join("locked.pdf");
        std::fs::write(&locked_file, b"%PDF-1.5").expect("write locked");
        std::fs::set_permissions(&locked_file, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 0000");
        mover
            .harden_permissions(&locked_file, false)
            .await
            .expect("harden 0000 -> 0640");
        let recovered_mode = std::fs::metadata(&locked_file)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(recovered_mode, 0o640);

        // Reject symlinks and directories.
        let symlink_path = root.path().join("link.txt");
        std::os::unix::fs::symlink(&file_path, &symlink_path).expect("symlink");
        let err = mover
            .harden_permissions(&symlink_path, false)
            .await
            .expect_err("symlink must be rejected");
        assert!(matches!(err, DomainError::PathTraversalAttempt(_)));

        let dir_err = mover
            .harden_permissions(root.path(), false)
            .await
            .expect_err("dir must be rejected");
        assert!(matches!(dir_err, DomainError::InvalidPath(_)));
    }

    #[tokio::test]
    async fn fs_quarantine_mover_moves_approved_and_isolated_without_overwriting_collisions() {
        let root = tempdir().expect("tempdir");
        let quarantine = root.path().join("quarantine");
        let approved = root.path().join("approved");
        std::fs::create_dir_all(&quarantine).expect("create quarantine");
        std::fs::create_dir_all(&approved).expect("create approved");
        let mover = FsQuarantineMover::new();

        // 1. Move clean file to approved -> 0o640, source removed.
        let clean_src = quarantine.join("invoice.pdf");
        std::fs::write(&clean_src, b"%PDF-1.5\nfirst").expect("write clean");
        std::fs::set_permissions(&clean_src, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");
        let approved_dest = mover
            .move_to_approved(&clean_src, &quarantine, &approved)
            .await
            .expect("move_to_approved");
        assert_eq!(approved_dest, approved.join("invoice.pdf"));
        assert!(!clean_src.exists());
        assert_eq!(
            std::fs::read(&approved_dest).expect("read dest"),
            b"%PDF-1.5\nfirst"
        );
        assert_eq!(
            std::fs::metadata(&approved_dest)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o640
        );

        // 2. Collision with existing file in approved_dir -> unique suffixed name, original intact.
        let clean_dup = quarantine.join("invoice.pdf");
        std::fs::write(&clean_dup, b"%PDF-1.5\nsecond").expect("write clean dup");
        let dup_dest = mover
            .move_to_approved(&clean_dup, &quarantine, &approved)
            .await
            .expect("move collision");
        assert_ne!(dup_dest, approved_dest);
        assert_eq!(dup_dest.extension().and_then(|e| e.to_str()), Some("pdf"));
        assert_eq!(
            std::fs::read(&approved_dest).expect("original intact"),
            b"%PDF-1.5\nfirst"
        );
        assert_eq!(
            std::fs::read(&dup_dest).expect("new dest"),
            b"%PDF-1.5\nsecond"
        );

        // 3. Collision with dangling symlink in approved_dir -> dangling symlink NOT overwritten!
        let dangling_name = "dangling_target";
        let dangling_link = approved.join(dangling_name);
        std::os::unix::fs::symlink(root.path().join("nonexistent"), &dangling_link)
            .expect("dangling symlink");
        let no_ext_src = quarantine.join(dangling_name);
        std::fs::write(&no_ext_src, b"plain readme").expect("write no_ext_src");
        let no_ext_dest = mover
            .move_to_approved(&no_ext_src, &quarantine, &approved)
            .await
            .expect("dangling symlink collision avoided");
        assert_ne!(no_ext_dest, dangling_link);
        assert!(
            std::fs::symlink_metadata(&dangling_link)
                .expect("dangling link still exists")
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read(&no_ext_dest).expect("read no_ext_dest"),
            b"plain readme"
        );

        // 4. Isolate malicious file -> creates .isolated (0o700) and moves file with 0o600.
        let evil_src = quarantine.join("payload.exe");
        std::fs::write(&evil_src, b"\x7fELFmalicious").expect("write evil");
        std::fs::set_permissions(&evil_src, std::fs::Permissions::from_mode(0o777))
            .expect("chmod 0777");
        let isolated_dest = mover
            .isolate_rejected(&evil_src, &quarantine)
            .await
            .expect("isolate_rejected");
        let isolated_dir = quarantine.join(".isolated");
        assert_eq!(isolated_dest, isolated_dir.join("payload.exe"));
        assert!(!evil_src.exists());
        assert_eq!(
            std::fs::metadata(&isolated_dir)
                .expect("isolated dir meta")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&isolated_dest)
                .expect("isolated file meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[tokio::test]
    async fn fs_quarantine_mover_rejects_malicious_symlink_dest_and_system_dirs() {
        let root = tempdir().expect("tempdir");
        let quarantine = root.path().join("quarantine");
        let approved = root.path().join("approved");
        std::fs::create_dir_all(&quarantine).expect("create quarantine");
        std::fs::create_dir_all(&approved).expect("create approved");
        let mover = FsQuarantineMover::new();

        let src = quarantine.join("sample.txt");
        std::fs::write(&src, b"hello").expect("write src");

        // Destination directory is a symlink -> rejected.
        let approved_symlink = root.path().join("approved_link");
        std::os::unix::fs::symlink(&approved, &approved_symlink).expect("symlink approved");
        let err = mover
            .move_to_approved(&src, &quarantine, &approved_symlink)
            .await
            .expect_err("symlink dest_dir must be rejected");
        assert!(matches!(err, DomainError::PathTraversalAttempt(_)));
        assert!(src.exists());

        // .isolated is a symlink -> rejected.
        let isolated_symlink = quarantine.join(".isolated");
        std::os::unix::fs::symlink(&approved, &isolated_symlink).expect("symlink .isolated");
        let err = mover
            .isolate_rejected(&src, &quarantine)
            .await
            .expect_err("symlink .isolated must be rejected");
        assert!(matches!(err, DomainError::PathTraversalAttempt(_)));
        assert!(src.exists());

        // Forbidden system dir destination -> rejected.
        let sys_err = mover
            .move_to_approved(&src, &quarantine, Path::new("/etc"))
            .await
            .expect_err("/etc destination must be rejected");
        assert!(matches!(sys_err, DomainError::ForbiddenSystemDirectory(_)));
    }

    #[tokio::test]
    async fn fs_quarantine_mover_hardens_preexisting_permissive_isolated_dir_to_0700() {
        let root = tempdir().expect("tempdir");
        let quarantine = root.path().join("quarantine");
        let isolated_dir = quarantine.join(".isolated");
        std::fs::create_dir_all(&isolated_dir).expect("create .isolated");
        std::fs::set_permissions(&isolated_dir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 on .isolated");

        let mover = FsQuarantineMover::new();
        let evil_src = quarantine.join("preexisting_isolated.exe");
        std::fs::write(&evil_src, b"\x7fELFmalicious").expect("write evil");
        std::fs::set_permissions(&evil_src, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");

        let isolated_dest = mover
            .isolate_rejected(&evil_src, &quarantine)
            .await
            .expect("isolate_rejected should harden preexisting .isolated");

        assert!(!evil_src.exists());
        assert_eq!(isolated_dest, isolated_dir.join("preexisting_isolated.exe"));
        assert_eq!(
            std::fs::metadata(&isolated_dir)
                .expect("isolated dir metadata")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&isolated_dest)
                .expect("isolated file metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn cross_device_exdev_fallback_copies_in_64kb_chunks_with_exact_permissions() {
        let root = tempdir().expect("tempdir");
        let src_dir = root.path().join("src");
        let dst_dir = root.path().join("dst");
        std::fs::create_dir_all(&src_dir).expect("create src_dir");
        std::fs::create_dir_all(&dst_dir).expect("create dst_dir");

        let total_len = STREAM_CHUNK_SIZE * 3 + 777;
        let payload: Vec<u8> = (0..total_len)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) % 251) as u8)
            .collect();

        let src_path = src_dir.join("large_archive.tar.gz");
        std::fs::write(&src_path, &payload).expect("write large payload");

        // Pre-populate collision file at destination to test collision retry under EXDEV as well.
        std::fs::write(dst_dir.join("large_archive.tar.gz"), b"existing").expect("write collision");

        let validated = validate_source_file(&src_path).expect("validate source");
        let validated_dst = validate_dest_dir(&dst_dir, "dst_dir").expect("validate dst_dir");
        let dest_path = move_validated_file_with_linker(
            &validated,
            &validated_dst,
            MODE_ISOLATED_FILE,
            |_src, _dst| Err(std::io::Error::from_raw_os_error(libc::EXDEV)),
        )
        .expect("EXDEV streaming fallback should succeed");

        assert!(
            !src_path.exists(),
            "source must be removed after EXDEV copy"
        );
        assert_ne!(dest_path, dst_dir.join("large_archive.tar.gz"));
        assert_eq!(dest_path.extension().and_then(|e| e.to_str()), Some("gz"));
        assert_eq!(
            std::fs::read(&dest_path).expect("read copied file"),
            payload
        );
        assert_eq!(
            std::fs::metadata(&dest_path)
                .expect("dest meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[tokio::test]
    async fn fs_quarantine_mover_preserves_hierarchy_prunes_empty_parents_and_rejects_dest_symlinks()
     {
        let root = tempdir().expect("tempdir");
        let canonical_root = std::fs::canonicalize(root.path()).expect("canonical root");
        let quarantine = canonical_root.join("quarantine");
        let approved = canonical_root.join("approved");
        let outside = canonical_root.join("outside");
        std::fs::create_dir_all(&quarantine).expect("create quarantine");
        std::fs::create_dir_all(&approved).expect("create approved");
        std::fs::create_dir_all(&outside).expect("create outside");

        let mover = FsQuarantineMover::new();
        let nested_dir = quarantine.join("curso_rust/modulo_1");
        std::fs::create_dir_all(&nested_dir).expect("create nested_dir");
        let file1 = nested_dir.join("aula.mp4");
        let file2 = quarantine.join("curso_rust/apostila.pdf");
        std::fs::write(&file1, b"mp4bytes").expect("write file1");
        std::fs::write(&file2, b"%PDF-1.5\nbook").expect("write file2");

        // Moving first file creates 0o750 subdirs in approved, keeps shared parent `curso_rust` in quarantine.
        let dest1 = mover
            .move_to_approved(&file1, &quarantine, &approved)
            .await
            .expect("move file1");
        assert_eq!(dest1, approved.join("curso_rust/modulo_1/aula.mp4"));
        assert!(!file1.exists());
        assert!(
            !nested_dir.exists(),
            "empty modulo_1 must be pruned after moving its only file"
        );
        assert!(
            quarantine.join("curso_rust").exists(),
            "non-empty curso_rust must remain while apostila.pdf is inside"
        );
        assert_eq!(
            std::fs::metadata(approved.join("curso_rust"))
                .expect("curso_rust meta")
                .permissions()
                .mode()
                & 0o777,
            0o750
        );
        assert_eq!(
            std::fs::metadata(approved.join("curso_rust/modulo_1"))
                .expect("modulo_1 meta")
                .permissions()
                .mode()
                & 0o777,
            0o750
        );
        assert_eq!(
            std::fs::metadata(&dest1)
                .expect("dest1 meta")
                .permissions()
                .mode()
                & 0o777,
            0o640
        );

        // Moving last file prunes curso_rust too, while preserving quarantine root.
        let dest2 = mover
            .move_to_approved(&file2, &quarantine, &approved)
            .await
            .expect("move file2");
        assert_eq!(dest2, approved.join("curso_rust/apostila.pdf"));
        assert!(!quarantine.join("curso_rust").exists());
        assert!(quarantine.is_dir());

        // Symlink inside approved_dir at intermediate destination component must be rejected.
        let evil_dest_dir = approved.join("curso_sym");
        std::os::unix::fs::symlink(&outside, &evil_dest_dir).expect("symlink in approved_dir");
        let q_sym_dir = quarantine.join("curso_sym");
        std::fs::create_dir_all(&q_sym_dir).expect("create q_sym_dir");
        let sym_src = q_sym_dir.join("note.txt");
        std::fs::write(&sym_src, b"note").expect("write sym_src");

        let err = mover
            .move_to_approved(&sym_src, &quarantine, &approved)
            .await
            .expect_err("symlink inside approved_dir must be rejected");
        assert!(matches!(err, DomainError::PathTraversalAttempt(_)));
        assert!(sym_src.exists());
        assert!(!outside.join("note.txt").exists());
    }

    #[tokio::test]
    async fn fs_quarantine_mover_isolates_nested_files_with_flattened_name_and_prunes_empty_parents()
     {
        let root = tempdir().expect("tempdir");
        let canonical_root = std::fs::canonicalize(root.path()).expect("canonical root");
        let quarantine = canonical_root.join("quarantine");
        let nested = quarantine.join("curso_rust/modulo_1");
        std::fs::create_dir_all(&nested).expect("create nested");

        let mover = FsQuarantineMover::new();
        let evil = nested.join("crack.pdf");
        std::fs::write(&evil, b"\x7fELFmalicious").expect("write evil");
        std::fs::set_permissions(&evil, std::fs::Permissions::from_mode(0o755)).expect("chmod");

        let isolated_dest = mover
            .isolate_rejected(&evil, &quarantine)
            .await
            .expect("isolate nested file");
        assert_eq!(
            isolated_dest,
            quarantine.join(".isolated/curso_rust__modulo_1__crack.pdf")
        );
        assert!(!evil.exists());
        assert!(!quarantine.join("curso_rust").exists());
        assert!(quarantine.join(".isolated").is_dir());
        assert_eq!(
            std::fs::metadata(&isolated_dest)
                .expect("isolated meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[tokio::test]
    async fn inotify_watcher_startup_and_hot_reload_scan_existing_subdirs_skipping_symlinks_and_isolated()
     {
        let root = tempdir().expect("tempdir");
        let canonical_root = std::fs::canonicalize(root.path()).expect("canonical root");
        let dir_a = canonical_root.join("q_a");
        let dir_b = canonical_root.join("q_b");
        let outside = canonical_root.join("outside");
        std::fs::create_dir_all(dir_a.join("curso/mod1")).expect("create dir_a sub");
        std::fs::create_dir_all(dir_a.join(".isolated")).expect("create dir_a .isolated");
        std::fs::create_dir_all(dir_b.join("curso_b/mod2")).expect("create dir_b sub");
        std::fs::create_dir_all(dir_b.join(".isolated")).expect("create dir_b .isolated");
        std::fs::create_dir_all(&outside).expect("create outside");

        let outside_file = outside.join("secret.txt");
        std::fs::write(&outside_file, b"secret").expect("write outside");

        let pre_a = dir_a.join("curso/mod1/preexisting.pdf");
        std::fs::write(&pre_a, b"%PDF-1.5\na").expect("write pre_a");
        std::fs::write(dir_a.join(".isolated/ignored.bin"), b"iso").expect("write iso_a");
        std::os::unix::fs::symlink(&outside, dir_a.join("curso/sym_dir")).expect("symlink dir");
        std::os::unix::fs::symlink(&outside_file, dir_a.join("curso/sym_file.txt"))
            .expect("symlink file");

        let pre_b = dir_b.join("curso_b/mod2/reloaded.pdf");
        std::fs::write(&pre_b, b"%PDF-1.5\nb").expect("write pre_b");
        std::fs::write(dir_b.join(".isolated/ignored_b.bin"), b"iso").expect("write iso_b");

        let (dir_tx, dir_rx) = watch::channel(dir_a.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (event_tx, mut event_rx) = mpsc::channel(32);

        let watcher = InotifyWatcher::new(dir_a, dir_rx, event_tx).expect("watcher init");
        let handle = tokio::spawn(async move { watcher.run(shutdown_rx).await });

        let got_a = tokio::time::timeout(Duration::from_secs(3), event_rx.recv())
            .await
            .expect("startup scan timeout")
            .expect("channel open");
        assert_eq!(got_a, pre_a);

        // No symlinks or .isolated files should be queued.
        let extra_a = tokio::time::timeout(Duration::from_millis(120), event_rx.recv()).await;
        assert!(
            extra_a.is_err(),
            "unexpected startup scan event: {extra_a:?}"
        );

        // Hot-reload to dir_b must scan pre_b automatically.
        dir_tx.send(dir_b).expect("send dir_b");
        let got_b = tokio::time::timeout(Duration::from_secs(3), event_rx.recv())
            .await
            .expect("reload scan timeout")
            .expect("channel open");
        assert_eq!(got_b, pre_b);

        let extra_b = tokio::time::timeout(Duration::from_millis(120), event_rx.recv()).await;
        assert!(
            extra_b.is_err(),
            "unexpected reload scan event: {extra_b:?}"
        );

        shutdown_tx.send(true).expect("send shutdown");
        handle.await.expect("join").expect("clean exit");
    }

    #[test]
    fn should_fallback_to_streaming_copy_covers_exdev_eperm_eacces_and_eopnotsupp() {
        for raw in [libc::EXDEV, libc::EPERM, libc::EACCES, libc::EOPNOTSUPP] {
            let err = std::io::Error::from_raw_os_error(raw);
            assert!(
                should_fallback_to_streaming_copy(&err),
                "expected fallback for errno {raw}"
            );
        }

        let enoent = std::io::Error::from_raw_os_error(libc::ENOENT);
        assert!(!should_fallback_to_streaming_copy(&enoent));
    }

    #[test]
    fn is_foreign_owner_eperm_distinguishes_own_uid_and_other_errors() {
        // SAFETY: `libc::geteuid()` has no preconditions and is always safe on Unix.
        let own_uid = unsafe { libc::geteuid() };
        let foreign_uid = own_uid.wrapping_add(1);

        let eperm = std::io::Error::from_raw_os_error(libc::EPERM);
        assert!(!is_foreign_owner_eperm(&eperm, own_uid));
        assert!(is_foreign_owner_eperm(&eperm, foreign_uid));

        let eacces = std::io::Error::from_raw_os_error(libc::EACCES);
        assert!(!is_foreign_owner_eperm(&eacces, foreign_uid));
    }

    #[test]
    fn move_validated_file_falls_back_to_streaming_copy_on_eperm_hardlink() {
        let root = tempdir().expect("tempdir");
        let src_dir = root.path().join("src");
        let dst_dir = root.path().join("dst");
        std::fs::create_dir_all(&src_dir).expect("create src_dir");
        std::fs::create_dir_all(&dst_dir).expect("create dst_dir");

        let src_path = src_dir.join("root_owned_payload.exe");
        let payload = b"MZ\x90\x00test-payload".to_vec();
        std::fs::write(&src_path, &payload).expect("write src");

        let validated = validate_source_file(&src_path).expect("validate source");
        let validated_dst = validate_dest_dir(&dst_dir, "dst_dir").expect("validate dst_dir");
        let dest_path = move_validated_file_with_linker(
            &validated,
            &validated_dst,
            MODE_ISOLATED_FILE,
            |_src, _dst| Err(std::io::Error::from_raw_os_error(libc::EPERM)),
        )
        .expect("EPERM hard_link fallback should succeed");

        assert!(!src_path.exists(), "source must be removed after fallback");
        assert_eq!(dest_path, dst_dir.join("root_owned_payload.exe"));
        assert_eq!(std::fs::read(&dest_path).expect("read dest"), payload);
        assert_eq!(
            std::fs::metadata(&dest_path)
                .expect("dest meta")
                .permissions()
                .mode()
                & 0o777,
            MODE_ISOLATED_FILE
        );
    }

    #[tokio::test]
    async fn inotify_watcher_defers_open_write_in_new_subdir_until_close_write() {
        let root = tempdir().expect("tempdir");
        let canonical_root = std::fs::canonicalize(root.path()).expect("canonical root");
        let quarantine = canonical_root.join("quarantine");
        std::fs::create_dir_all(&quarantine).expect("create quarantine");

        let (_dir_tx, dir_rx) = watch::channel(quarantine.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (event_tx, mut event_rx) = mpsc::channel(32);

        let watcher = InotifyWatcher::new(quarantine.clone(), dir_rx, event_tx)
            .expect("watcher initialization");
        let handle = tokio::spawn(async move { watcher.run(shutdown_rx).await });

        tokio::time::sleep(Duration::from_millis(50)).await;

        let sub = quarantine.join("incoming_pkg");
        std::fs::create_dir_all(&sub).expect("create subdir");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let file_path = sub.join("streamed.mkv");

        let mut file = std::fs::File::create(&file_path).expect("create streamed.mkv");
        file.write_all(b"partial-header").expect("write part 1");
        file.flush().expect("flush part 1");

        // Wait past DIR_CREATE_SCAN_DELAY (150ms) + SCAN_STABILITY_INTERVAL (200ms).
        tokio::time::sleep(Duration::from_millis(450)).await;
        assert!(
            event_rx.try_recv().is_err(),
            "file still open for writing must not be emitted prematurely"
        );

        file.write_all(b"-remaining-body").expect("write part 2");
        file.sync_all().expect("sync");
        drop(file);

        let got = tokio::time::timeout(Duration::from_secs(3), event_rx.recv())
            .await
            .expect("timed out waiting for close_write")
            .expect("channel open");
        assert_eq!(got, file_path);

        shutdown_tx.send(true).expect("send shutdown");
        handle.await.expect("join").expect("clean exit");
    }
}
