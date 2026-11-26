//! Use case for permanently purging an isolated (non-clean) file from disk and recording audit state.

use std::sync::Arc;

use chrono::Utc;
use tokio::sync::RwLock;

use crate::domain::entities::{RuntimeConfig, SecurityVerdict};
use crate::domain::errors::DomainError;
use crate::domain::path_policy::extract_isolated_filename_from_destination;
use crate::domain::ports::{IsolatedFilePurger, QuarantineRepo};

const PURGE_ACTOR_ADMIN_API: &str = "admin_api";

/// Outcome returned by [`PurgeIsolatedFileUseCase::execute`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeIsolatedFileResult {
    /// Primary key of the purged inspection report.
    pub report_id: i64,
    /// Sanitized file name associated with the report.
    pub file_name: String,
    /// ISO-8601 UTC timestamp when the file was purged.
    pub purged_at: String,
    /// `true` if this call performed the purge; `false` if already purged (idempotent).
    pub newly_purged: bool,
}

/// Validates business rules, purges the physical isolated file, and updates audit persistence.
pub struct PurgeIsolatedFileUseCase {
    quarantine_repo: Arc<dyn QuarantineRepo>,
    file_purger: Arc<dyn IsolatedFilePurger>,
    runtime_config: Arc<RwLock<RuntimeConfig>>,
}

impl PurgeIsolatedFileUseCase {
    /// Creates a new [`PurgeIsolatedFileUseCase`] with injected domain ports and runtime config.
    pub fn new(
        quarantine_repo: Arc<dyn QuarantineRepo>,
        file_purger: Arc<dyn IsolatedFilePurger>,
        runtime_config: Arc<RwLock<RuntimeConfig>>,
    ) -> Self {
        Self {
            quarantine_repo,
            file_purger,
            runtime_config,
        }
    }

    /// Permanently deletes the isolated file for `report_id` and records `purged_at` / `purged_by`.
    pub async fn execute(&self, report_id: i64) -> Result<PurgeIsolatedFileResult, DomainError> {
        let report = self
            .quarantine_repo
            .find_report_by_id(report_id)
            .await?
            .ok_or(DomainError::ReportNotFound(report_id))?;

        if matches!(report.verdict, SecurityVerdict::Clean) {
            return Err(DomainError::Conflict(format!(
                "Cannot purge file for report {report_id} with Clean verdict"
            )));
        }

        if let Some(existing_purged_at) = report.purged_at {
            return Ok(PurgeIsolatedFileResult {
                report_id,
                file_name: report.artifact.sanitized_name,
                purged_at: existing_purged_at,
                newly_purged: false,
            });
        }

        let quarantine_dir = {
            let guard = self.runtime_config.read().await;
            guard.quarantine_dir.clone()
        };

        let isolated_file_name = match report.destination_path.as_deref() {
            Some(dest_path) => {
                extract_isolated_filename_from_destination(&quarantine_dir, dest_path)?
            }
            None => report.artifact.sanitized_name.clone(),
        };

        self.file_purger
            .purge_isolated_file(&quarantine_dir, &isolated_file_name)
            .await?;

        let purged_at = Utc::now().to_rfc3339();
        self.quarantine_repo
            .mark_report_purged(report_id, &purged_at, PURGE_ACTOR_ADMIN_API)
            .await?;

        tracing::info!(
            report_id,
            file_name = %report.artifact.sanitized_name,
            purged_at = %purged_at,
            purged_by = PURGE_ACTOR_ADMIN_API,
            "Permanently purged isolated file"
        );

        Ok(PurgeIsolatedFileResult {
            report_id,
            file_name: report.artifact.sanitized_name,
            purged_at,
            newly_purged: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use async_trait::async_trait;
    use chrono::Utc;

    use crate::domain::entities::{FileArtifact, InspectionReport, RuntimeConfig, SecurityVerdict};

    use super::*;

    struct MockRepo {
        reports: Mutex<Vec<InspectionReport>>,
        marked: Mutex<Vec<(i64, String, String)>>,
    }

    impl MockRepo {
        fn new(reports: Vec<InspectionReport>) -> Self {
            Self {
                reports: Mutex::new(reports),
                marked: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl QuarantineRepo for MockRepo {
        async fn save_report(&self, _report: &InspectionReport) -> Result<i64, DomainError> {
            Ok(1)
        }

        async fn list_recent_reports(
            &self,
            _limit: u32,
        ) -> Result<Vec<InspectionReport>, DomainError> {
            Ok(self.reports.lock().expect("lock").clone())
        }

        async fn find_report_by_id(
            &self,
            id: i64,
        ) -> Result<Option<InspectionReport>, DomainError> {
            let guard = self.reports.lock().expect("lock");
            Ok(guard.iter().find(|r| r.id == Some(id)).cloned())
        }

        async fn mark_report_purged(
            &self,
            id: i64,
            purged_at: &str,
            purged_by: &str,
        ) -> Result<(), DomainError> {
            let mut guard = self.reports.lock().expect("lock");
            if let Some(report) = guard.iter_mut().find(|r| r.id == Some(id)) {
                report.purged_at = Some(purged_at.to_string());
            }
            self.marked.lock().expect("lock").push((
                id,
                purged_at.to_string(),
                purged_by.to_string(),
            ));
            Ok(())
        }
    }

    struct MockPurger {
        calls: Mutex<Vec<(PathBuf, String)>>,
        fail_with: Mutex<Option<String>>,
    }

    impl MockPurger {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                fail_with: Mutex::new(None),
            }
        }
    }

    #[async_trait]
    impl IsolatedFilePurger for MockPurger {
        async fn purge_isolated_file(
            &self,
            quarantine_dir: &Path,
            sanitized_name: &str,
        ) -> Result<(), DomainError> {
            if let Some(msg) = self.fail_with.lock().expect("lock").clone() {
                return Err(DomainError::PathTraversalAttempt(msg));
            }
            self.calls
                .lock()
                .expect("lock")
                .push((quarantine_dir.to_path_buf(), sanitized_name.to_string()));
            Ok(())
        }
    }

    fn sample_config() -> Arc<RwLock<RuntimeConfig>> {
        Arc::new(RwLock::new(RuntimeConfig {
            quarantine_dir: PathBuf::from("/var/sentinel/quarantine"),
            approved_dir: PathBuf::from("/var/sentinel/approved"),
            clamd_socket_path: PathBuf::from("/var/run/clamav/clamd.ctl"),
            suricata_eve_path: PathBuf::from("/var/log/suricata/eve.json"),
            updated_at: Utc::now(),
        }))
    }

    fn sample_report(
        id: i64,
        name: &str,
        verdict: SecurityVerdict,
        purged_at: Option<String>,
    ) -> InspectionReport {
        InspectionReport {
            id: Some(id),
            artifact: FileArtifact {
                path: PathBuf::from(format!("/var/sentinel/quarantine/{name}")),
                sanitized_name: name.to_string(),
                extension: Some("exe".to_string()),
                size_bytes: 1024,
                sha256_hash: "a".repeat(64),
                detected_mime: Some("application/x-dosexec".to_string()),
            },
            verdict,
            destination_path: Some(PathBuf::from(format!(
                "/var/sentinel/quarantine/.isolated/{name}"
            ))),
            inspected_at: Utc::now(),
            purged_at,
        }
    }

    #[tokio::test]
    async fn execute_returns_not_found_when_report_missing() {
        let repo = Arc::new(MockRepo::new(vec![]));
        let purger = Arc::new(MockPurger::new());
        let uc = PurgeIsolatedFileUseCase::new(repo, purger, sample_config());

        let err = uc.execute(999).await.expect_err("must fail with not found");
        assert!(matches!(err, DomainError::ReportNotFound(999)));
    }

    #[tokio::test]
    async fn execute_rejects_clean_verdict_with_conflict() {
        let repo = Arc::new(MockRepo::new(vec![sample_report(
            1,
            "invoice.pdf",
            SecurityVerdict::Clean,
            None,
        )]));
        let purger = Arc::new(MockPurger::new());
        let uc = PurgeIsolatedFileUseCase::new(repo, purger.clone(), sample_config());

        let err = uc
            .execute(1)
            .await
            .expect_err("clean file must be rejected");
        assert!(matches!(err, DomainError::Conflict(_)));
        assert!(purger.calls.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn execute_is_idempotent_when_already_purged() {
        let repo = Arc::new(MockRepo::new(vec![sample_report(
            2,
            "trojan.exe",
            SecurityVerdict::MaliciousSignature {
                threat_name: "Eicar-Signature".to_string(),
            },
            Some("2026-11-18T12:00:00+00:00".to_string()),
        )]));
        let purger = Arc::new(MockPurger::new());
        let uc = PurgeIsolatedFileUseCase::new(repo.clone(), purger.clone(), sample_config());

        let res = uc.execute(2).await.expect("idempotent success");
        assert_eq!(res.report_id, 2);
        assert_eq!(res.purged_at, "2026-11-18T12:00:00+00:00");
        assert!(!res.newly_purged);
        assert!(purger.calls.lock().expect("lock").is_empty());
        assert!(repo.marked.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn execute_purges_rejected_file_and_marks_report() {
        let repo = Arc::new(MockRepo::new(vec![sample_report(
            3,
            "spoof.pdf",
            SecurityVerdict::MaliciousSpoofing {
                expected_ext: "pdf".to_string(),
                actual_mime: "application/x-executable".to_string(),
            },
            None,
        )]));
        let purger = Arc::new(MockPurger::new());
        let uc = PurgeIsolatedFileUseCase::new(repo.clone(), purger.clone(), sample_config());

        let res = uc.execute(3).await.expect("purge succeeds");
        assert_eq!(res.report_id, 3);
        assert_eq!(res.file_name, "spoof.pdf");
        assert!(res.newly_purged);
        assert!(!res.purged_at.is_empty());

        let calls = purger.calls.lock().expect("lock");
        assert_eq!(
            *calls,
            vec![(
                PathBuf::from("/var/sentinel/quarantine"),
                "spoof.pdf".to_string()
            )]
        );

        let marked = repo.marked.lock().expect("lock");
        assert_eq!(marked.len(), 1);
        assert_eq!(marked[0].0, 3);
        assert_eq!(marked[0].2, "admin_api");
    }

    #[tokio::test]
    async fn execute_purges_nested_isolated_report_using_flat_destination_filename() {
        let mut nested_report = sample_report(
            10,
            "curso_rust/crack.pdf",
            SecurityVerdict::MaliciousSpoofing {
                expected_ext: "pdf".to_string(),
                actual_mime: "application/x-executable".to_string(),
            },
            None,
        );
        nested_report.destination_path = Some(PathBuf::from(
            "/var/sentinel/quarantine/.isolated/curso_rust__crack.pdf",
        ));

        let repo = Arc::new(MockRepo::new(vec![nested_report]));
        let purger = Arc::new(MockPurger::new());
        let uc = PurgeIsolatedFileUseCase::new(repo.clone(), purger.clone(), sample_config());

        let res = uc.execute(10).await.expect("nested purge succeeds");
        assert_eq!(res.report_id, 10);
        assert_eq!(res.file_name, "curso_rust/crack.pdf");
        assert!(res.newly_purged);

        let calls = purger.calls.lock().expect("lock");
        assert_eq!(
            *calls,
            vec![(
                PathBuf::from("/var/sentinel/quarantine"),
                "curso_rust__crack.pdf".to_string()
            )]
        );
    }

    #[tokio::test]
    async fn execute_rejects_tampered_destination_path_outside_isolated_dir() {
        let mut tampered_report = sample_report(
            11,
            "curso_rust/crack.pdf",
            SecurityVerdict::MaliciousSignature {
                threat_name: "Test.Trojan".to_string(),
            },
            None,
        );
        tampered_report.destination_path = Some(PathBuf::from("/var/sentinel/approved/secret.pdf"));

        let repo = Arc::new(MockRepo::new(vec![tampered_report]));
        let purger = Arc::new(MockPurger::new());
        let uc = PurgeIsolatedFileUseCase::new(repo.clone(), purger.clone(), sample_config());

        let err = uc
            .execute(11)
            .await
            .expect_err("tampered destination_path outside .isolated must fail");
        assert!(matches!(err, DomainError::PathTraversalAttempt(_)));
        assert!(purger.calls.lock().expect("lock").is_empty());
        assert!(repo.marked.lock().expect("lock").is_empty());
    }
}
