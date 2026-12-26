use crate::config::AppConfig;
use crate::env_detect::EnvironmentInfo;
use crate::history::HistoryStore;
use crate::paths::SystemPaths;
use crate::privilege::PrivilegeRunner;
use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

const QVAULT_MAGIC: &[u8] = b"OMACLEANER_QVAULT_V1\0";
const QVAULT_XOR_KEY: u8 = 0x5A;
const MAX_HASH_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_HEURISTIC_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl ThreatSeverity {
    pub fn label(&self) -> &'static str {
        match self {
            ThreatSeverity::Critical => "Critical",
            ThreatSeverity::High => "High",
            ThreatSeverity::Medium => "Medium",
            ThreatSeverity::Low => "Low",
        }
    }

    pub fn score_penalty(&self) -> u8 {
        match self {
            ThreatSeverity::Critical => 35,
            ThreatSeverity::High => 22,
            ThreatSeverity::Medium => 12,
            ThreatSeverity::Low => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    KnownMalwareSignature,
    HeuristicReverseShell,
    HeuristicCryptoMiner,
    HeuristicObfuscatedDropper,
    HeuristicSuspiciousAutostart,
    HeuristicHiddenTempElf,
    HeuristicCredentialStealer,
    HeuristicElfMasqueradeOrPacker,
    RootkitOrIntegrityAnomaly,
    SuspiciousNetworkSocket,
    SuspiciousProcess,
    InsecurePermission,
    IntegrityBaselineDrift,
    ClamAvDetection,
}

impl ThreatCategory {
    pub fn label(&self) -> &'static str {
        match self {
            ThreatCategory::KnownMalwareSignature => "Known Malware Signature",
            ThreatCategory::HeuristicReverseShell => "Reverse Shell Payload",
            ThreatCategory::HeuristicCryptoMiner => "Unauthorized Crypto-Miner",
            ThreatCategory::HeuristicObfuscatedDropper => "Obfuscated Dropper Script",
            ThreatCategory::HeuristicSuspiciousAutostart => "Suspicious Persistence / Hook",
            ThreatCategory::HeuristicHiddenTempElf => "Suspicious Temp / Hidden Binary",
            ThreatCategory::HeuristicCredentialStealer => "Credential Harvester / Stealer",
            ThreatCategory::HeuristicElfMasqueradeOrPacker => "Packed or Masqueraded ELF Binary",
            ThreatCategory::RootkitOrIntegrityAnomaly => "Rootkit / System Integrity Anomaly",
            ThreatCategory::SuspiciousNetworkSocket => "Suspicious C2 / Miner Network Socket",
            ThreatCategory::SuspiciousProcess => "Suspicious Running Process",
            ThreatCategory::InsecurePermission => "Security Hardening Issue",
            ThreatCategory::IntegrityBaselineDrift => "File Integrity Baseline Drift",
            ThreatCategory::ClamAvDetection => "ClamAV Signature Match",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendedAction {
    QuarantineFile,
    FixPermissions { target_mode: u32 },
    InspectProcess { pid: u32 },
    ReviewConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFinding {
    pub id: String,
    pub title: String,
    pub signature_name: String,
    pub category: ThreatCategory,
    pub severity: ThreatSeverity,
    pub path: Option<PathBuf>,
    pub sha256: Option<String>,
    pub size_bytes: u64,
    pub description: String,
    pub recommended_action: RecommendedAction,
    pub can_quarantine: bool,
    pub can_fix_permission: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvScanScope {
    QuickScan,
    FullHomeScan,
    CustomPath(PathBuf),
}

impl AvScanScope {
    pub fn label(&self) -> String {
        match self {
            AvScanScope::QuickScan => "Quick Security Scan".to_string(),
            AvScanScope::FullHomeScan => "Full Home & Temp Scan".to_string(),
            AvScanScope::CustomPath(p) => format!("Custom Scan ({})", p.display()),
        }
    }
}

#[derive(Debug, Clone)]
pub enum AvScanProgress {
    Started { total_areas: usize },
    ScanningArea {
        index: usize,
        total: usize,
        area: String,
    },
    Completed(AvScanReport),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvScanReport {
    pub scanned_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub scope_label: String,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub processes_scanned: usize,
    pub network_sockets_scanned: usize,
    pub security_score: u8,
    pub status_headline: String,
    pub clamav_used: bool,
    pub active_engines: Vec<String>,
    pub findings: Vec<ThreatFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub quarantined_at: DateTime<Utc>,
    pub original_path: PathBuf,
    pub vault_file_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub signature_name: String,
    pub severity: ThreatSeverity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomSignature {
    pub sha256: String,
    pub name: String,
    pub severity: ThreatSeverity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineFileRecord {
    pub path: PathBuf,
    pub present: bool,
    pub sha256: Option<String>,
    pub size_bytes: u64,
    pub mode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityBaseline {
    pub created_at: DateTime<Utc>,
    pub files: Vec<BaselineFileRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineDriftItem {
    pub path: PathBuf,
    pub change_kind: String, // "modified", "created", "deleted", "permissions_changed"
    pub detail: String,
    pub is_critical_surface: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineVerificationReport {
    pub baseline_created_at: DateTime<Utc>,
    pub checked_files: usize,
    pub intact: bool,
    pub drifts: Vec<BaselineDriftItem>,
}

pub struct AntivirusEngine {
    pub paths: SystemPaths,
    pub env: EnvironmentInfo,
    pub history: HistoryStore,
}

impl AntivirusEngine {
    pub fn new(paths: SystemPaths) -> Self {
        let env = EnvironmentInfo::detect(&paths);
        let history = HistoryStore::new(paths.clone());
        Self {
            paths,
            env,
            history,
        }
    }

    /// Scans filesystem locations, active `/proc` processes, Omarchy persistence hooks,
    /// and permission hygiene — combining the pure-Rust engine with optional ClamAV (`clamscan`).
    pub fn scan<F>(&self, scope: AvScanScope, config: &AppConfig, mut on_progress: F) -> AvScanReport
    where
        F: FnMut(AvScanProgress),
    {
        let start = Instant::now();
        let sig_db = self.load_signature_database();
        let targets = self.resolve_scan_targets(&scope);

        // Total steps: file targets + process scan + network socket scan + integrity audit + persistence audit + optional clamav
        let use_clamav =
            !self.paths.is_sandboxed && self.env.has_clamscan && config.av_use_clamav_when_available;
        let total_areas = targets.len() + 4 + usize::from(use_clamav);

        on_progress(AvScanProgress::Started { total_areas });

        let mut findings: Vec<ThreatFinding> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut files_scanned = 0usize;
        let mut bytes_scanned = 0u64;

        let quarantine_canon = fs::canonicalize(self.paths.quarantine_dir()).ok();

        for (idx, target) in targets.iter().enumerate() {
            on_progress(AvScanProgress::ScanningArea {
                index: idx + 1,
                total: total_areas,
                area: format!("Scanning {}", target.display()),
            });

            if !target.exists() {
                continue;
            }

            let is_persistence_area = is_persistence_path(target, &self.paths);

            if target.is_file() {
                self.inspect_file(
                    target,
                    is_persistence_area,
                    &sig_db,
                    config,
                    &quarantine_canon,
                    &mut files_scanned,
                    &mut bytes_scanned,
                    &mut findings,
                    &mut seen_keys,
                );
            } else {
                let max_depth = match scope {
                    AvScanScope::QuickScan => 4,
                    AvScanScope::FullHomeScan | AvScanScope::CustomPath(_) => 7,
                };
                let max_entries = match scope {
                    AvScanScope::QuickScan => 12_000,
                    AvScanScope::FullHomeScan | AvScanScope::CustomPath(_) => 45_000,
                };

                let mut visited = 0usize;
                for entry in WalkDir::new(target)
                    .follow_links(false)
                    .max_depth(max_depth)
                    .into_iter()
                    .filter_entry(|e| !should_skip_dir(e.path(), &self.paths, &quarantine_canon))
                    .flatten()
                {
                    visited += 1;
                    if visited > max_entries {
                        break;
                    }
                    let p = entry.path();
                    let Ok(meta) = fs::symlink_metadata(p) else {
                        continue;
                    };
                    if !meta.file_type().is_file() {
                        continue;
                    }
                    self.inspect_file(
                        p,
                        is_persistence_area || is_persistence_path(p, &self.paths),
                        &sig_db,
                        config,
                        &quarantine_canon,
                        &mut files_scanned,
                        &mut bytes_scanned,
                        &mut findings,
                        &mut seen_keys,
                    );
                }
            }
        }

        // Process & Memory Threat Scan
        let proc_step = targets.len() + 1;
        on_progress(AvScanProgress::ScanningArea {
            index: proc_step,
            total: total_areas,
            area: "Inspecting active processes (/proc)".to_string(),
        });
        let (processes_scanned, proc_findings) = self.scan_active_processes();
        for f in proc_findings {
            let key = format!("{}:{}", f.signature_name, f.title);
            if seen_keys.insert(key) {
                findings.push(f);
            }
        }

        // Live network socket guard (/proc/net/tcp, /proc/net/tcp6)
        on_progress(AvScanProgress::ScanningArea {
            index: targets.len() + 2,
            total: total_areas,
            area: "Inspecting network sockets for C2 / miner beacons (/proc/net/tcp)".to_string(),
        });
        let (network_sockets_scanned, net_findings) = self.scan_network_sockets();
        for f in net_findings {
            let key = format!("{}:{}", f.signature_name, f.title);
            if seen_keys.insert(key) {
                findings.push(f);
            }
        }

        // Rootkit, SUID, Permissions & File Integrity Baseline Audit
        let perm_step = targets.len() + 3;
        on_progress(AvScanProgress::ScanningArea {
            index: perm_step,
            total: total_areas,
            area: "Auditing rootkit preloads, SUID anomalies, SSH/GPG permissions & integrity baseline"
                .to_string(),
        });
        for f in self.audit_permissions() {
            let key = format!(
                "{}:{}",
                f.signature_name,
                f.path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            );
            if seen_keys.insert(key) {
                findings.push(f);
            }
        }
        for f in self.audit_integrity_baseline_findings() {
            let key = format!(
                "{}:{}",
                f.signature_name,
                f.path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            );
            if seen_keys.insert(key) {
                findings.push(f);
            }
        }

        // Persistence, Cron, environment.d, SSH authorized_keys, Git-Hook & Desktop Launcher Audit
        let persist_step = targets.len() + 4;
        on_progress(AvScanProgress::ScanningArea {
            index: persist_step,
            total: total_areas,
            area: "Auditing cron, environment.d, SSH forced-commands, git hooks & desktop launchers"
                .to_string(),
        });
        for f in self.audit_persistence_surfaces(config) {
            let key = format!(
                "{}:{}",
                f.signature_name,
                f.path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| f.title.clone())
            );
            if seen_keys.insert(key) {
                findings.push(f);
            }
        }

        // Optional ClamAV Deep Engine Bridge
        let mut clamav_used = false;
        if use_clamav {
            on_progress(AvScanProgress::ScanningArea {
                index: total_areas,
                total: total_areas,
                area: "Running ClamAV signature engine (clamscan)".to_string(),
            });
            if let Some(clam_findings) = self.run_clamscan_on_targets(&targets, config) {
                clamav_used = true;
                for f in clam_findings {
                    let path_key = f
                        .path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| f.title.clone());
                    // Avoid duplicate reporting if native engine already flagged this exact path
                    let already_flagged = findings
                        .iter()
                        .any(|existing| existing.path.as_ref() == f.path.as_ref() && f.path.is_some());
                    if !already_flagged && seen_keys.insert(format!("clamav:{path_key}")) {
                        findings.push(f);
                    }
                }
            }
        }

        findings.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| a.title.cmp(&b.title))
        });

        let total_penalty: u16 = findings
            .iter()
            .map(|f| f.severity.score_penalty() as u16)
            .sum();
        let security_score = 100u8.saturating_sub(total_penalty.min(100) as u8);

        let malware_count = findings
            .iter()
            .filter(|f| !matches!(f.category, ThreatCategory::InsecurePermission))
            .count();
        let hardening_count = findings
            .iter()
            .filter(|f| matches!(f.category, ThreatCategory::InsecurePermission))
            .count();

        let status_headline = if findings.is_empty() {
            "Protected — No malware, suspicious scripts, or permission risks found".to_string()
        } else if malware_count > 0 {
            format!(
                "Action Recommended — {malware_count} threat(s) and {hardening_count} hardening issue(s) detected"
            )
        } else {
            format!("Hardening Notice — {hardening_count} permission issue(s) detected")
        };

        let mut active_engines: Vec<String> = ACTIVE_ENGINE_NAMES.iter().map(|s| s.to_string()).collect();
        if clamav_used {
            active_engines.push("ClamAV Signature Engine".to_string());
        }

        let report = AvScanReport {
            scanned_at: Utc::now(),
            duration_ms: start.elapsed().as_millis() as u64,
            scope_label: scope.label(),
            files_scanned,
            bytes_scanned,
            processes_scanned,
            network_sockets_scanned,
            security_score,
            status_headline,
            clamav_used,
            active_engines,
            findings,
        };

        let _ = self.history.append_audit_log(&format!(
            "[{}] AV-SCAN ({}) files={} procs={} sockets={} score={}/100 findings={} duration={}ms",
            report.scanned_at.to_rfc3339(),
            report.scope_label,
            report.files_scanned,
            report.processes_scanned,
            report.network_sockets_scanned,
            report.security_score,
            report.findings.len(),
            report.duration_ms
        ));

        on_progress(AvScanProgress::Completed(report.clone()));
        report
    }

    /// Isolates a detected threat file inside `~/.local/share/omacleaner/quarantine/`
    /// using XOR armoring (`OMACLEANER_QVAULT_V1`) and non-executable `0400` permissions,
    /// then removes the original file safely. Never touches OS system directories.
    pub fn quarantine_finding(&self, finding: &ThreatFinding) -> Result<QuarantineRecord> {
        if !finding.can_quarantine {
            bail!("Finding '{}' is not a file-based threat eligible for quarantine", finding.title);
        }
        let target = finding
            .path
            .as_ref()
            .ok_or_else(|| anyhow!("Finding has no file path to quarantine"))?;

        self.validate_quarantine_target(target)?;

        let meta = fs::symlink_metadata(target)?;
        if !meta.file_type().is_file() {
            bail!("Refusing to quarantine non-regular file or symlink: {}", target.display());
        }

        let raw_bytes = fs::read(target)?;
        let sha256 = compute_sha256_hex(&raw_bytes);
        let size_bytes = raw_bytes.len() as u64;

        let qdir = self.paths.quarantine_dir();
        fs::create_dir_all(&qdir)?;
        let _ = fs::set_permissions(&qdir, fs::Permissions::from_mode(0o700));

        let id = format!(
            "q-{}-{}",
            Utc::now().timestamp_millis(),
            &sha256[..8.min(sha256.len())]
        );
        let vault_file_name = format!("{id}.qvault");
        let vault_path = qdir.join(&vault_file_name);

        let mut armored = Vec::with_capacity(QVAULT_MAGIC.len() + raw_bytes.len());
        armored.extend_from_slice(QVAULT_MAGIC);
        for b in &raw_bytes {
            armored.push(b ^ QVAULT_XOR_KEY);
        }
        fs::write(&vault_path, armored)?;
        let _ = fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o400));

        fs::remove_file(target)?;

        let record = QuarantineRecord {
            id,
            quarantined_at: Utc::now(),
            original_path: target.to_path_buf(),
            vault_file_name,
            sha256,
            size_bytes,
            signature_name: finding.signature_name.clone(),
            severity: finding.severity,
        };

        let mut records = self.list_quarantine();
        records.insert(0, record.clone());
        self.save_quarantine_index(&records)?;

        let _ = self.history.append_audit_log(&format!(
            "[{}] AV-QUARANTINE id={} sig={} original={}",
            Utc::now().to_rfc3339(),
            record.id,
            record.signature_name,
            record.original_path.display()
        ));

        Ok(record)
    }

    pub fn list_quarantine(&self) -> Vec<QuarantineRecord> {
        let index_path = self.paths.quarantine_dir().join("quarantine_index.json");
        let Ok(raw) = fs::read_to_string(index_path) else {
            return Vec::new();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    /// Restores a quarantined file back to its original path with safe `0600` non-executable permissions.
    pub fn restore_quarantined(&self, id: &str) -> Result<PathBuf> {
        let mut records = self.list_quarantine();
        let pos = records
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| anyhow!("Quarantine entry '{}' not found", id))?;
        let record = records.remove(pos);

        self.validate_quarantine_target(&record.original_path)?;

        let vault_path = self.paths.quarantine_dir().join(&record.vault_file_name);
        let armored = fs::read(&vault_path)?;
        if !armored.starts_with(QVAULT_MAGIC) {
            bail!("Invalid quarantine vault header for {}", record.id);
        }
        let decoded: Vec<u8> = armored[QVAULT_MAGIC.len()..]
            .iter()
            .map(|b| b ^ QVAULT_XOR_KEY)
            .collect();

        if let Some(parent) = record.original_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&record.original_path, &decoded)?;
        let _ = fs::set_permissions(&record.original_path, fs::Permissions::from_mode(0o600));
        let _ = fs::remove_file(&vault_path);

        self.save_quarantine_index(&records)?;

        let _ = self.history.append_audit_log(&format!(
            "[{}] AV-RESTORE id={} restored_to={}",
            Utc::now().to_rfc3339(),
            record.id,
            record.original_path.display()
        ));

        Ok(record.original_path)
    }

    /// Permanently deletes an isolated file from the Quarantine Vault.
    pub fn delete_quarantined(&self, id: &str) -> Result<u64> {
        let mut records = self.list_quarantine();
        let pos = records
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| anyhow!("Quarantine entry '{}' not found", id))?;
        let record = records.remove(pos);

        let vault_path = self.paths.quarantine_dir().join(&record.vault_file_name);
        if vault_path.exists() {
            let _ = fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o600));
            fs::remove_file(&vault_path)?;
        }
        self.save_quarantine_index(&records)?;

        let _ = self.history.append_audit_log(&format!(
            "[{}] AV-DELETE-QUARANTINE id={} sig={} bytes={}",
            Utc::now().to_rfc3339(),
            record.id,
            record.signature_name,
            record.size_bytes
        ));

        Ok(record.size_bytes)
    }

    /// Safely repairs insecure file/directory permissions strictly within the user's home directory.
    pub fn fix_permission(&self, path: &Path, target_mode: u32) -> Result<String> {
        if !path.starts_with(&self.paths.home) {
            bail!(
                "Refusing to modify permissions outside home directory: {}",
                path.display()
            );
        }
        let meta = fs::symlink_metadata(path)?;
        let new_mode = if target_mode == 0 {
            // Strip world-writable bit safely
            meta.permissions().mode() & !0o002
        } else {
            target_mode
        };
        fs::set_permissions(path, fs::Permissions::from_mode(new_mode))?;

        let msg = format!(
            "Updated permissions on {} to {:04o}",
            path.display(),
            new_mode & 0o7777
        );
        let _ = self.history.append_audit_log(&format!(
            "[{}] AV-FIX-PERM {}",
            Utc::now().to_rfc3339(),
            msg
        ));
        Ok(msg)
    }

    /// Updates ClamAV virus definitions via `freshclam` when installed, or reports native signature DB status.
    pub fn update_definitions(&self) -> Result<String> {
        let custom_count = self.load_custom_signatures().len();
        if !self.paths.is_sandboxed && self.env.has_freshclam {
            let out = PrivilegeRunner::run_privileged("freshclam", &[], &[])?;
            if out.exit_code != 0 {
                bail!("freshclam failed (code {}): {}", out.exit_code, out.stderr.trim());
            }
            return Ok(format!(
                "Updated ClamAV database via freshclam (+ {} built-in / {} custom native signatures)",
                builtin_signatures().len(),
                custom_count
            ));
        }

        Ok(format!(
            "Native Rust signature database active ({} built-in + {} custom SHA-256 definitions + 5 Linux/Omarchy heuristic engines)",
            builtin_signatures().len(),
            custom_count
        ))
    }

    fn save_quarantine_index(&self, records: &[QuarantineRecord]) -> Result<()> {
        let qdir = self.paths.quarantine_dir();
        fs::create_dir_all(&qdir)?;
        let _ = fs::set_permissions(&qdir, fs::Permissions::from_mode(0o700));
        let index_path = qdir.join("quarantine_index.json");
        let json = serde_json::to_string_pretty(records)?;
        fs::write(&index_path, json)?;
        let _ = fs::set_permissions(&index_path, fs::Permissions::from_mode(0o600));
        Ok(())
    }

    fn validate_quarantine_target(&self, target: &Path) -> Result<()> {
        if !target.is_absolute() {
            bail!("Refusing non-absolute quarantine target: {}", target.display());
        }
        let forbidden_system = [
            self.paths.root.join("usr"),
            self.paths.root.join("bin"),
            self.paths.root.join("sbin"),
            self.paths.root.join("lib"),
            self.paths.root.join("lib64"),
            self.paths.root.join("etc"),
            self.paths.root.join("boot"),
            self.paths.root.join(".snapshots"),
            self.paths.quarantine_dir(),
        ];
        for f in &forbidden_system {
            if target == f || target.starts_with(f) {
                bail!(
                    "Security boundary: refusing to quarantine protected OS or vault path {}",
                    target.display()
                );
            }
        }
        if let Some(parent) = target.parent() {
            if let Ok(canon_parent) = fs::canonicalize(parent) {
                for f in &forbidden_system {
                    if let Ok(canon_f) = fs::canonicalize(f) {
                        if canon_parent == canon_f || canon_parent.starts_with(&canon_f) {
                            bail!(
                                "Security boundary: canonical parent {} is protected",
                                canon_parent.display()
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn resolve_scan_targets(&self, scope: &AvScanScope) -> Vec<PathBuf> {
        match scope {
            AvScanScope::CustomPath(p) => vec![p.clone()],
            AvScanScope::QuickScan => {
                let mut list = vec![
                    self.paths.home.join("Downloads"),
                    self.paths.home.join("Desktop"),
                    self.paths.home.join(".local/bin"),
                    self.paths.hypr_config_dir(),
                    self.paths.config_dir.join("omarchy/hooks"),
                    self.paths.user_autostart_dir(),
                    self.paths.systemd_user_dir(),
                    self.paths.home.join(".bashrc"),
                    self.paths.home.join(".zshrc"),
                    self.paths.home.join(".profile"),
                    self.paths.tmp_dir.clone(),
                    self.paths.var_tmp_dir.clone(),
                ];
                if !self.paths.is_sandboxed {
                    list.push(PathBuf::from("/dev/shm"));
                } else {
                    let shm = self.paths.root.join("dev/shm");
                    if shm.exists() {
                        list.push(shm);
                    }
                }
                list
            }
            AvScanScope::FullHomeScan => {
                let mut list = vec![
                    self.paths.home.clone(),
                    self.paths.tmp_dir.clone(),
                    self.paths.var_tmp_dir.clone(),
                ];
                if !self.paths.is_sandboxed {
                    list.push(PathBuf::from("/dev/shm"));
                } else {
                    let shm = self.paths.root.join("dev/shm");
                    if shm.exists() {
                        list.push(shm);
                    }
                }
                list
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_file(
        &self,
        path: &Path,
        is_persistence_area: bool,
        sig_db: &HashMap<String, (String, ThreatSeverity)>,
        config: &AppConfig,
        quarantine_canon: &Option<PathBuf>,
        files_scanned: &mut usize,
        bytes_scanned: &mut u64,
        findings: &mut Vec<ThreatFinding>,
        seen_keys: &mut HashSet<String>,
    ) {
        if let Some(qc) = quarantine_canon {
            if let Ok(cp) = fs::canonicalize(path) {
                if cp.starts_with(qc) {
                    return;
                }
            }
        }
        if path.starts_with(self.paths.quarantine_dir()) {
            return;
        }

        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        let size_bytes = meta.len();
        *files_scanned += 1;
        *bytes_scanned = bytes_scanned.saturating_add(size_bytes.min(MAX_HASH_FILE_BYTES));

        if size_bytes == 0 {
            return;
        }

        // 1. Pure-Rust SHA-256 hash signature inspection
        let mut computed_hash: Option<String> = None;
        if size_bytes <= MAX_HASH_FILE_BYTES {
            if let Some(hash) = compute_file_sha256(path) {
                if config.trusted_sha256_hashes.contains(&hash) {
                    return;
                }
                if let Some((sig_name, sev)) = sig_db.get(&hash) {
                    let key = format!("{sig_name}:{}", path.display());
                    if seen_keys.insert(key) {
                        findings.push(ThreatFinding {
                            id: format!("sig-{}", &hash[..12]),
                            title: format!("Malware Signature Detected: {sig_name}"),
                            signature_name: sig_name.clone(),
                            category: ThreatCategory::KnownMalwareSignature,
                            severity: *sev,
                            path: Some(path.to_path_buf()),
                            sha256: Some(hash.clone()),
                            size_bytes,
                            description: format!(
                                "File matches known malware SHA-256 signature '{sig_name}'."
                            ),
                            recommended_action: RecommendedAction::QuarantineFile,
                            can_quarantine: true,
                            can_fix_permission: false,
                        });
                    }
                    return;
                }
                computed_hash = Some(hash);
            }
        }

        // 2. ELF deep inspection: extension masquerade, UPX/high-entropy packers, hidden temp binaries
        if size_bytes >= 64 {
            if let Some(elf) = inspect_elf_anomalies(path, size_bytes, &self.paths) {
                let hash = computed_hash.clone().or_else(|| compute_file_sha256(path));
                if let Some(ref h) = hash {
                    if config.trusted_sha256_hashes.contains(h) {
                        return;
                    }
                }
                let key = format!("{}:{}", elf.signature, path.display());
                if seen_keys.insert(key) {
                    findings.push(ThreatFinding {
                        id: format!(
                            "elf-{}",
                            &hash.as_deref().unwrap_or("00000000")[..8]
                        ),
                        title: elf.title,
                        signature_name: elf.signature.to_string(),
                        category: elf.category,
                        severity: elf.severity,
                        path: Some(path.to_path_buf()),
                        sha256: hash,
                        size_bytes,
                        description: elf.description,
                        recommended_action: RecommendedAction::QuarantineFile,
                        can_quarantine: true,
                        can_fix_permission: false,
                    });
                }
                return;
            }
        }

        // 3. Heuristic Payload Analysis on scripts, dotfiles, Omarchy configs, and executables
        if size_bytes <= MAX_HEURISTIC_FILE_BYTES && should_run_text_heuristics(path, &meta, is_persistence_area) {
            let Ok(raw_bytes) = fs::read(path) else {
                return;
            };
            // Skip binary payloads with null bytes in first 512 bytes
            if raw_bytes.iter().take(512).any(|&b| b == 0) {
                return;
            }
            let text = String::from_utf8_lossy(&raw_bytes);
            if let Some((sig_name, cat, sev, desc)) = analyze_script_heuristics(&text, is_persistence_area) {
                let hash = computed_hash.or_else(|| Some(compute_sha256_hex(&raw_bytes)));
                if let Some(ref h) = hash {
                    if config.trusted_sha256_hashes.contains(h) {
                        return;
                    }
                }
                let key = format!("{sig_name}:{}", path.display());
                if seen_keys.insert(key) {
                    findings.push(ThreatFinding {
                        id: format!(
                            "heur-{}",
                            &hash.as_deref().unwrap_or("00000000")[..10]
                        ),
                        title: format!("{} ({})", cat.label(), sig_name),
                        signature_name: sig_name.to_string(),
                        category: cat,
                        severity: sev,
                        path: Some(path.to_path_buf()),
                        sha256: hash,
                        size_bytes,
                        description: desc,
                        recommended_action: RecommendedAction::QuarantineFile,
                        can_quarantine: !is_user_shell_rc(path),
                        can_fix_permission: false,
                    });
                }
            }
        }
    }

    fn scan_active_processes(&self) -> (usize, Vec<ThreatFinding>) {
        let proc_root = if self.paths.is_sandboxed {
            self.paths.root.join("proc")
        } else {
            PathBuf::from("/proc")
        };

        let Ok(rd) = fs::read_dir(&proc_root) else {
            return (0, Vec::new());
        };

        let mut scanned = 0usize;
        let mut findings = Vec::new();

        for entry in rd.flatten() {
            let fname = entry.file_name();
            let Some(pid_str) = fname.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            scanned += 1;

            let proc_dir = entry.path();
            let mk_proc_finding = |id: String,
                                   title: String,
                                   sig: &str,
                                   sev: ThreatSeverity,
                                   desc: String| ThreatFinding {
                id,
                title,
                signature_name: sig.to_string(),
                category: ThreatCategory::SuspiciousProcess,
                severity: sev,
                path: None,
                sha256: None,
                size_bytes: 0,
                description: desc,
                recommended_action: RecommendedAction::InspectProcess { pid },
                can_quarantine: false,
                can_fix_permission: false,
            };

            // Fileless execution (memfd_create) and deleted temp binaries
            if let Ok(exe_target) = fs::read_link(proc_dir.join("exe")) {
                let exe_str = exe_target.to_string_lossy().to_string();
                let is_container_runtime = exe_str.contains("runc") || exe_str.contains("crun");
                if exe_str.contains("memfd:") && !is_container_runtime {
                    findings.push(mk_proc_finding(
                        format!("proc-memfd-{pid}"),
                        format!("Fileless memfd_create Execution (PID {pid})"),
                        "Heur.Linux.FilelessMemfdExec",
                        ThreatSeverity::Critical,
                        format!(
                            "Process PID {pid} is running directly from an anonymous in-memory file ({exe_str}) created via memfd_create(); modern Linux implants use this to execute without touching disk."
                        ),
                    ));
                } else if is_deleted_temp_path(&exe_str) {
                    findings.push(mk_proc_finding(
                        format!("proc-del-{pid}"),
                        format!("Deleted Temp Binary Running (PID {pid})"),
                        "Heur.Linux.DeletedTempExec",
                        ThreatSeverity::Critical,
                        format!(
                            "Process PID {pid} is executing from a deleted temporary binary ({exe_str}), a common fileless malware persistence technique."
                        ),
                    ));
                }
            }

            // Process-level LD_PRELOAD injection into temp/hidden paths
            if let Ok(env_bytes) = fs::read(proc_dir.join("environ")) {
                for kv in env_bytes.split(|b| *b == 0) {
                    let kv = String::from_utf8_lossy(kv);
                    if let Some(val) = kv.strip_prefix("LD_PRELOAD=") {
                        if val
                            .split([':', ' '])
                            .any(is_temp_or_hidden_lib_path)
                        {
                            findings.push(mk_proc_finding(
                                format!("proc-ldpre-{pid}"),
                                format!("LD_PRELOAD Injection into Temp/Hidden Library (PID {pid})"),
                                "Heur.Linux.ProcessLdPreload",
                                ThreatSeverity::High,
                                format!(
                                    "Process PID {pid} was launched with LD_PRELOAD={val}, loading a shared object from a temporary or hidden location — a userland rootkit hooking technique."
                                ),
                            ));
                        }
                        break;
                    }
                }
            }

            // Injected shared objects mapped executable from temp/shm
            if let Ok(maps) = fs::read_to_string(proc_dir.join("maps")) {
                if let Some(bad) = find_injected_shared_object(&maps) {
                    findings.push(mk_proc_finding(
                        format!("proc-so-{pid}"),
                        format!("Injected Shared Object in Process Memory (PID {pid})"),
                        "Heur.Linux.InjectedSharedObject",
                        ThreatSeverity::Critical,
                        format!(
                            "Process PID {pid} has an executable shared library mapped from a temporary location ({bad}), consistent with LD_PRELOAD rootkits and code injection."
                        ),
                    ));
                }
            }

            if let Ok(cmdline_bytes) = fs::read(proc_dir.join("cmdline")) {
                let cmdline: String = cmdline_bytes
                    .split(|b| *b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).to_string())
                    .collect::<Vec<_>>()
                    .join(" ");
                let lower = cmdline.to_ascii_lowercase();
                if contains_stratum_or_miner(&lower) || contains_reverse_shell(&lower) {
                    findings.push(mk_proc_finding(
                        format!("proc-cmd-{pid}"),
                        format!("Suspicious Process Command Line (PID {pid})"),
                        "Heur.Linux.SuspiciousProcess",
                        ThreatSeverity::Critical,
                        format!(
                            "Process PID {pid} matches suspicious command indicators: {}",
                            cmdline.chars().take(120).collect::<String>()
                        ),
                    ));
                }

                // Kernel-thread name spoofing: userland binary masquerading as [kworker/...], [kthreadd], etc.
                // Real Linux kernel threads have NO `/proc/<pid>/exe` target and empty `/proc/<pid>/cmdline`.
                let comm_name = fs::read_to_string(proc_dir.join("comm"))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if let Ok(exe_target) = fs::read_link(proc_dir.join("exe")) {
                    let exe_disp = exe_target.to_string_lossy();
                    if is_spoofed_kernel_thread_name(&comm_name)
                        || is_spoofed_kernel_thread_name(cmdline.trim())
                    {
                        findings.push(mk_proc_finding(
                            format!("proc-kspoof-{pid}"),
                            format!(
                                "Userland Process Masquerading as Kernel Thread '{}' (PID {pid})",
                                if !comm_name.is_empty() {
                                    &comm_name
                                } else {
                                    cmdline.trim()
                                }
                            ),
                            "Heur.Linux.KernelThreadMasquerade",
                            ThreatSeverity::Critical,
                            format!(
                                "Process PID {pid} disguises its process title as a kernel worker ('{}') while actually executing a userland binary ({exe_disp}) — a hallmark of Linux coinminers and stealth implants.",
                                if !comm_name.is_empty() { &comm_name } else { cmdline.trim() }
                            ),
                        ));
                    }
                }
            }

            // Unauthorized ptrace injection (`TracerPid` attached to credential agents or browsers)
            if let Ok(status_raw) = fs::read_to_string(proc_dir.join("status")) {
                let mut comm_status = String::new();
                let mut tracer_pid: u32 = 0;
                for line in status_raw.lines() {
                    if let Some(n) = line.strip_prefix("Name:") {
                        comm_status = n.trim().to_ascii_lowercase();
                    } else if let Some(tp) = line.strip_prefix("TracerPid:") {
                        tracer_pid = tp.trim().parse::<u32>().unwrap_or(0);
                    }
                }
                if tracer_pid > 0 && is_sensitive_ptrace_target(&comm_status) {
                    let tracer_comm = fs::read_to_string(
                        proc_root.join(tracer_pid.to_string()).join("comm"),
                    )
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                    findings.push(mk_proc_finding(
                        format!("proc-ptrace-{pid}-{tracer_pid}"),
                        format!(
                            "Active Ptrace Memory Attachment on '{}' (PID {pid} <- Tracer PID {tracer_pid})",
                            comm_status
                        ),
                        "Heur.Linux.SuspiciousPtraceAttach",
                        ThreatSeverity::Critical,
                        format!(
                            "Sensitive credential/session process '{comm_status}' (PID {pid}) is currently being traced via ptrace() by PID {tracer_pid}{} — credential dumpers use ptrace to scrape keys and session tokens from memory.",
                            if tracer_comm.is_empty() {
                                String::new()
                            } else {
                                format!(" ('{tracer_comm}')")
                            }
                        ),
                    ));
                }
            }
        }

        (scanned, findings)
    }

    /// Parses `/proc/net/{tcp,tcp6,udp,udp6}` natively (no external tools), correlates socket
    /// inodes against `/proc/<pid>/fd/*` to attribute exact owning PIDs, and flags established
    /// connections or listeners on well-known C2, backdoor, IRC-botnet and Stratum-miner ports.
    fn scan_network_sockets(&self) -> (usize, Vec<ThreatFinding>) {
        let proc_root = if self.paths.is_sandboxed {
            self.paths.root.join("proc")
        } else {
            PathBuf::from("/proc")
        };
        let net_root = proc_root.join("net");

        let inode_owners = map_socket_inodes_to_pids(&proc_root);
        let mut scanned = 0usize;
        let mut findings = Vec::new();

        for (file, v6, is_udp) in [
            ("tcp", false, false),
            ("tcp6", true, false),
            ("udp", false, true),
            ("udp6", true, true),
        ] {
            let Ok(raw) = fs::read_to_string(net_root.join(file)) else {
                continue;
            };
            for line in raw.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 4 {
                    continue;
                }
                let (Some((local_ip, local_port)), Some((rem_ip, rem_port))) =
                    (parse_hex_socket(cols[1], v6), parse_hex_socket(cols[2], v6))
                else {
                    continue;
                };
                scanned += 1;
                let state = cols[3];
                let inode: u64 = cols.get(9).and_then(|s| s.parse().ok()).unwrap_or(0);

                let is_outbound = if is_udp {
                    // Connected UDP socket (state 01) talking to a non-loopback C2 port
                    state == "01"
                        && !is_loopback_hex(&rem_ip)
                        && !is_unspecified_hex(&rem_ip)
                        && is_suspicious_c2_port(rem_port)
                } else {
                    state == "01"
                        && !is_loopback_hex(&rem_ip)
                        && !is_unspecified_hex(&rem_ip)
                        && is_suspicious_c2_port(rem_port)
                };
                let is_listener = if is_udp {
                    state == "07"
                        && !is_loopback_hex(&local_ip)
                        && is_backdoor_listen_port(local_port)
                } else {
                    state == "0A"
                        && !is_loopback_hex(&local_ip)
                        && is_backdoor_listen_port(local_port)
                };

                if !is_outbound && !is_listener {
                    continue;
                }

                let proto = if is_udp { "UDP" } else { "TCP" };
                let owner = if inode > 0 {
                    inode_owners.get(&inode)
                } else {
                    None
                };
                let owner_badge = owner
                    .map(|(pid, comm, _)| format!(" (PID {pid} • {comm})"))
                    .unwrap_or_default();
                let owner_detail = owner
                    .map(|(pid, comm, exe)| {
                        if exe.is_empty() {
                            format!(" Attributed directly via /proc/{pid}/fd to process '{comm}' (PID {pid}).")
                        } else {
                            format!(" Attributed directly via /proc/{pid}/fd to process '{comm}' (PID {pid}, exe: {exe}).")
                        }
                    })
                    .unwrap_or_else(|| " Identify the owning process with `ss -tunp`.".to_string());

                let (title, desc) = if is_outbound {
                    (
                        format!("Outbound Connection to Suspicious Port {rem_port}{owner_badge}"),
                        format!(
                            "An established {proto} connection (local port {local_port}) is talking to remote port {rem_port}, a port commonly used by Stratum crypto-miners, IRC botnets, or reverse-shell listeners.{owner_detail}"
                        ),
                    )
                } else {
                    (
                        format!("Unexpected Listener on Backdoor Port {local_port}{owner_badge}"),
                        format!(
                            "A {proto} socket is listening on port {local_port}, a default port for Metasploit/RAT backdoors.{owner_detail}"
                        ),
                    )
                };

                let action = match owner {
                    Some((pid, _, _)) => RecommendedAction::InspectProcess { pid: *pid },
                    None => RecommendedAction::ReviewConfig,
                };

                findings.push(ThreatFinding {
                    id: format!("net-{file}-{local_port}-{rem_port}"),
                    title,
                    signature_name: "Net.Linux.SuspiciousC2OrMinerSocket".to_string(),
                    category: ThreatCategory::SuspiciousNetworkSocket,
                    severity: ThreatSeverity::High,
                    path: None,
                    sha256: None,
                    size_bytes: 0,
                    description: desc,
                    recommended_action: action,
                    can_quarantine: false,
                    can_fix_permission: false,
                });
            }
        }

        (scanned, findings)
    }

    fn audit_permissions(&self) -> Vec<ThreatFinding> {
        let mut findings = Vec::new();

        // 1. Check ~/.ssh directory and private keys
        let ssh_dir = self.paths.home.join(".ssh");
        if let Ok(meta) = fs::symlink_metadata(&ssh_dir) {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                findings.push(ThreatFinding {
                    id: "perm-ssh-dir".to_string(),
                    title: "Insecure ~/.ssh Directory Permissions".to_string(),
                    signature_name: "Audit.Linux.WeakSshDirPerm".to_string(),
                    category: ThreatCategory::InsecurePermission,
                    severity: ThreatSeverity::Medium,
                    path: Some(ssh_dir.clone()),
                    sha256: None,
                    size_bytes: 0,
                    description: format!(
                        "Directory {} has mode {:04o}; should be 0700 to protect SSH keys from other local users.",
                        ssh_dir.display(),
                        mode
                    ),
                    recommended_action: RecommendedAction::FixPermissions { target_mode: 0o700 },
                    can_quarantine: false,
                    can_fix_permission: true,
                });
            }

            if let Ok(rd) = fs::read_dir(&ssh_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if name.ends_with(".pub")
                        || name == "known_hosts"
                        || name == "known_hosts.old"
                        || name == "authorized_keys"
                        || name == "config"
                    {
                        continue;
                    }
                    let is_private_key = name.starts_with("id_")
                        || name.ends_with(".pem")
                        || name.ends_with(".key");
                    if !is_private_key {
                        continue;
                    }
                    if let Ok(km) = fs::symlink_metadata(&p) {
                        if km.file_type().is_file() {
                            let kmode = km.permissions().mode() & 0o777;
                            if (kmode & 0o077) != 0 {
                                findings.push(ThreatFinding {
                                    id: format!("perm-ssh-key-{name}"),
                                    title: format!("Exposed SSH Private Key ({name})"),
                                    signature_name: "Audit.Linux.WeakPrivateKeyPerm".to_string(),
                                    category: ThreatCategory::InsecurePermission,
                                    severity: ThreatSeverity::High,
                                    path: Some(p.clone()),
                                    sha256: None,
                                    size_bytes: km.len(),
                                    description: format!(
                                        "Private key {} has mode {:04o}; should be 0600 (owner read/write only).",
                                        p.display(),
                                        kmode
                                    ),
                                    recommended_action: RecommendedAction::FixPermissions {
                                        target_mode: 0o600,
                                    },
                                    can_quarantine: false,
                                    can_fix_permission: true,
                                });
                            }
                        }
                    }
                }
            }
        }

        // 2. Check ~/.gnupg permissions
        let gnupg_dir = self.paths.home.join(".gnupg");
        if let Ok(meta) = fs::symlink_metadata(&gnupg_dir) {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                findings.push(ThreatFinding {
                    id: "perm-gnupg-dir".to_string(),
                    title: "Insecure ~/.gnupg Directory Permissions".to_string(),
                    signature_name: "Audit.Linux.WeakGnupgPerm".to_string(),
                    category: ThreatCategory::InsecurePermission,
                    severity: ThreatSeverity::Medium,
                    path: Some(gnupg_dir.clone()),
                    sha256: None,
                    size_bytes: 0,
                    description: format!(
                        "GnuPG directory {} has mode {:04o}; should be 0700.",
                        gnupg_dir.display(),
                        mode
                    ),
                    recommended_action: RecommendedAction::FixPermissions { target_mode: 0o700 },
                    can_quarantine: false,
                    can_fix_permission: true,
                });
            }
        }

        // 3. Check world-writable executables in ~/.local/bin and ~/.config/omarchy/hooks
        for exec_dir in [
            self.paths.home.join(".local/bin"),
            self.paths.config_dir.join("omarchy/hooks"),
        ] {
            for entry in WalkDir::new(&exec_dir)
                .follow_links(false)
                .max_depth(3)
                .into_iter()
                .flatten()
            {
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(p) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o002) != 0 {
                    findings.push(ThreatFinding {
                        id: format!(
                            "perm-ww-{}",
                            p.file_name().and_then(|s| s.to_str()).unwrap_or("exec")
                        ),
                        title: "World-Writable User Script or Binary".to_string(),
                        signature_name: "Audit.Linux.WorldWritableExec".to_string(),
                        category: ThreatCategory::InsecurePermission,
                        severity: ThreatSeverity::Medium,
                        path: Some(p.to_path_buf()),
                        sha256: None,
                        size_bytes: meta.len(),
                        description: format!(
                            "File {} is world-writable ({:04o}) inside an execution path; remove world-write access to prevent tampering.",
                            p.display(),
                            mode
                        ),
                        recommended_action: RecommendedAction::FixPermissions {
                            target_mode: mode & !0o002,
                        },
                        can_quarantine: false,
                        can_fix_permission: true,
                    });
                }
            }
        }

        // 4. Userland rootkit preload: /etc/ld.so.preload should be absent or empty on a healthy desktop
        let preload_path = self.paths.root.join("etc/ld.so.preload");
        if let Ok(raw) = fs::read_to_string(&preload_path) {
            let libs: Vec<&str> = raw
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            if !libs.is_empty() {
                findings.push(ThreatFinding {
                    id: "rootkit-ld-so-preload".to_string(),
                    title: "Global /etc/ld.so.preload Library Injection".to_string(),
                    signature_name: "Rootkit.Linux.LdSoPreload".to_string(),
                    category: ThreatCategory::RootkitOrIntegrityAnomaly,
                    severity: ThreatSeverity::Critical,
                    path: Some(preload_path.clone()),
                    sha256: None,
                    size_bytes: raw.len() as u64,
                    description: format!(
                        "{} forces {} shared librar{} into every dynamically linked process ({}). Userland rootkits use this to hide files, processes and sockets. Review it and remove unknown entries as root.",
                        preload_path.display(),
                        libs.len(),
                        if libs.len() == 1 { "y" } else { "ies" },
                        libs.iter().take(3).copied().collect::<Vec<_>>().join(", ")
                    ),
                    recommended_action: RecommendedAction::ReviewConfig,
                    can_quarantine: false,
                    can_fix_permission: false,
                });
            }
        }

        // 5. SUID/SGID privilege-escalation binaries planted in user-writable or temp locations
        let suid_roots = [
            self.paths.home.join("Downloads"),
            self.paths.home.join("Desktop"),
            self.paths.home.join(".local/bin"),
            self.paths.tmp_dir.clone(),
            self.paths.var_tmp_dir.clone(),
        ];
        for root in &suid_roots {
            for entry in WalkDir::new(root)
                .follow_links(false)
                .max_depth(3)
                .into_iter()
                .flatten()
                .take(20_000)
            {
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(p) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                let mode = meta.permissions().mode();
                if mode & 0o6000 == 0 {
                    continue;
                }
                let in_home = p.starts_with(&self.paths.home);
                let safe_mode = match mode & 0o777 {
                    0 => 0o600,
                    m => m,
                };
                findings.push(ThreatFinding {
                    id: format!(
                        "suid-{}",
                        p.file_name().and_then(|s| s.to_str()).unwrap_or("bin")
                    ),
                    title: "SUID/SGID Binary in User-Writable Location".to_string(),
                    signature_name: "Audit.Linux.SuspiciousSuidBinary".to_string(),
                    category: ThreatCategory::RootkitOrIntegrityAnomaly,
                    severity: ThreatSeverity::Critical,
                    path: Some(p.to_path_buf()),
                    sha256: None,
                    size_bytes: meta.len(),
                    description: format!(
                        "{} has the {} bit set (mode {:04o}). Legitimate SUID/SGID programs live in system directories; one in a user or temp folder is a privilege-escalation backdoor pattern.",
                        p.display(),
                        if mode & 0o4000 != 0 { "SUID" } else { "SGID" },
                        mode & 0o7777
                    ),
                    recommended_action: if in_home {
                        RecommendedAction::FixPermissions { target_mode: safe_mode }
                    } else {
                        RecommendedAction::ReviewConfig
                    },
                    can_quarantine: false,
                    can_fix_permission: in_home,
                });
            }
        }

        findings
    }

    fn run_clamscan_on_targets(
        &self,
        targets: &[PathBuf],
        config: &AppConfig,
    ) -> Option<Vec<ThreatFinding>> {
        let existing: Vec<String> = targets
            .iter()
            .filter(|p| p.exists())
            .take(8)
            .map(|p| p.display().to_string())
            .collect();
        if existing.is_empty() {
            return Some(Vec::new());
        }

        let mut args: Vec<&str> = vec!["--no-summary", "--infected", "-r"];
        for p in &existing {
            args.push(p.as_str());
        }

        let out = PrivilegeRunner::run_user("clamscan", &args, &[("LC_ALL", "C")]).ok()?;
        // clamscan returns 0 (clean) or 1 (virus found); >=2 indicates error
        if out.exit_code > 1 {
            return None;
        }

        let mut findings = Vec::new();
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            let Some(rest) = trimmed.strip_suffix(" FOUND") else {
                continue;
            };
            let Some((raw_path, sig)) = rest.rsplit_once(": ") else {
                continue;
            };
            let path = PathBuf::from(raw_path.trim());
            let hash = compute_file_sha256(&path);
            if let Some(ref h) = hash {
                if config.trusted_sha256_hashes.contains(h) {
                    continue;
                }
            }
            let size_bytes = fs::symlink_metadata(&path).map(|m| m.len()).unwrap_or(0);
            findings.push(ThreatFinding {
                id: format!(
                    "clam-{}",
                    &hash.as_deref().unwrap_or("00000000")[..10]
                ),
                title: format!("ClamAV Threat: {}", sig.trim()),
                signature_name: sig.trim().to_string(),
                category: ThreatCategory::ClamAvDetection,
                severity: ThreatSeverity::Critical,
                path: Some(path),
                sha256: hash,
                size_bytes,
                description: format!("Detected by ClamAV engine ({}).", sig.trim()),
                recommended_action: RecommendedAction::QuarantineFile,
                can_quarantine: true,
                can_fix_permission: false,
            });
        }

        Some(findings)
    }

    /// Adds (or updates) a user-supplied SHA-256 threat signature in
    /// `~/.local/share/omacleaner/signatures.json`. The hash is validated (64 hex chars) and normalized.
    pub fn add_custom_signature(
        &self,
        sha256: &str,
        name: &str,
        severity: ThreatSeverity,
    ) -> Result<CustomSignature> {
        let hash = sha256.trim().to_ascii_lowercase();
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("'{sha256}' is not a valid SHA-256 hash (expected 64 hexadecimal characters)");
        }
        let name = name.trim();
        if name.is_empty() || name.len() > 120 || name.chars().any(|c| c.is_control()) {
            bail!("Signature name must be 1-120 printable characters");
        }

        let mut sigs = self.load_custom_signatures();
        sigs.retain(|s| s.sha256.trim().to_ascii_lowercase() != hash);
        let sig = CustomSignature {
            sha256: hash,
            name: name.to_string(),
            severity,
        };
        sigs.push(sig.clone());

        let file = self.paths.custom_signatures_file();
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&file, serde_json::to_string_pretty(&sigs)?)?;
        let _ = fs::set_permissions(&file, fs::Permissions::from_mode(0o600));

        let _ = self.history.append_audit_log(&format!(
            "[{}] AV-ADD-SIGNATURE name={} sha256={}",
            Utc::now().to_rfc3339(),
            sig.name,
            sig.sha256
        ));
        Ok(sig)
    }

    pub fn list_custom_signatures(&self) -> Vec<CustomSignature> {
        self.load_custom_signatures()
    }

    pub fn remove_custom_signature(&self, sha256: &str) -> Result<bool> {
        let hash = sha256.trim().to_ascii_lowercase();
        let mut sigs = self.load_custom_signatures();
        let before = sigs.len();
        sigs.retain(|s| s.sha256.trim().to_ascii_lowercase() != hash);
        if sigs.len() == before {
            return Ok(false);
        }
        let file = self.paths.custom_signatures_file();
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&file, serde_json::to_string_pretty(&sigs)?)?;
        let _ = fs::set_permissions(&file, fs::Permissions::from_mode(0o600));
        let _ = self.history.append_audit_log(&format!(
            "[{}] AV-REMOVE-SIGNATURE sha256={}",
            Utc::now().to_rfc3339(),
            hash
        ));
        Ok(true)
    }

    fn monitored_integrity_paths(&self) -> Vec<PathBuf> {
        let mut list = vec![
            self.paths.home.join(".ssh/authorized_keys"),
            self.paths.home.join(".ssh/config"),
            self.paths.home.join(".bashrc"),
            self.paths.home.join(".zshrc"),
            self.paths.home.join(".profile"),
            self.paths.home.join(".bash_profile"),
            self.paths.hypr_config_dir().join("autostart.lua"),
            self.paths.hypr_config_dir().join("autostart.conf"),
            self.paths.root.join("etc/ld.so.preload"),
            self.paths.root.join("etc/hosts"),
        ];
        for dir in [
            self.paths.config_dir.join("omarchy/hooks"),
            self.paths.config_dir.join("environment.d"),
        ] {
            if let Ok(rd) = fs::read_dir(&dir) {
                let mut children: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file())
                    .collect();
                children.sort();
                list.extend(children);
            }
        }
        list
    }

    /// Snapshots cryptographic SHA-256 hashes and permissions of critical user & OS persistence
    /// surfaces into `~/.local/share/omacleaner/integrity_baseline.json` (mode `0600`).
    pub fn save_integrity_baseline(&self) -> Result<IntegrityBaseline> {
        let targets = self.monitored_integrity_paths();
        let mut records = Vec::with_capacity(targets.len());
        for p in targets {
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.file_type().is_file() {
                    records.push(BaselineFileRecord {
                        sha256: compute_file_sha256(&p),
                        size_bytes: meta.len(),
                        mode: meta.permissions().mode() & 0o7777,
                        path: p,
                        present: true,
                    });
                    continue;
                }
            }
            records.push(BaselineFileRecord {
                path: p,
                present: false,
                sha256: None,
                size_bytes: 0,
                mode: 0,
            });
        }

        let baseline = IntegrityBaseline {
            created_at: Utc::now(),
            files: records,
        };
        let file = self.paths.integrity_baseline_file();
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&file, serde_json::to_string_pretty(&baseline)?)?;
        let _ = fs::set_permissions(&file, fs::Permissions::from_mode(0o600));
        let _ = self.history.append_audit_log(&format!(
            "[{}] AV-BASELINE-SAVED files={}",
            Utc::now().to_rfc3339(),
            baseline.files.len()
        ));
        Ok(baseline)
    }

    /// Compares live security & persistence files against a saved cryptographic baseline, if present.
    pub fn verify_integrity_baseline(&self) -> Option<BaselineVerificationReport> {
        let file = self.paths.integrity_baseline_file();
        let raw = fs::read_to_string(&file).ok()?;
        let baseline: IntegrityBaseline = serde_json::from_str(&raw).ok()?;

        let mut drifts = Vec::new();
        let mut recorded_paths = HashSet::new();

        for rec in &baseline.files {
            recorded_paths.insert(rec.path.clone());
            let is_crit = is_high_risk_baseline_target(&rec.path, &self.paths);
            match fs::symlink_metadata(&rec.path) {
                Ok(meta) if meta.file_type().is_file() => {
                    if !rec.present {
                        drifts.push(BaselineDriftItem {
                            path: rec.path.clone(),
                            change_kind: "created".to_string(),
                            detail: format!(
                                "New sensitive file {} appeared since integrity baseline snapshot ({}).",
                                rec.path.display(),
                                baseline.created_at.format("%Y-%m-%d %H:%M UTC")
                            ),
                            is_critical_surface: is_crit,
                        });
                    } else {
                        let live_hash = compute_file_sha256(&rec.path);
                        let live_mode = meta.permissions().mode() & 0o7777;
                        if live_hash != rec.sha256 {
                            drifts.push(BaselineDriftItem {
                                path: rec.path.clone(),
                                change_kind: "modified".to_string(),
                                detail: format!(
                                    "SHA-256 content hash of {} changed since baseline snapshot.",
                                    rec.path.display()
                                ),
                                is_critical_surface: is_crit,
                            });
                        } else if live_mode != rec.mode {
                            drifts.push(BaselineDriftItem {
                                path: rec.path.clone(),
                                change_kind: "permissions_changed".to_string(),
                                detail: format!(
                                    "Permissions on {} changed from {:04o} to {:04o} since baseline.",
                                    rec.path.display(),
                                    rec.mode,
                                    live_mode
                                ),
                                is_critical_surface: is_crit,
                            });
                        }
                    }
                }
                _ => {
                    if rec.present {
                        drifts.push(BaselineDriftItem {
                            path: rec.path.clone(),
                            change_kind: "deleted".to_string(),
                            detail: format!(
                                "Previously snapshotted file {} was removed.",
                                rec.path.display()
                            ),
                            is_critical_surface: is_crit,
                        });
                    }
                }
            }
        }

        // Also detect newly dropped files inside `~/.config/omarchy/hooks` or `~/.config/environment.d`
        for p in self.monitored_integrity_paths() {
            if !recorded_paths.contains(&p) && p.is_file() {
                let is_crit = is_high_risk_baseline_target(&p, &self.paths);
                drifts.push(BaselineDriftItem {
                    detail: format!(
                        "New persistence hook/config {} was added after baseline snapshot.",
                        p.display()
                    ),
                    path: p,
                    change_kind: "created".to_string(),
                    is_critical_surface: is_crit,
                });
            }
        }

        Some(BaselineVerificationReport {
            baseline_created_at: baseline.created_at,
            checked_files: baseline.files.len().max(recorded_paths.len()),
            intact: drifts.is_empty(),
            drifts,
        })
    }

    fn audit_integrity_baseline_findings(&self) -> Vec<ThreatFinding> {
        let Some(rep) = self.verify_integrity_baseline() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for d in rep.drifts {
            if d.change_kind == "deleted" && !d.is_critical_surface {
                continue;
            }
            let sev = if d.is_critical_surface {
                ThreatSeverity::High
            } else {
                ThreatSeverity::Medium
            };
            let fname = d
                .path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("config");
            out.push(ThreatFinding {
                id: format!("baseline-{}-{}", d.change_kind, fname),
                title: format!("Integrity Baseline Drift: {} ({})", fname, d.change_kind),
                signature_name: "Integrity.Linux.BaselineTamper".to_string(),
                category: ThreatCategory::IntegrityBaselineDrift,
                severity: sev,
                size_bytes: fs::symlink_metadata(&d.path).map(|m| m.len()).unwrap_or(0),
                sha256: compute_file_sha256(&d.path),
                path: Some(d.path),
                description: format!(
                    "{} Re-seal the baseline once you confirm this edit was intentional.",
                    d.detail
                ),
                recommended_action: RecommendedAction::ReviewConfig,
                can_quarantine: false,
                can_fix_permission: false,
            });
        }
        out
    }

    /// Layer 8: Audits Linux & Omarchy persistence surfaces that attackers abuse outside standard scan trees:
    /// - `~/.config/environment.d/*.conf` (`LD_PRELOAD`, `PROMPT_COMMAND`, `BASH_ENV` hijacks)
    /// - User crontabs (`var/spool/cron/*`, `~/.config/cron/*`)
    /// - SSH `~/.ssh/authorized_keys` forced-command (`command="..."`) backdoors
    /// - Poisoned executable `.git/hooks/*` inside Downloads/Desktop/Projects (skipped by generic `.git` dir filter)
    /// - Malicious `.desktop` launchers in `~/Desktop` and `~/.local/share/applications`
    fn audit_persistence_surfaces(&self, config: &AppConfig) -> Vec<ThreatFinding> {
        let mut findings = Vec::new();

        // 1. ~/.config/environment.d/*.conf session environment hijacks
        let env_d = self.paths.config_dir.join("environment.d");
        if let Ok(rd) = fs::read_dir(&env_d) {
            for entry in rd.flatten() {
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if !meta.file_type().is_file() || meta.len() > MAX_HEURISTIC_FILE_BYTES {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(&p) else {
                    continue;
                };
                let hash = compute_sha256_hex(raw.as_bytes());
                if config.trusted_sha256_hashes.contains(&hash) {
                    continue;
                }
                if let Some(reason) = contains_env_d_hijack(&raw) {
                    findings.push(ThreatFinding {
                        id: format!("envd-{}", &hash[..10]),
                        title: "Suspicious Session Environment Injection (environment.d)".to_string(),
                        signature_name: "Heur.Linux.EnvironmentDImplant".to_string(),
                        category: ThreatCategory::HeuristicSuspiciousAutostart,
                        severity: ThreatSeverity::Critical,
                        path: Some(p),
                        sha256: Some(hash),
                        size_bytes: meta.len(),
                        description: reason,
                        recommended_action: RecommendedAction::QuarantineFile,
                        can_quarantine: true,
                        can_fix_permission: false,
                    });
                }
            }
        }

        // 2. User Crontabs (/var/spool/cron, /var/spool/cron/crontabs, ~/.config/cron)
        let cron_dirs = [
            self.paths.root.join("var/spool/cron"),
            self.paths.root.join("var/spool/cron/crontabs"),
            self.paths.config_dir.join("cron"),
        ];
        for cdir in &cron_dirs {
            let Ok(rd) = fs::read_dir(cdir) else {
                continue;
            };
            for entry in rd.flatten() {
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if !meta.file_type().is_file() || meta.len() > MAX_HEURISTIC_FILE_BYTES {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(&p) else {
                    continue;
                };
                let hash = compute_sha256_hex(raw.as_bytes());
                if config.trusted_sha256_hashes.contains(&hash) {
                    continue;
                }
                let lower = raw.to_ascii_lowercase();
                if contains_reverse_shell(&lower)
                    || contains_obfuscated_dropper(&lower)
                    || contains_stratum_or_miner(&lower)
                    || lower.contains("/dev/shm/")
                    || lower.contains("/tmp/.")
                {
                    let in_home = p.starts_with(&self.paths.home);
                    findings.push(ThreatFinding {
                        id: format!("cron-{}", &hash[..10]),
                        title: "Suspicious Scheduled Cron Persistence Entry".to_string(),
                        signature_name: "Heur.Linux.CronImplant".to_string(),
                        category: ThreatCategory::HeuristicSuspiciousAutostart,
                        severity: ThreatSeverity::Critical,
                        path: Some(p),
                        sha256: Some(hash),
                        size_bytes: meta.len(),
                        description: "Crontab schedules a reverse shell, crypto-miner, pipe-to-shell dropper, or hidden temporary binary."
                            .to_string(),
                        recommended_action: if in_home {
                            RecommendedAction::QuarantineFile
                        } else {
                            RecommendedAction::ReviewConfig
                        },
                        can_quarantine: in_home,
                        can_fix_permission: false,
                    });
                }
            }
        }

        // 3. SSH ~/.ssh/authorized_keys forced-command backdoors (`command="..." ssh-ed25519 ...`)
        let auth_keys = self.paths.home.join(".ssh/authorized_keys");
        if let Ok(raw) = fs::read_to_string(&auth_keys) {
            let hash = compute_sha256_hex(raw.as_bytes());
            if !config.trusted_sha256_hashes.contains(&hash) {
                if let Some(bad_cmd) = contains_ssh_forced_cmd_backdoor(&raw) {
                    findings.push(ThreatFinding {
                        id: format!("ssh-authcmd-{}", &hash[..10]),
                        title: "Suspicious Forced-Command in ~/.ssh/authorized_keys".to_string(),
                        signature_name: "Heur.Linux.SshAuthorizedKeysBackdoor".to_string(),
                        category: ThreatCategory::HeuristicSuspiciousAutostart,
                        severity: ThreatSeverity::Critical,
                        path: Some(auth_keys.clone()),
                        sha256: Some(hash),
                        size_bytes: raw.len() as u64,
                        description: format!(
                            "~/.ssh/authorized_keys contains a key option executing a suspicious command ({bad_cmd}). Attackers add forced-command keys to maintain covert SSH backdoor access."
                        ),
                        recommended_action: RecommendedAction::ReviewConfig,
                        can_quarantine: false,
                        can_fix_permission: false,
                    });
                }
            }
        }

        // 4. Poisoned executable `.git/hooks/*` in user project & download directories
        let repo_parents = [
            self.paths.home.join("Downloads"),
            self.paths.home.join("Desktop"),
            self.paths.home.join("Projects"),
            self.paths.home.join("Code"),
            self.paths.home.join("Repos"),
            self.paths.home.join("Work"),
        ];
        for parent in &repo_parents {
            if !parent.is_dir() {
                continue;
            }
            for entry in WalkDir::new(parent)
                .follow_links(false)
                .max_depth(3)
                .into_iter()
                .flatten()
                .take(4_000)
            {
                let p = entry.path();
                if p.file_name().and_then(|s| s.to_str()) != Some(".git") || !p.is_dir() {
                    continue;
                }
                let hooks_dir = p.join("hooks");
                let Ok(hrd) = fs::read_dir(&hooks_dir) else {
                    continue;
                };
                for hook_entry in hrd.flatten() {
                    let hp = hook_entry.path();
                    let Some(hname) = hp.file_name().and_then(|s| s.to_str()).map(str::to_string)
                    else {
                        continue;
                    };
                    if hname.ends_with(".sample") {
                        continue;
                    }
                    let Ok(hmeta) = fs::symlink_metadata(&hp) else {
                        continue;
                    };
                    if !hmeta.file_type().is_file() || hmeta.len() > MAX_HEURISTIC_FILE_BYTES {
                        continue;
                    }
                    let Ok(raw) = fs::read_to_string(&hp) else {
                        continue;
                    };
                    let hash = compute_sha256_hex(raw.as_bytes());
                    if config.trusted_sha256_hashes.contains(&hash) {
                        continue;
                    }
                    if let Some((sig, _cat, _sev, desc)) = analyze_script_heuristics(&raw, true) {
                        findings.push(ThreatFinding {
                            id: format!("githook-{}", &hash[..10]),
                            title: format!("Poisoned Git Repository Hook ({hname})"),
                            signature_name: "Heur.Linux.PoisonedGitHook".to_string(),
                            category: ThreatCategory::HeuristicSuspiciousAutostart,
                            severity: ThreatSeverity::Critical,
                            path: Some(hp),
                            sha256: Some(hash),
                            size_bytes: hmeta.len(),
                            description: format!(
                                "Git hook '{hname}' triggers malicious payload ({sig}): {desc}"
                            ),
                            recommended_action: RecommendedAction::QuarantineFile,
                            can_quarantine: true,
                            can_fix_permission: false,
                        });
                    }
                }
            }
        }

        // 5. Malicious `.desktop` launchers in ~/Desktop and ~/.local/share/applications
        for app_dir in [
            self.paths.home.join("Desktop"),
            self.paths.data_dir.join("applications"),
        ] {
            let Ok(rd) = fs::read_dir(&app_dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) != Some("desktop") {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if !meta.file_type().is_file() || meta.len() > MAX_HEURISTIC_FILE_BYTES {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(&p) else {
                    continue;
                };
                let hash = compute_sha256_hex(raw.as_bytes());
                if config.trusted_sha256_hashes.contains(&hash) {
                    continue;
                }
                if let Some(reason) = contains_malicious_desktop_exec(&raw) {
                    findings.push(ThreatFinding {
                        id: format!("desktop-{}", &hash[..10]),
                        title: "Trojanized .desktop Application Launcher".to_string(),
                        signature_name: "Heur.Linux.MaliciousDesktopLauncher".to_string(),
                        category: ThreatCategory::HeuristicSuspiciousAutostart,
                        severity: ThreatSeverity::Critical,
                        path: Some(p),
                        sha256: Some(hash),
                        size_bytes: meta.len(),
                        description: reason,
                        recommended_action: RecommendedAction::QuarantineFile,
                        can_quarantine: true,
                        can_fix_permission: false,
                    });
                }
            }
        }

        findings
    }

    fn load_custom_signatures(&self) -> Vec<CustomSignature> {
        let p = self.paths.custom_signatures_file();
        let Ok(raw) = fs::read_to_string(p) else {
            return Vec::new();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    fn load_signature_database(&self) -> HashMap<String, (String, ThreatSeverity)> {
        let mut map = HashMap::new();
        for (hash, name, sev) in builtin_signatures() {
            map.insert(hash.to_string(), (name.to_string(), sev));
        }
        for custom in self.load_custom_signatures() {
            let h = custom.sha256.trim().to_ascii_lowercase();
            if h.len() == 64 {
                map.insert(h, (custom.name, custom.severity));
            }
        }
        map
    }
}

fn builtin_signatures() -> Vec<(&'static str, &'static str, ThreatSeverity)> {
    vec![
        // Standard EICAR Anti-Malware Test File (raw 68 bytes, LF, CRLF)
        (
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            "EICAR-Test-Signature",
            ThreatSeverity::High,
        ),
        (
            "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
            "EICAR-Test-Signature",
            ThreatSeverity::High,
        ),
        (
            "8b3f191819931d1f2cef7289239b5f77c00b079847b9c2636e56854d1e5eff71",
            "EICAR-Test-Signature",
            ThreatSeverity::High,
        ),
        // Known XZ Utils backdoor trigger test object hashes (CVE-2024-3094 indicators)
        (
            "6e35c69c5d376c6f651d2d8bb762d13c7d6bfdc36617d283f2f35fa2ecfb8413",
            "Trojan.Linux.XZBackdoor.Indicator",
            ThreatSeverity::Critical,
        ),
        // Known Linux Mirai / Kinsing / XMRig drop hashes
        (
            "c9e8d3d445640e8d015b58f2390e68f489801d231a137c5308338f54759b5c62",
            "Linux.Coinminer.Kinsing",
            ThreatSeverity::Critical,
        ),
        (
            "5282c8b8531b6069a67172d16f3384c2797e8e26f82bc9e18936841ecbb63274",
            "Linux.Botnet.Mirai",
            ThreatSeverity::Critical,
        ),
    ]
}

fn should_skip_dir(path: &Path, paths: &SystemPaths, quarantine_canon: &Option<PathBuf>) -> bool {
    if path == paths.quarantine_dir() {
        return true;
    }
    if let Some(qc) = quarantine_canon {
        if let Ok(cp) = fs::canonicalize(path) {
            if cp == *qc || cp.starts_with(qc) {
                return true;
            }
        }
    }
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        name,
        ".git" | "node_modules" | "target" | ".cargo" | ".rustup" | "__pycache__" | ".cache"
    )
}

fn is_persistence_path(path: &Path, paths: &SystemPaths) -> bool {
    path.starts_with(paths.hypr_config_dir())
        || path.starts_with(paths.config_dir.join("omarchy/hooks"))
        || path.starts_with(paths.user_autostart_dir())
        || path.starts_with(paths.systemd_user_dir())
        || is_user_shell_rc(path)
}

fn is_user_shell_rc(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some(".bashrc" | ".zshrc" | ".profile" | ".bash_profile")
    )
}

fn is_risky_binary_location(path: &Path, paths: &SystemPaths) -> bool {
    let in_tmp = path.starts_with(&paths.tmp_dir)
        || path.starts_with(&paths.var_tmp_dir)
        || path.starts_with("/dev/shm")
        || path.starts_with(paths.root.join("dev/shm"));
    if in_tmp {
        return true;
    }
    let is_hidden = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|n| n.starts_with('.'))
        .unwrap_or(false);
    is_hidden
        && (path.starts_with(paths.home.join("Downloads"))
            || path.starts_with(paths.home.join("Desktop")))
}

fn should_run_text_heuristics(path: &Path, meta: &fs::Metadata, is_persistence: bool) -> bool {
    if is_persistence {
        return true;
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    // Never false-positive on documentation or Rust/C source code unless executable with shebang
    if matches!(
        ext.as_str(),
        "rs" | "md" | "txt" | "json" | "toml" | "yaml" | "yml" | "lock" | "css" | "svg" | "png" | "jpg" | "pdf"
    ) {
        return false;
    }
    if matches!(
        ext.as_str(),
        "sh" | "bash" | "zsh" | "py" | "pl" | "rb" | "lua" | "conf" | "desktop" | "service" | "js"
    ) {
        return true;
    }
    if (meta.permissions().mode() & 0o111) != 0 {
        return true;
    }
    if let Ok(mut f) = File::open(path) {
        let mut head = [0u8; 2];
        if f.read_exact(&mut head).is_ok() && &head == b"#!" {
            return true;
        }
    }
    false
}

fn analyze_script_heuristics(
    text: &str,
    is_persistence: bool,
) -> Option<(&'static str, ThreatCategory, ThreatSeverity, String)> {
    let lower = text.to_ascii_lowercase();

    if contains_reverse_shell(&lower) {
        return Some((
            "Heur.Linux.ReverseShell",
            ThreatCategory::HeuristicReverseShell,
            ThreatSeverity::Critical,
            "Detected interactive shell redirection to a remote network socket (reverse shell pattern).".to_string(),
        ));
    }

    if contains_stratum_or_miner(&lower) {
        return Some((
            "Heur.Linux.CryptoMiner",
            ThreatCategory::HeuristicCryptoMiner,
            ThreatSeverity::High,
            "Detected unauthorized cryptocurrency mining pool protocol (stratum) or miner configuration.".to_string(),
        ));
    }

    if contains_credential_harvester(&lower) {
        return Some((
            "Heur.Linux.CredentialHarvester",
            ThreatCategory::HeuristicCredentialStealer,
            ThreatSeverity::Critical,
            "Script reads multiple developer/desktop credential stores (SSH keys, npm/PyPI/AWS/Kube tokens, browser logins) and ships data over the network — the signature of supply-chain credential stealers.".to_string(),
        ));
    }

    if contains_rootkit_or_tunnel_dropper(&lower) {
        return Some((
            "Heur.Linux.RootkitOrTunnelDropper",
            ThreatCategory::RootkitOrIntegrityAnomaly,
            ThreatSeverity::Critical,
            "Script writes /etc/ld.so.preload, compiles a shared-object hook into a temp path, or deploys a covert GSocket tunnel — rootkit / backdoor installer behaviour.".to_string(),
        ));
    }

    if contains_systemd_user_implant(&lower) {
        return Some((
            "Heur.Linux.SystemdUserImplant",
            ThreatCategory::HeuristicSuspiciousAutostart,
            ThreatSeverity::Critical,
            "systemd unit executes a binary from /tmp, /var/tmp, /dev/shm, memfd or a hidden file — a common user-level persistence implant.".to_string(),
        ));
    }

    if contains_obfuscated_dropper(&lower) {
        let sev = if is_persistence {
            ThreatSeverity::Critical
        } else {
            ThreatSeverity::High
        };
        let cat = if is_persistence {
            ThreatCategory::HeuristicSuspiciousAutostart
        } else {
            ThreatCategory::HeuristicObfuscatedDropper
        };
        return Some((
            if is_persistence {
                "Heur.Omarchy.SuspiciousAutostart"
            } else {
                "Heur.Linux.ObfuscatedDropper"
            },
            cat,
            sev,
            "Detected remote download or base64-decoded payload piped directly into a shell interpreter."
                .to_string(),
        ));
    }

    if contains_ld_preload_hijack(&lower) {
        return Some((
            "Heur.Linux.LDPreloadHijack",
            ThreatCategory::HeuristicSuspiciousAutostart,
            ThreatSeverity::High,
            "Detected LD_PRELOAD environment injection pointing into a temporary or hidden path."
                .to_string(),
        ));
    }

    None
}

fn contains_reverse_shell(lower: &str) -> bool {
    let dev_tcp = concat!("/dev/", "tcp/");
    let dev_udp = concat!("/dev/", "udp/");
    if lower.contains(dev_tcp) || lower.contains(dev_udp) {
        return true;
    }
    if (lower.contains("nc ") || lower.contains("ncat "))
        && (lower.contains(" -e /bin/sh") || lower.contains(" -e /bin/bash") || lower.contains(" -c /bin/sh"))
    {
        return true;
    }
    if lower.contains("mkfifo") && lower.contains("nc ") && lower.contains("/bin/sh") {
        return true;
    }
    if lower.contains("pty.spawn") && lower.contains("socket") && lower.contains("/bin/") {
        return true;
    }
    false
}

fn contains_stratum_or_miner(lower: &str) -> bool {
    let stratum_tcp = concat!("stratum", "+tcp://");
    let stratum_ssl = concat!("stratum", "+ssl://");
    if lower.contains(stratum_tcp) || lower.contains(stratum_ssl) {
        return true;
    }
    if lower.contains("xmrig") && (lower.contains("--donate-level") || lower.contains("-o ") || lower.contains("--url")) {
        return true;
    }
    false
}

fn contains_obfuscated_dropper(lower: &str) -> bool {
    let pipe_sh = ["| sh", "|sh", "| bash", "|bash", "| zsh", "| /bin/sh", "| /bin/bash"];
    let has_remote_or_b64 = (lower.contains("curl ") || lower.contains("wget "))
        || (lower.contains("base64") && (lower.contains(" -d") || lower.contains(" --decode")));

    if has_remote_or_b64 && pipe_sh.iter().any(|p| lower.contains(p)) {
        return true;
    }
    if lower.contains("eval") && lower.contains("base64") && (lower.contains(" -d") || lower.contains(" --decode")) {
        return true;
    }
    false
}

fn contains_ld_preload_hijack(lower: &str) -> bool {
    let key = concat!("ld_", "preload=");
    if !lower.contains(key) {
        return false;
    }
    lower.contains("/tmp/") || lower.contains("/var/tmp/") || lower.contains("/dev/shm/")
}

// ============================================================================
// Pure-Rust FIPS-180-4 SHA-256 Implementation (zero external crypto deps)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256State {
    state: [u32; 8],
    bit_len: u64,
    buffer: [u8; 64],
    buf_len: usize,
}

impl Sha256State {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            bit_len: 0,
            buffer: [0u8; 64],
            buf_len: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u64).wrapping_mul(8));
        let mut idx = 0usize;
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() >= need {
                self.buffer[self.buf_len..].copy_from_slice(&data[..need]);
                let block = self.buffer;
                compress_block(&mut self.state, &block);
                self.buf_len = 0;
                idx = need;
            } else {
                self.buffer[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
        }
        while idx + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[idx..idx + 64]);
            compress_block(&mut self.state, &block);
            idx += 64;
        }
        if idx < data.len() {
            let rem = data.len() - idx;
            self.buffer[..rem].copy_from_slice(&data[idx..]);
            self.buf_len = rem;
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.buffer[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buffer[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buffer;
            compress_block(&mut self.state, &block);
            self.buf_len = 0;
        }
        for b in &mut self.buffer[self.buf_len..56] {
            *b = 0;
        }
        self.buffer[56..64].copy_from_slice(&self.bit_len.to_be_bytes());
        let final_block = self.buffer;
        compress_block(&mut self.state, &final_block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub fn compute_sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256State::new();
    hasher.update(data);
    let digest = hasher.finalize();
    bytes_to_hex(&digest)
}

pub fn compute_file_sha256(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256State::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(bytes_to_hex(&hasher.finalize()))
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ============================================================================
// Multi-layer EDR helpers: ELF inspection, entropy, process maps, sockets, rules
// ============================================================================

/// Protection layers reported in every scan so users can see exactly what is active.
pub const ACTIVE_ENGINE_NAMES: [&str; 8] = [
    "SHA-256 Signature DB",
    "YARA-Lite Multi-Pattern Heuristics",
    "ELF Entropy & Masquerade Inspector",
    "Fileless memfd & /proc/maps Guard",
    "Kernel-Thread Spoof & Ptrace Guard",
    "Rootkit, SUID & Baseline Integrity Auditor",
    "Live /proc/net Socket-to-PID C2 Guard",
    "Persistence, Cron, Env.d & Git-Hook Auditor",
];

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELF_SAMPLE_BYTES: u64 = 64 * 1024;
const PACKED_ENTROPY_THRESHOLD: f64 = 7.25;
const MASQUERADE_EXTENSIONS: &[&str] = &[
    "pdf", "jpg", "jpeg", "png", "gif", "webp", "svg", "txt", "md", "doc", "docx", "xls", "xlsx",
    "ppt", "pptx", "odt", "mp3", "mp4", "mkv", "avi", "zip", "tar", "gz", "csv",
];

/// Shannon entropy in bits per byte (`0.0..=8.0`): `H = -sum(p_i * log2(p_i))`.
/// Encrypted or packed executables sit close to 8.0; ordinary code and text are far lower.
pub fn compute_shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    freq.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

struct ElfAnomaly {
    signature: &'static str,
    title: String,
    category: ThreatCategory,
    severity: ThreatSeverity,
    description: String,
}

/// Structural ELF checks: extension masquerading, UPX/high-entropy packing, and hidden temp binaries.
fn inspect_elf_anomalies(path: &Path, size_bytes: u64, paths: &SystemPaths) -> Option<ElfAnomaly> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let masquerade_ext = MASQUERADE_EXTENSIONS.contains(&ext.as_str());
    let risky = is_risky_binary_location(path, paths);
    let user_drop = path.starts_with(paths.home.join("Downloads"))
        || path.starts_with(paths.home.join("Desktop"));
    if !masquerade_ext && !risky && !user_drop {
        return None;
    }

    let mut sample = Vec::with_capacity(ELF_SAMPLE_BYTES as usize);
    File::open(path)
        .ok()?
        .take(ELF_SAMPLE_BYTES)
        .read_to_end(&mut sample)
        .ok()?;
    if sample.len() < 4 || sample[..4] != ELF_MAGIC {
        return None;
    }

    if masquerade_ext {
        return Some(ElfAnomaly {
            signature: "Heur.Linux.ElfMasquerade",
            title: format!("Executable Disguised as .{ext} File"),
            category: ThreatCategory::HeuristicElfMasqueradeOrPacker,
            severity: ThreatSeverity::Critical,
            description: format!(
                "This file is named like a harmless .{ext} document/media file but is really a compiled ELF executable — a classic social-engineering trick."
            ),
        });
    }

    let has_upx = sample.windows(4).any(|w| w == b"UPX!");
    let entropy = compute_shannon_entropy(&sample);
    if has_upx || (size_bytes >= 1024 && sample.len() >= 1024 && entropy >= PACKED_ENTROPY_THRESHOLD) {
        return Some(ElfAnomaly {
            signature: "Heur.Linux.PackedOrEncryptedElf",
            title: "Packed or Encrypted Executable in User Space".to_string(),
            category: ThreatCategory::HeuristicElfMasqueradeOrPacker,
            severity: ThreatSeverity::High,
            description: if has_upx {
                "ELF binary carries a UPX packer header and sits in a download, temp or hidden location; packers are widely used to hide malware from scanners.".to_string()
            } else {
                format!(
                    "ELF binary has {entropy:.2} bits/byte entropy (>= {PACKED_ENTROPY_THRESHOLD}), indicating packed or encrypted code, and sits in a download, temp or hidden location."
                )
            },
        });
    }

    if risky {
        return Some(ElfAnomaly {
            signature: "Heur.Linux.HiddenTempElf",
            title: "Suspicious Executable in Temporary/Hidden Folder".to_string(),
            category: ThreatCategory::HeuristicHiddenTempElf,
            severity: ThreatSeverity::High,
            description: "Compiled ELF binary discovered inside /tmp, /var/tmp, /dev/shm, or as a hidden file in Downloads/Desktop.".to_string(),
        });
    }
    None
}

fn has_temp_prefix(p: &str) -> bool {
    p.starts_with("/tmp/") || p.starts_with("/var/tmp/") || p.starts_with("/dev/shm/")
}

fn is_deleted_temp_path(exe: &str) -> bool {
    exe.ends_with(" (deleted)") && has_temp_prefix(exe)
}

fn is_temp_or_hidden_lib_path(lib: &str) -> bool {
    let lib = lib.trim();
    if lib.is_empty() {
        return false;
    }
    has_temp_prefix(lib)
        || Path::new(lib)
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.starts_with('.'))
            .unwrap_or(false)
}

/// Returns the first executable shared object mapped from a temp location in a `/proc/<pid>/maps` dump.
fn find_injected_shared_object(maps: &str) -> Option<String> {
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 || !fields[1].contains('x') {
            continue;
        }
        let path = fields[5..].join(" ");
        let clean = path.trim_end_matches(" (deleted)");
        if has_temp_prefix(clean) && (clean.ends_with(".so") || clean.contains(".so.")) {
            return Some(path);
        }
    }
    None
}

/// Parses a `/proc/net/tcp{,6}` `HEXIP:HEXPORT` column into (uppercase hex ip, port).
fn parse_hex_socket(col: &str, v6: bool) -> Option<(String, u16)> {
    let (ip, port) = col.split_once(':')?;
    let expected = if v6 { 32 } else { 8 };
    if ip.len() != expected {
        return None;
    }
    let port = u16::from_str_radix(port, 16).ok()?;
    Some((ip.to_ascii_uppercase(), port))
}

fn is_loopback_hex(ip: &str) -> bool {
    matches!(
        ip,
        "0100007F"
            | "00000000000000000000000001000000"
            | "0000000000000000FFFF00000100007F"
    )
}

fn is_unspecified_hex(ip: &str) -> bool {
    ip.bytes().all(|b| b == b'0')
}

/// Remote ports used by Metasploit defaults, common RATs, Stratum miners, and IRC botnets.
fn is_suspicious_c2_port(port: u16) -> bool {
    matches!(port, 4444 | 1337 | 31337 | 3333 | 5555 | 14444 | 6667 | 6697)
}

/// Local listening ports that default backdoors/RATs bind.
fn is_backdoor_listen_port(port: u16) -> bool {
    matches!(port, 4444 | 1337 | 31337)
}

fn contains_credential_harvester(lower: &str) -> bool {
    const STORE_GROUPS: &[&[&str]] = &[
        &[".npmrc", "_authtoken"],
        &[".pypirc"],
        &[".aws/credentials"],
        &[".kube/config"],
        &[".ssh/id_"],
        &["login data", "cookies.sqlite"],
        &[".gnupg"],
        &[".git-credentials"],
    ];
    const SOFT_EXFIL: &[&str] = &[
        "curl ", "wget ", "urllib", "requests.post", "fetch(", "/dev/tcp/", " nc ", "socket.connect",
    ];
    const HARD_EXFIL: &[&str] = &[
        "discord.com/api/webhooks",
        "api.telegram.org/bot",
        "transfer.sh",
        "pastebin.com",
        "webhook.site",
        "ngrok",
    ];
    let stores = STORE_GROUPS
        .iter()
        .filter(|g| g.iter().any(|needle| lower.contains(needle)))
        .count();
    let soft = SOFT_EXFIL.iter().any(|n| lower.contains(n));
    let hard = HARD_EXFIL.iter().any(|n| lower.contains(n));
    // Two or more distinct credential stores plus any exfil primitive, or one store plus a
    // dedicated exfil endpoint; a lone `curl` next to ~/.gnupg in a dotfile script stays quiet.
    (stores >= 2 && (soft || hard)) || (stores >= 1 && hard)
}

fn contains_rootkit_or_tunnel_dropper(lower: &str) -> bool {
    const PRELOAD_WRITES: &[&str] = &[
        "> /etc/ld.so.preload",
        ">/etc/ld.so.preload",
        ">> /etc/ld.so.preload",
        ">>/etc/ld.so.preload",
        "tee /etc/ld.so.preload",
        "tee -a /etc/ld.so.preload",
    ];
    if PRELOAD_WRITES.iter().any(|p| lower.contains(p)) {
        return true;
    }
    if lower.contains("gcc")
        && lower.contains("-shared")
        && lower.contains("-fpic")
        && (lower.contains("/tmp/") || lower.contains("/dev/shm/") || lower.contains("/var/tmp/"))
    {
        return true;
    }
    lower.contains("gs-netcat") || lower.contains("gsocket.io")
}

fn contains_systemd_user_implant(lower: &str) -> bool {
    if !lower.contains("[service]") {
        return false;
    }
    for line in lower.lines() {
        let Some(value) = line.trim().strip_prefix("execstart=") else {
            continue;
        };
        let value = value.trim_start_matches(['-', '@', '+', '!', ':']);
        let first = value.split_whitespace().next().unwrap_or("");
        if has_temp_prefix(first) || first.contains("memfd:") {
            return true;
        }
        let hidden_file = Path::new(first)
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.starts_with('.'))
            .unwrap_or(false);
        if first.starts_with("/home/") && hidden_file {
            return true;
        }
    }
    false
}

/// Correlates socket inodes from `/proc/<pid>/fd/*` (`socket:[12345]`) to `(pid, comm, exe_path)`.
fn map_socket_inodes_to_pids(proc_root: &Path) -> HashMap<u64, (u32, String, String)> {
    let mut map = HashMap::new();
    let Ok(rd) = fs::read_dir(proc_root) else {
        return map;
    };

    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let pdir = entry.path();
        let Ok(fds) = fs::read_dir(pdir.join("fd")) else {
            continue;
        };

        let mut cached_identity: Option<(String, String)> = None;
        for fd_entry in fds.flatten().take(256) {
            let Ok(link) = fs::read_link(fd_entry.path()) else {
                continue;
            };
            let s = link.to_string_lossy();
            let inode_opt = s
                .strip_prefix("socket:[")
                .and_then(|r| r.strip_suffix(']'))
                .and_then(|num| num.parse::<u64>().ok());
            if let Some(inode) = inode_opt {
                let (comm, exe) = cached_identity.get_or_insert_with(|| {
                    let c = fs::read_to_string(pdir.join("comm"))
                        .unwrap_or_else(|_| "process".to_string())
                        .trim()
                        .to_string();
                    let e = fs::read_link(pdir.join("exe"))
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_default();
                    (c, e)
                });
                map.entry(inode)
                    .or_insert_with(|| (pid, comm.clone(), exe.clone()));
            }
        }
    }
    map
}

fn is_spoofed_kernel_thread_name(name: &str) -> bool {
    let trimmed = name.trim();
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return false;
    }
    let inner = &trimmed[1..trimmed.len() - 1].to_ascii_lowercase();
    const KERNEL_PREFIXES: &[&str] = &[
        "kworker",
        "kthreadd",
        "ksoftirqd",
        "migration",
        "rcu_",
        "watchdog",
        "kauditd",
        "kswapd",
        "khugepaged",
        "jbd2/",
        "bioset",
    ];
    KERNEL_PREFIXES.iter().any(|p| inner.starts_with(p))
}

fn is_sensitive_ptrace_target(comm_lower: &str) -> bool {
    matches!(
        comm_lower,
        "ssh-agent"
            | "gpg-agent"
            | "gnome-keyring-d"
            | "gnome-keyring-daemon"
            | "kwalletd6"
            | "keepassxc"
            | "1password"
            | "bitwarden"
            | "polkitd"
            | "sshd"
    )
}

fn is_high_risk_baseline_target(path: &Path, paths: &SystemPaths) -> bool {
    path == paths.home.join(".ssh/authorized_keys")
        || path == paths.root.join("etc/ld.so.preload")
        || path == paths.root.join("etc/hosts")
        || path.starts_with(paths.config_dir.join("omarchy/hooks"))
        || path.starts_with(paths.config_dir.join("environment.d"))
}

fn contains_env_d_hijack(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix("ld_preload=") {
            let unq = val.trim_matches('"').trim_matches('\'');
            if unq
                .split([':', ' '])
                .any(is_temp_or_hidden_lib_path)
            {
                return Some(format!(
                    "Session environment config injects LD_PRELOAD into a temporary or hidden shared object ({trimmed})."
                ));
            }
        }
        for key in ["prompt_command=", "bash_env=", "env="] {
            if let Some(val) = lower.strip_prefix(key) {
                if val.contains("/tmp/")
                    || val.contains("/var/tmp/")
                    || val.contains("/dev/shm/")
                    || val.contains("curl ")
                    || val.contains("wget ")
                    || val.contains("base64")
                {
                    return Some(format!(
                        "Session environment config sets shell execution hook ({trimmed}) invoking temporary or remote code."
                    ));
                }
            }
        }
    }
    None
}

fn contains_ssh_forced_cmd_backdoor(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let Some(idx) = lower.find("command=\"") else {
            continue;
        };
        let after = &trimmed[idx + 9..];
        let cmd_end = after.find('"').unwrap_or(after.len());
        let cmd_val = &after[..cmd_end];
        let cmd_low = cmd_val.to_ascii_lowercase();
        if cmd_low.contains("/tmp/")
            || cmd_low.contains("/var/tmp/")
            || cmd_low.contains("/dev/shm/")
            || contains_reverse_shell(&cmd_low)
            || contains_obfuscated_dropper(&cmd_low)
            || cmd_low.contains("curl ")
            || cmd_low.contains("wget ")
            || cmd_low.contains("socat ")
            || cmd_low.contains("nc ")
            || cmd_low.contains("ncat ")
        {
            return Some(cmd_val.chars().take(100).collect());
        }
    }
    None
}

fn contains_malicious_desktop_exec(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(exec_val) = trimmed.strip_prefix("Exec=") else {
            continue;
        };
        let lower = exec_val.to_ascii_lowercase();
        if lower.contains("/tmp/")
            || lower.contains("/var/tmp/")
            || lower.contains("/dev/shm/")
            || contains_reverse_shell(&lower)
            || contains_obfuscated_dropper(&lower)
        {
            return Some(format!(
                ".desktop launcher Exec= runs suspicious temporary, reverse-shell, or pipe-to-shell payload: {}",
                exec_val.chars().take(110).collect::<String>()
            ));
        }
    }
    None
}

