use crate::analyzer::{statvfs_bytes, DiskAnalyzer};
use crate::antivirus::{AntivirusEngine, AvScanReport, AvScanScope, ThreatCategory};
use crate::cleaners::{format_bytes, CleanupEngine, FullScanReport};
use crate::config::AppConfig;
use crate::env_detect::{binary_exists, list_running_process_names, EnvironmentInfo};
use crate::paths::SystemPaths;
use crate::privilege::PrivilegeRunner;
use crate::scheduler::MaintenanceScheduler;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCheckStatus {
    Healthy,
    Notice,
    Warning,
    Critical,
}

impl DoctorCheckStatus {
    pub fn label(&self) -> &'static str {
        match self {
            DoctorCheckStatus::Healthy => "Healthy",
            DoctorCheckStatus::Notice => "Notice",
            DoctorCheckStatus::Warning => "Warning",
            DoctorCheckStatus::Critical => "Critical",
        }
    }

    fn penalty(&self) -> u8 {
        match self {
            DoctorCheckStatus::Healthy => 0,
            DoctorCheckStatus::Notice => 4,
            DoctorCheckStatus::Warning => 12,
            DoctorCheckStatus::Critical => 25,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheckItem {
    pub id: String,
    pub title: String,
    pub status: DoctorCheckStatus,
    pub summary: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemHealthReport {
    pub generated_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub distro_name: String,
    pub omarchy_version: Option<String>,
    pub active_theme: String,
    pub health_score: u8,
    pub health_grade: String,
    pub security_score: u8,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub disk_available_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub quick_clean_bytes: u64,
    pub stale_build_bytes: u64,
    pub duplicate_wasted_bytes: u64,
    pub pacnew_files: Vec<PathBuf>,
    pub failed_systemd_units: Vec<String>,
    pub btrfs_snapshot_count: usize,
    pub checks: Vec<DoctorCheckItem>,
}

impl SystemHealthReport {
    /// Formats a complete, human-readable Markdown system health & security audit report.
    pub fn to_markdown(&self) -> String {
        let mut md = String::with_capacity(4096);
        md.push_str("# OmaCleaner System Health & Security Report\n\n");
        md.push_str(&format!(
            "- **Generated**: `{}`\n",
            self.generated_at.format("%Y-%m-%d %H:%M:%S UTC")
        ));
        md.push_str(&format!("- **System**: {}\n", self.distro_name));
        if let Some(ref v) = self.omarchy_version {
            md.push_str(&format!("- **Omarchy Mode**: `{v}`\n"));
        }
        md.push_str(&format!("- **Active Theme**: `{}`\n", self.active_theme));
        md.push_str(&format!(
            "- **Overall Health Score**: **{}/100** ({})\n",
            self.health_score, self.health_grade
        ));
        md.push_str(&format!(
            "- **Security Shield Score**: **{}/100**\n\n",
            self.security_score
        ));

        md.push_str("## Storage & Recovery Telemetry\n\n");
        let pct = if self.disk_total_bytes > 0 {
            (self.disk_used_bytes as f64 / self.disk_total_bytes as f64) * 100.0
        } else {
            0.0
        };
        md.push_str(&format!(
            "| Metric | Value |\n| :--- | :--- |\n\
             | Disk Capacity | {} used of {} ({:.1}%) — {} free |\n\
             | Quick Clean Safe Recovery | {} |\n\
             | Total Deep Clean Recovery | {} |\n\
             | Stale Project Build Artifacts | {} |\n\
             | Verified Duplicate File Waste | {} |\n\
             | Btrfs Snapshots (`/.snapshots`) | {} |\n\n",
            format_bytes(self.disk_used_bytes),
            format_bytes(self.disk_total_bytes),
            pct,
            format_bytes(self.disk_available_bytes),
            format_bytes(self.quick_clean_bytes),
            format_bytes(self.total_reclaimable_bytes),
            format_bytes(self.stale_build_bytes),
            format_bytes(self.duplicate_wasted_bytes),
            self.btrfs_snapshot_count
        ));

        md.push_str("## Diagnostic Checks\n\n");
        for c in &self.checks {
            let badge = match c.status {
                DoctorCheckStatus::Healthy => "[OK]",
                DoctorCheckStatus::Notice => "[INFO]",
                DoctorCheckStatus::Warning => "[WARN]",
                DoctorCheckStatus::Critical => "[CRIT]",
            };
            md.push_str(&format!("### {badge} {} — {}\n", c.title, c.status.label()));
            md.push_str(&format!("- {}\n", c.summary));
            if let Some(ref rem) = c.remediation {
                md.push_str(&format!("- **Recommended Action**: {rem}\n"));
            }
            md.push('\n');
        }

        if !self.pacnew_files.is_empty() {
            md.push_str("## Unmerged Pacman Configuration Files (`.pacnew` / `.pacsave`)\n\n");
            for p in &self.pacnew_files {
                md.push_str(&format!("- `{}`\n", p.display()));
            }
            md.push('\n');
        }

        if !self.failed_systemd_units.is_empty() {
            md.push_str("## Failed Systemd Services\n\n");
            for u in &self.failed_systemd_units {
                md.push_str(&format!("- `{u}`\n"));
            }
            md.push('\n');
        }

        md
    }
}

/// Fast single-shot telemetry payload tailored for the Omarchy 4 Quickshell BarWidget & Panel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickSummaryPayload {
    pub cli: bool,
    pub gui: bool,
    pub disk: String,
    pub disk_used_percent: f64,
    pub quarantine_count: usize,
    pub fixable_permissions_count: usize,
    pub maintenance_enabled: bool,
    pub scan: FullScanReport,
    pub av: AvSummaryEnvelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvSummaryEnvelope {
    pub report: AvScanReport,
}

pub struct SystemDoctor {
    paths: SystemPaths,
    env: EnvironmentInfo,
}

impl SystemDoctor {
    pub fn new(paths: SystemPaths) -> Self {
        let env = EnvironmentInfo::detect(&paths);
        Self { paths, env }
    }

    /// Produces a unified single-shot JSON summary for Quickshell (`BarWidget.qml` / `Panel.qml`),
    /// avoiding multiple CLI process spawns and shell `df` / `printf` string interpolation.
    pub fn quick_summary(&self, config: &AppConfig) -> QuickSummaryPayload {
        let cleanup = CleanupEngine::new(self.paths.clone());
        let scan = cleanup.scan_all(config, |_| {});

        let av_engine = AntivirusEngine::new(self.paths.clone());
        let av_report = av_engine.scan(AvScanScope::QuickScan, config, |_| {});
        let quarantine_count = av_engine.list_quarantine().len();
        let fixable_permissions_count = av_report
            .findings
            .iter()
            .filter(|f| f.can_fix_permission)
            .count();

        let probe = if self.paths.home.exists() {
            &self.paths.home
        } else {
            &self.paths.root
        };
        let (total, used, avail) = statvfs_bytes(probe).unwrap_or((0, 0, 0));
        let disk_used_percent = if total > 0 {
            ((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        let disk = if total > 0 {
            format!(
                "{} used of {} ({} free)",
                format_bytes(used),
                format_bytes(total),
                format_bytes(avail)
            )
        } else {
            "Storage telemetry active".to_string()
        };

        let gui = binary_exists("omacleaner", &self.paths)
            || self.paths.home.join(".local/bin/omacleaner").is_file()
            || self
                .paths
                .cache_dir
                .join("omacleaner-build/release/omacleaner")
                .is_file()
            || std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("omacleaner").is_file()))
                .unwrap_or(false);

        QuickSummaryPayload {
            cli: true,
            gui,
            disk,
            disk_used_percent,
            quarantine_count,
            fixable_permissions_count,
            maintenance_enabled: config.auto_maintenance_enabled,
            scan,
            av: AvSummaryEnvelope { report: av_report },
        }
    }

    /// Runs a comprehensive 8-point Omarchy & Linux health diagnostic check.
    pub fn diagnose(&self, config: &AppConfig) -> SystemHealthReport {
        let start = Instant::now();
        let cleanup = CleanupEngine::new(self.paths.clone());
        let scan = cleanup.scan_all(config, |_| {});

        let disk = DiskAnalyzer::new(self.paths.clone()).analyze_detailed(
            config.large_file_threshold_mb,
            config.stale_build_min_age_days,
            config.duplicate_min_size_mb,
        );

        let av = AntivirusEngine::new(self.paths.clone());
        let av_report = av.scan(AvScanScope::QuickScan, config, |_| {});
        let baseline_verify = av.verify_integrity_baseline();
        let sched_status = MaintenanceScheduler::new(self.paths.clone()).status(config);

        let mut checks = Vec::with_capacity(8);

        // 1. Storage Pressure
        let used_pct = disk.used_percent();
        let storage_status = if used_pct >= 92.0 {
            DoctorCheckStatus::Critical
        } else if used_pct >= 82.0 {
            DoctorCheckStatus::Warning
        } else {
            DoctorCheckStatus::Healthy
        };
        checks.push(DoctorCheckItem {
            id: "storage_pressure".to_string(),
            title: "Filesystem Capacity & Pressure".to_string(),
            status: storage_status,
            summary: format!(
                "{} used of {} ({:.1}%) — {} available on {}",
                format_bytes(disk.used_bytes),
                format_bytes(disk.total_bytes),
                used_pct,
                format_bytes(disk.available_bytes),
                disk.mount_target.display()
            ),
            remediation: if matches!(
                storage_status,
                DoctorCheckStatus::Warning | DoctorCheckStatus::Critical
            ) {
                Some("Run Quick/Deep Clean or inspect stale project build directories and duplicate files in Disk Analyzer.".to_string())
            } else {
                None
            },
        });

        // 2. Cache & Bloat Hygiene
        let total_recoverable = scan
            .total_reclaimable_bytes
            .saturating_add(disk.total_stale_build_bytes)
            .saturating_add(disk.total_duplicate_wasted_bytes);
        let bloat_status = if total_recoverable >= 5 * 1024 * 1024 * 1024 {
            DoctorCheckStatus::Warning
        } else if total_recoverable >= 250 * 1024 * 1024 {
            DoctorCheckStatus::Notice
        } else {
            DoctorCheckStatus::Healthy
        };
        checks.push(DoctorCheckItem {
            id: "cache_hygiene".to_string(),
            title: "Cache, Build Artifact & Duplicate Hygiene".to_string(),
            status: bloat_status,
            summary: format!(
                "{} in system/app caches ({} Quick Clean), {} in stale project builds, {} in duplicate files",
                format_bytes(scan.total_reclaimable_bytes),
                format_bytes(scan.quick_clean_bytes),
                format_bytes(disk.total_stale_build_bytes),
                format_bytes(disk.total_duplicate_wasted_bytes)
            ),
            remediation: if total_recoverable >= 50 * 1024 * 1024 {
                Some("Run `omacleaner-cli clean --quick` or open Smart Cleanup to reclaim safe cache space.".to_string())
            } else {
                None
            },
        });

        // 3. Antivirus & 8-Layer EDR Shield
        let threat_count = av_report
            .findings
            .iter()
            .filter(|f| {
                !matches!(
                    f.category,
                    ThreatCategory::InsecurePermission | ThreatCategory::IntegrityBaselineDrift
                )
            })
            .count();
        let perm_count = av_report
            .findings
            .iter()
            .filter(|f| matches!(f.category, ThreatCategory::InsecurePermission))
            .count();
        let av_status = if threat_count > 0 {
            DoctorCheckStatus::Critical
        } else if perm_count > 0 {
            DoctorCheckStatus::Warning
        } else {
            DoctorCheckStatus::Healthy
        };
        checks.push(DoctorCheckItem {
            id: "security_shield".to_string(),
            title: "8-Layer Antivirus & EDR Security Shield".to_string(),
            status: av_status,
            summary: format!(
                "Score {}/100 across {} layers — {} threat(s), {} permission hardening notice(s)",
                av_report.security_score,
                av_report.active_engines.len(),
                threat_count,
                perm_count
            ),
            remediation: if threat_count > 0 {
                Some("Review findings in Antivirus & Security or run `omacleaner-cli av --quick --quarantine-all`.".to_string())
            } else if perm_count > 0 {
                Some("Repair exposed SSH/GPG/hook permissions via `omacleaner-cli av --fix-permissions`.".to_string())
            } else {
                None
            },
        });

        // 4. Cryptographic Integrity Baseline
        match baseline_verify {
            Some(ref b) if b.intact => {
                checks.push(DoctorCheckItem {
                    id: "integrity_baseline".to_string(),
                    title: "Cryptographic File Integrity Baseline".to_string(),
                    status: DoctorCheckStatus::Healthy,
                    summary: format!(
                        "Intact — {} monitored SSH, shell & Omarchy hook files match snapshot from {}",
                        b.checked_files,
                        b.baseline_created_at.format("%Y-%m-%d %H:%M UTC")
                    ),
                    remediation: None,
                });
            }
            Some(ref b) => {
                let any_crit = b.drifts.iter().any(|d| d.is_critical_surface);
                checks.push(DoctorCheckItem {
                    id: "integrity_baseline".to_string(),
                    title: "Cryptographic File Integrity Baseline".to_string(),
                    status: if any_crit {
                        DoctorCheckStatus::Warning
                    } else {
                        DoctorCheckStatus::Notice
                    },
                    summary: format!(
                        "{} monitored file(s) changed since baseline snapshot ({})",
                        b.drifts.len(),
                        b.baseline_created_at.format("%Y-%m-%d %H:%M UTC")
                    ),
                    remediation: Some(
                        "Inspect drifted configs via `omacleaner-cli av --baseline-verify`, then re-seal with `--baseline-save` if intentional."
                            .to_string(),
                    ),
                });
            }
            None => {
                checks.push(DoctorCheckItem {
                    id: "integrity_baseline".to_string(),
                    title: "Cryptographic File Integrity Baseline".to_string(),
                    status: DoctorCheckStatus::Notice,
                    summary: "No integrity baseline snapshot sealed yet.".to_string(),
                    remediation: Some(
                        "Seal a trusted SHA-256 baseline of SSH, shell & Omarchy hooks with `omacleaner-cli av --baseline-save`."
                            .to_string(),
                    ),
                });
            }
        }

        // 5. Pacman Stale Lock & .pacnew / .pacsave Config Drift
        let running = list_running_process_names(&self.paths);
        let stale_pacman_lock =
            self.paths.pacman_db_lock.exists() && !running.contains("pacman");
        let pacnew_files = scan_etc_pacnew_files(&self.paths);
        let pac_status = if stale_pacman_lock {
            DoctorCheckStatus::Warning
        } else if !pacnew_files.is_empty() {
            DoctorCheckStatus::Notice
        } else {
            DoctorCheckStatus::Healthy
        };
        let pac_summary = if stale_pacman_lock {
            format!(
                "Stale Pacman lock file ({}) detected with no running pacman process; {} .pacnew/.pacsave file(s) in /etc",
                self.paths.pacman_db_lock.display(),
                pacnew_files.len()
            )
        } else if !pacnew_files.is_empty() {
            format!(
                "{} unmerged .pacnew / .pacsave configuration file(s) found under /etc",
                pacnew_files.len()
            )
        } else {
            "No stale Pacman database lock or unmerged .pacnew/.pacsave files detected".to_string()
        };
        checks.push(DoctorCheckItem {
            id: "pacman_health".to_string(),
            title: "Package Manager & Config Drift".to_string(),
            status: pac_status,
            summary: pac_summary,
            remediation: if stale_pacman_lock {
                Some("Verify no package manager is running, then remove `/var/lib/pacman/db.lck`.".to_string())
            } else if !pacnew_files.is_empty() {
                Some("Review and merge `.pacnew` files using `pacdiff` (`pacman-contrib`).".to_string())
            } else {
                None
            },
        });

        // 6. Systemd Service Health
        let failed_systemd_units = detect_failed_systemd_units(&self.paths, &self.env);
        checks.push(DoctorCheckItem {
            id: "systemd_units".to_string(),
            title: "Systemd User & System Daemons".to_string(),
            status: if failed_systemd_units.is_empty() {
                DoctorCheckStatus::Healthy
            } else {
                DoctorCheckStatus::Warning
            },
            summary: if failed_systemd_units.is_empty() {
                "No failed systemd user or system service units reported".to_string()
            } else {
                format!(
                    "{} failed systemd unit(s): {}",
                    failed_systemd_units.len(),
                    failed_systemd_units
                        .iter()
                        .take(4)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            },
            remediation: if failed_systemd_units.is_empty() {
                None
            } else {
                Some("Inspect unit logs with `systemctl status <unit>` or `journalctl -xe`.".to_string())
            },
        });

        // 7. Btrfs / Snapper Snapshot Footprint
        let btrfs_snapshot_count = count_btrfs_snapshots(&self.paths);
        checks.push(DoctorCheckItem {
            id: "btrfs_snapshots".to_string(),
            title: "Btrfs / Snapper Rollback Snapshots".to_string(),
            status: if btrfs_snapshot_count > 40 {
                DoctorCheckStatus::Notice
            } else {
                DoctorCheckStatus::Healthy
            },
            summary: if btrfs_snapshot_count > 0 {
                format!(
                    "{btrfs_snapshot_count} Btrfs snapshot(s) present in /.snapshots (protected read-only by SafetyGuard)"
                )
            } else {
                "No /.snapshots directory entries detected (or non-Snapper layout)".to_string()
            },
            remediation: if btrfs_snapshot_count > 40 {
                Some("High snapshot counts can retain old disk blocks; review retention in `/etc/snapper/configs/root`.".to_string())
            } else {
                None
            },
        });

        // 8. Automatic Maintenance Timer
        checks.push(DoctorCheckItem {
            id: "auto_maintenance".to_string(),
            title: "Scheduled Background Maintenance".to_string(),
            status: if sched_status.enabled {
                DoctorCheckStatus::Healthy
            } else {
                DoctorCheckStatus::Notice
            },
            summary: sched_status.status_detail.clone(),
            remediation: if sched_status.enabled {
                None
            } else {
                Some("Enable weekly zero-overhead maintenance via `omacleaner-cli schedule --enable true --frequency weekly`.".to_string())
            },
        });

        let check_penalties: u16 = checks.iter().map(|c| c.status.penalty() as u16).sum();
        let av_deficit = 100u16.saturating_sub(av_report.security_score as u16) / 2;
        let total_deduction = (check_penalties + av_deficit).min(100) as u8;
        let health_score = 100u8.saturating_sub(total_deduction);

        let health_grade = match health_score {
            90..=100 => "Excellent",
            75..=89 => "Good",
            55..=74 => "Attention Recommended",
            _ => "Action Required",
        }
        .to_string();

        SystemHealthReport {
            generated_at: Utc::now(),
            duration_ms: start.elapsed().as_millis() as u64,
            distro_name: self.env.distro_name.clone(),
            omarchy_version: self.env.omarchy_version.clone(),
            active_theme: self
                .env
                .active_theme_name
                .clone()
                .unwrap_or_else(|| "Tokyo Night (Default)".to_string()),
            health_score,
            health_grade,
            security_score: av_report.security_score,
            disk_used_bytes: disk.used_bytes,
            disk_total_bytes: disk.total_bytes,
            disk_available_bytes: disk.available_bytes,
            total_reclaimable_bytes: scan.total_reclaimable_bytes,
            quick_clean_bytes: scan.quick_clean_bytes,
            stale_build_bytes: disk.total_stale_build_bytes,
            duplicate_wasted_bytes: disk.total_duplicate_wasted_bytes,
            pacnew_files,
            failed_systemd_units,
            btrfs_snapshot_count,
            checks,
        }
    }
}

fn scan_etc_pacnew_files(paths: &SystemPaths) -> Vec<PathBuf> {
    let etc_dir = paths.root.join("etc");
    if !etc_dir.is_dir() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for entry in WalkDir::new(&etc_dir)
        .follow_links(false)
        .max_depth(3)
        .into_iter()
        .flatten()
        .take(5_000)
    {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if (name.ends_with(".pacnew") || name.ends_with(".pacsave")) && p.is_file() {
            found.push(p.to_path_buf());
        }
    }
    found.sort();
    found
}

fn detect_failed_systemd_units(paths: &SystemPaths, env: &EnvironmentInfo) -> Vec<String> {
    if paths.is_sandboxed {
        let mock = paths.root.join("var/run/systemd/failed.mock");
        if let Ok(raw) = fs::read_to_string(mock) {
            return raw
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(String::from)
                .collect();
        }
        return Vec::new();
    }
    if !env.has_systemctl {
        return Vec::new();
    }

    let mut failed = Vec::new();
    for user_scope in [true, false] {
        let mut args = Vec::new();
        if user_scope {
            args.push("--user");
        }
        args.extend(["list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"]);
        if let Ok(out) = PrivilegeRunner::run_user("systemctl", &args, &[("LC_ALL", "C")]) {
            if out.exit_code == 0 {
                for line in out.stdout.lines() {
                    if let Some(unit) = line.split_whitespace().next() {
                        if unit.ends_with(".service") || unit.ends_with(".timer") || unit.ends_with(".socket") {
                            let tag = if user_scope {
                                format!("{unit} (user)")
                            } else {
                                unit.to_string()
                            };
                            if !failed.contains(&tag) {
                                failed.push(tag);
                            }
                        }
                    }
                }
            }
        }
    }
    failed
}

fn count_btrfs_snapshots(paths: &SystemPaths) -> usize {
    let snap_dir = paths.root.join(".snapshots");
    let Ok(rd) = fs::read_dir(snap_dir) else {
        return 0;
    };
    rd.flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .map(|s| s.chars().all(|c| c.is_ascii_digit()))
                .unwrap_or(false)
        })
        .count()
}
