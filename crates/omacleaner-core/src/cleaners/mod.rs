pub mod aur;
pub mod browsers;
pub mod containers;
pub mod coredumps;
pub mod dev_caches;
pub mod flatpak;
pub mod journal;
pub mod pacman;
pub mod temp_files;
pub mod thumbnails;
pub mod trash;
pub mod user_cache;

use crate::config::AppConfig;
use crate::env_detect::EnvironmentInfo;
use crate::history::{CategoryCleanSummary, CleanupHistoryEntry, HistoryStore};
use crate::paths::SystemPaths;
use crate::privilege::PrivilegeRunner;
use crate::safety::SafetyGuard;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CategoryId {
    PacmanCache,
    AurCache,
    OrphanedPackages,
    UserAppCache,
    DeveloperCaches,
    BrowserCache,
    Thumbnails,
    TempFiles,
    SystemdJournal,
    SystemdCoredumps,
    FlatpakUnused,
    ContainerCache,
    Trash,
}

impl CategoryId {
    pub const ALL: &'static [CategoryId] = &[
        CategoryId::PacmanCache,
        CategoryId::AurCache,
        CategoryId::OrphanedPackages,
        CategoryId::UserAppCache,
        CategoryId::DeveloperCaches,
        CategoryId::BrowserCache,
        CategoryId::Thumbnails,
        CategoryId::TempFiles,
        CategoryId::SystemdJournal,
        CategoryId::SystemdCoredumps,
        CategoryId::FlatpakUnused,
        CategoryId::ContainerCache,
        CategoryId::Trash,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            CategoryId::PacmanCache => "pacman_cache",
            CategoryId::AurCache => "aur_cache",
            CategoryId::OrphanedPackages => "orphaned_packages",
            CategoryId::UserAppCache => "user_app_cache",
            CategoryId::DeveloperCaches => "developer_caches",
            CategoryId::BrowserCache => "browser_cache",
            CategoryId::Thumbnails => "thumbnails",
            CategoryId::TempFiles => "temp_files",
            CategoryId::SystemdJournal => "systemd_journal",
            CategoryId::SystemdCoredumps => "systemd_coredumps",
            CategoryId::FlatpakUnused => "flatpak_unused",
            CategoryId::ContainerCache => "container_cache",
            CategoryId::Trash => "trash",
        }
    }

    pub fn from_id(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.as_str() == s.trim())
    }

    pub fn title(&self) -> &'static str {
        match self {
            CategoryId::PacmanCache => "Pacman Package Cache",
            CategoryId::AurCache => "AUR Build & Helper Cache",
            CategoryId::OrphanedPackages => "Orphaned Packages",
            CategoryId::UserAppCache => "Application Caches",
            CategoryId::DeveloperCaches => "Developer Toolchain Caches",
            CategoryId::BrowserCache => "Browser Caches",
            CategoryId::Thumbnails => "Thumbnail Cache",
            CategoryId::TempFiles => "Outdated Temporary Files",
            CategoryId::SystemdJournal => "Systemd Journal Logs",
            CategoryId::SystemdCoredumps => "Systemd Crash Coredumps",
            CategoryId::FlatpakUnused => "Flatpak Unused Runtimes & Cache",
            CategoryId::ContainerCache => "Container Build & Layer Cache",
            CategoryId::Trash => "Trash Bin",
        }
    }

    pub fn subtitle(&self) -> &'static str {
        match self {
            CategoryId::PacmanCache => "Old package archives in /var/cache/pacman/pkg while retaining recent versions",
            CategoryId::AurCache => "Cached PKGBUILD builds and archives from yay and paru",
            CategoryId::OrphanedPackages => "Unused dependency packages no longer required by any installed software",
            CategoryId::UserAppCache => "Shader caches, tool caches, and regenerable app data in ~/.cache",
            CategoryId::DeveloperCaches => "Downloaded crate/tarball archives in ~/.cargo/registry/cache, ~/.npm/_cacache, Bun & Gradle",
            CategoryId::BrowserCache => "Disk & GPU caches for Chromium, Brave, Firefox, Zen, and Chrome (sessions untouched)",
            CategoryId::Thumbnails => "Cached image and video preview thumbnails in ~/.cache/thumbnails",
            CategoryId::TempFiles => "Stale user-owned files in /tmp and /var/tmp past the configured age threshold",
            CategoryId::SystemdJournal => "Archived system logs in /var/log/journal exceeding your configured limit",
            CategoryId::SystemdCoredumps => "Archived process crash dumps in /var/lib/systemd/coredump past retention days",
            CategoryId::FlatpakUnused => "Orphaned Flatpak runtimes and ~/.var/app/*/cache directories",
            CategoryId::ContainerCache => "Dangling Podman image layers and Docker BuildKit cache (containers & volumes untouched)",
            CategoryId::Trash => "Files waiting for permanent deletion in ~/.local/share/Trash",
        }
    }

    pub fn icon_name(&self) -> &'static str {
        match self {
            CategoryId::PacmanCache => "package-x-generic-symbolic",
            CategoryId::AurCache => "system-software-install-symbolic",
            CategoryId::OrphanedPackages => "list-remove-all-symbolic",
            CategoryId::UserAppCache => "applications-system-symbolic",
            CategoryId::DeveloperCaches => "applications-development-symbolic",
            CategoryId::BrowserCache => "web-browser-symbolic",
            CategoryId::Thumbnails => "image-x-generic-symbolic",
            CategoryId::TempFiles => "folder-templates-symbolic",
            CategoryId::SystemdJournal => "utilities-terminal-symbolic",
            CategoryId::SystemdCoredumps => "dialog-warning-symbolic",
            CategoryId::FlatpakUnused => "application-x-addon-symbolic",
            CategoryId::ContainerCache => "network-server-symbolic",
            CategoryId::Trash => "user-trash-symbolic",
        }
    }

    pub fn risk_level(&self) -> RiskLevel {
        match self {
            CategoryId::Thumbnails
            | CategoryId::TempFiles
            | CategoryId::AurCache
            | CategoryId::DeveloperCaches => RiskLevel::Safe,
            CategoryId::PacmanCache
            | CategoryId::UserAppCache
            | CategoryId::BrowserCache
            | CategoryId::SystemdJournal
            | CategoryId::SystemdCoredumps
            | CategoryId::FlatpakUnused
            | CategoryId::ContainerCache => RiskLevel::Low,
            CategoryId::OrphanedPackages | CategoryId::Trash => RiskLevel::ConfirmationRequired,
        }
    }

    pub fn requires_confirmation(&self) -> bool {
        matches!(self.risk_level(), RiskLevel::ConfirmationRequired)
    }

    pub fn requires_root(&self) -> bool {
        matches!(
            self,
            CategoryId::PacmanCache
                | CategoryId::OrphanedPackages
                | CategoryId::SystemdJournal
                | CategoryId::SystemdCoredumps
        )
    }

    pub fn is_quick_clean_default(&self) -> bool {
        matches!(
            self,
            CategoryId::AurCache
                | CategoryId::UserAppCache
                | CategoryId::DeveloperCaches
                | CategoryId::BrowserCache
                | CategoryId::Thumbnails
                | CategoryId::TempFiles
        )
    }

    pub fn is_allowed_in_auto_maintenance(&self) -> bool {
        !self.requires_confirmation()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Safe,
    Low,
    ConfirmationRequired,
}

impl RiskLevel {
    pub fn label(&self) -> &'static str {
        match self {
            RiskLevel::Safe => "Safe",
            RiskLevel::Low => "Low Risk",
            RiskLevel::ConfirmationRequired => "Confirm Required",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanItem {
    pub label: String,
    pub path: Option<PathBuf>,
    pub size_bytes: u64,
    pub detail: String,
    pub safe_to_clean: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryScanResult {
    pub category: CategoryId,
    pub available: bool,
    pub requires_root: bool,
    pub requires_confirmation: bool,
    pub reclaimable_bytes: u64,
    pub total_inspected_bytes: u64,
    pub item_count: usize,
    pub items: Vec<ScanItem>,
    pub status_note: String,
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullScanReport {
    pub scanned_at: chrono::DateTime<Utc>,
    pub duration_ms: u64,
    pub categories: Vec<CategoryScanResult>,
    pub total_reclaimable_bytes: u64,
    pub quick_clean_bytes: u64,
    pub deep_clean_bytes: u64,
}

#[derive(Debug, Clone)]
pub enum ScanProgress {
    Started { total_categories: usize },
    Inspecting {
        index: usize,
        total: usize,
        category: CategoryId,
    },
    Completed(FullScanReport),
}

#[derive(Debug, Clone)]
pub enum CleanProgress {
    Started { total_categories: usize, dry_run: bool },
    Cleaning {
        index: usize,
        total: usize,
        category: CategoryId,
    },
    Completed(CleanExecutionReport),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanExecutionReport {
    pub dry_run: bool,
    pub trigger: String,
    pub total_bytes_freed: u64,
    pub total_items_cleaned: usize,
    pub duration_ms: u64,
    pub category_summaries: Vec<CategoryCleanSummary>,
    pub warnings: Vec<String>,
}

pub struct CleanupEngine {
    pub paths: SystemPaths,
    pub env: EnvironmentInfo,
    pub safety: SafetyGuard,
    pub history: HistoryStore,
}

impl CleanupEngine {
    pub fn new(paths: SystemPaths) -> Self {
        let env = EnvironmentInfo::detect(&paths);
        let safety = SafetyGuard::new(paths.clone());
        let history = HistoryStore::new(paths.clone());
        Self {
            paths,
            env,
            safety,
            history,
        }
    }

    /// Scans all 13 cleanup categories, emitting real-time progress events if `on_progress` is supplied.
    pub fn scan_all<F>(&self, config: &AppConfig, mut on_progress: F) -> FullScanReport
    where
        F: FnMut(ScanProgress),
    {
        let start = Instant::now();
        let total = CategoryId::ALL.len();
        on_progress(ScanProgress::Started {
            total_categories: total,
        });

        let mut results = Vec::with_capacity(total);
        for (idx, &category) in CategoryId::ALL.iter().enumerate() {
            on_progress(ScanProgress::Inspecting {
                index: idx + 1,
                total,
                category,
            });
            let res = self.scan_category(category, config);
            results.push(res);
        }

        let total_reclaimable_bytes: u64 = results
            .iter()
            .filter(|r| r.available && r.blocked_reason.is_none())
            .map(|r| r.reclaimable_bytes)
            .sum();

        let quick_clean_bytes: u64 = results
            .iter()
            .filter(|r| {
                r.available
                    && r.blocked_reason.is_none()
                    && r.category.is_quick_clean_default()
                    && (!r.requires_root || self.env.is_root || self.paths.is_sandboxed)
            })
            .map(|r| r.reclaimable_bytes)
            .sum();

        let deep_clean_bytes = total_reclaimable_bytes;

        let report = FullScanReport {
            scanned_at: Utc::now(),
            duration_ms: start.elapsed().as_millis() as u64,
            categories: results,
            total_reclaimable_bytes,
            quick_clean_bytes,
            deep_clean_bytes,
        };
        on_progress(ScanProgress::Completed(report.clone()));
        report
    }

    pub fn scan_category(&self, category: CategoryId, config: &AppConfig) -> CategoryScanResult {
        let mut res = match category {
            CategoryId::PacmanCache => {
                pacman::scan_pacman_cache(&self.paths, &self.env, config.pacman_keep_versions)
            }
            CategoryId::OrphanedPackages => pacman::scan_orphaned_packages(&self.paths, &self.env),
            CategoryId::AurCache => aur::scan_aur_cache(&self.paths, &self.env),
            CategoryId::UserAppCache => user_cache::scan_user_app_cache(&self.paths),
            CategoryId::DeveloperCaches => dev_caches::scan_developer_caches(&self.paths),
            CategoryId::BrowserCache => browsers::scan_browser_caches(&self.paths),
            CategoryId::Thumbnails => thumbnails::scan_thumbnails(&self.paths),
            CategoryId::TempFiles => {
                temp_files::scan_temp_files(&self.paths, config.temp_file_min_age_hours)
            }
            CategoryId::SystemdJournal => {
                journal::scan_journal(&self.paths, &self.env, config.journal_max_size_mb)
            }
            CategoryId::SystemdCoredumps => {
                coredumps::scan_coredumps(&self.paths, &self.env, config.coredump_min_age_days)
            }
            CategoryId::FlatpakUnused => flatpak::scan_flatpak(&self.paths, &self.env),
            CategoryId::ContainerCache => containers::scan_containers(&self.paths, &self.env),
            CategoryId::Trash => trash::scan_trash(&self.paths),
        };

        // Apply user-configured exclusion rules uniformly across all categories
        if !config.excluded_items.is_empty() && !res.items.is_empty() {
            let mut excluded_bytes = 0u64;
            let mut excluded_count = 0usize;
            for item in &mut res.items {
                if item.safe_to_clean && config.is_excluded(&item.label, item.path.as_deref()) {
                    item.safe_to_clean = false;
                    item.detail = format!("Excluded by user rule — {}", item.detail);
                    excluded_bytes = excluded_bytes.saturating_add(item.size_bytes);
                    excluded_count += 1;
                }
            }
            if excluded_count > 0 {
                res.reclaimable_bytes = res.reclaimable_bytes.saturating_sub(excluded_bytes);
                res.item_count = res.items.iter().filter(|i| i.safe_to_clean).count();
                res.status_note = format!(
                    "{} ({excluded_count} excluded)",
                    res.status_note
                );
            }
        }

        res
    }

    /// Executes cleanup (or dry-run simulation) across the selected categories, verifying
    /// safety rules, confirmation flags, and logging every action to audit history.
    pub fn clean_selected<F>(
        &self,
        categories: &BTreeSet<CategoryId>,
        config: &AppConfig,
        dry_run: bool,
        confirmed_high_risk: bool,
        trigger: &str,
        mut on_progress: F,
    ) -> CleanExecutionReport
    where
        F: FnMut(CleanProgress),
    {
        let start = Instant::now();
        let cats: Vec<CategoryId> = categories.iter().copied().collect();
        let total = cats.len();
        on_progress(CleanProgress::Started {
            total_categories: total,
            dry_run,
        });

        let mut total_bytes_freed = 0u64;
        let mut total_items_cleaned = 0usize;
        let mut summaries = Vec::with_capacity(total);
        let mut warnings = Vec::new();

        // Check if multiple root-requiring categories (or coredumps as non-root) can be batched
        // through a single Polkit `pkexec omacleaner-cli privileged-batch` prompt!
        let mut deferred_root_cats: Vec<CategoryId> = Vec::new();
        let can_batch_polkit = !dry_run
            && !self.paths.is_sandboxed
            && !self.env.is_root
            && self.env.has_pkexec
            && PrivilegeRunner::find_cli_binary().is_some();

        let root_cat_count = cats
            .iter()
            .filter(|c| {
                c.requires_root() && (!c.requires_confirmation() || confirmed_high_risk)
            })
            .count();

        let use_batch_polkit = can_batch_polkit
            && (root_cat_count >= 2 || cats.contains(&CategoryId::SystemdCoredumps));

        for (idx, category) in cats.into_iter().enumerate() {
            on_progress(CleanProgress::Cleaning {
                index: idx + 1,
                total,
                category,
            });

            if category.requires_confirmation() && !confirmed_high_risk && !dry_run {
                let msg = format!(
                    "Skipped '{}' because explicit confirmation was not granted.",
                    category.title()
                );
                warnings.push(msg);
                summaries.push(CategoryCleanSummary {
                    category,
                    bytes_freed: 0,
                    items_cleaned: 0,
                    status: "Skipped (confirmation required)".to_string(),
                });
                continue;
            }

            if use_batch_polkit && category.requires_root() {
                // Only batch if scan shows there is actual work to do!
                let pre = self.scan_category(category, config);
                if pre.available && pre.blocked_reason.is_none() && pre.reclaimable_bytes > 0 {
                    deferred_root_cats.push(category);
                    continue;
                }
            }

            let res = self.execute_single_category(category, config, dry_run);
            match res {
                Ok((bytes, items, note)) => {
                    total_bytes_freed = total_bytes_freed.saturating_add(bytes);
                    total_items_cleaned += items;
                    summaries.push(CategoryCleanSummary {
                        category,
                        bytes_freed: bytes,
                        items_cleaned: items,
                        status: note,
                    });
                }
                Err(err) => {
                    let msg = format!("{}: {}", category.title(), err);
                    warnings.push(msg);
                    summaries.push(CategoryCleanSummary {
                        category,
                        bytes_freed: 0,
                        items_cleaned: 0,
                        status: format!("Failed: {err}"),
                    });
                }
            }
        }

        if !deferred_root_cats.is_empty() {
            let csv: String = deferred_root_cats
                .iter()
                .map(|c| c.as_str())
                .collect::<Vec<_>>()
                .join(",");
            let keep_s = config.pacman_keep_versions.to_string();
            let j_s = config.journal_max_size_mb.to_string();
            let cd_s = config.coredump_min_age_days.to_string();
            let mut b_args = vec![
                "--categories",
                csv.as_str(),
                "--pacman-keep",
                keep_s.as_str(),
                "--journal-mb",
                j_s.as_str(),
                "--coredump-days",
                cd_s.as_str(),
            ];
            if confirmed_high_risk {
                b_args.push("--confirm-high-risk");
            }

            match PrivilegeRunner::run_privileged_cli_batch(&b_args) {
                Ok(out) if out.exit_code == 0 => {
                    if let Ok(sub_rep) = serde_json::from_str::<CleanExecutionReport>(&out.stdout) {
                        total_bytes_freed =
                            total_bytes_freed.saturating_add(sub_rep.total_bytes_freed);
                        total_items_cleaned += sub_rep.total_items_cleaned;
                        summaries.extend(sub_rep.category_summaries);
                        warnings.extend(sub_rep.warnings);
                    }
                }
                Ok(out) => {
                    let err_msg = format!(
                        "Privileged maintenance failed (code {}): {}",
                        out.exit_code,
                        out.stderr.trim()
                    );
                    warnings.push(err_msg.clone());
                    for cat in deferred_root_cats {
                        summaries.push(CategoryCleanSummary {
                            category: cat,
                            bytes_freed: 0,
                            items_cleaned: 0,
                            status: err_msg.clone(),
                        });
                    }
                }
                Err(err) => {
                    let err_msg = err.to_string();
                    warnings.push(err_msg.clone());
                    for cat in deferred_root_cats {
                        summaries.push(CategoryCleanSummary {
                            category: cat,
                            bytes_freed: 0,
                            items_cleaned: 0,
                            status: format!("Failed: {err_msg}"),
                        });
                    }
                }
            }
        }

        let duration_ms = start.elapsed().as_millis() as u64;
        let entry = CleanupHistoryEntry {
            id: format!("clean-{}", Utc::now().timestamp_millis()),
            timestamp: Utc::now(),
            trigger: trigger.to_string(),
            dry_run,
            total_bytes_freed,
            total_items_cleaned,
            duration_ms,
            categories: summaries.clone(),
            warnings: warnings.clone(),
        };
        let _ = self.history.record_entry(entry);

        let report = CleanExecutionReport {
            dry_run,
            trigger: trigger.to_string(),
            total_bytes_freed,
            total_items_cleaned,
            duration_ms,
            category_summaries: summaries,
            warnings,
        };
        on_progress(CleanProgress::Completed(report.clone()));
        report
    }

    /// Runs a single category cleanup without recording a duplicate history entry (also used by `privileged-batch`).
    pub fn execute_single_category(
        &self,
        category: CategoryId,
        config: &AppConfig,
        dry_run: bool,
    ) -> anyhow::Result<(u64, usize, String)> {
        // If user exclusions exist for path-based categories, clean item-by-item respecting exclusions
        if !config.excluded_items.is_empty()
            && matches!(
                category,
                CategoryId::AurCache
                    | CategoryId::UserAppCache
                    | CategoryId::BrowserCache
                    | CategoryId::Thumbnails
                    | CategoryId::TempFiles
                    | CategoryId::Trash
            )
        {
            let scan = self.scan_category(category, config);
            if let Some(reason) = scan.blocked_reason {
                anyhow::bail!("{reason}");
            }
            let mut freed = 0u64;
            let mut cleaned = 0usize;
            for item in &scan.items {
                if !item.safe_to_clean {
                    continue;
                }
                if let Some(p) = &item.path {
                    let (b, _) = self.safety.safe_delete_path(p, dry_run)?;
                    freed = freed.saturating_add(b);
                    cleaned += 1;
                }
            }
            return Ok((
                freed,
                cleaned,
                if dry_run {
                    format!("Dry-run: would clean {cleaned} item(s) (exclusions applied)")
                } else {
                    format!("Cleaned {cleaned} item(s) (exclusions applied)")
                },
            ));
        }

        match category {
            CategoryId::PacmanCache => pacman::clean_pacman_cache(
                &self.paths,
                &self.env,
                &self.safety,
                config.pacman_keep_versions,
                dry_run,
            ),
            CategoryId::OrphanedPackages => {
                pacman::clean_orphaned_packages(&self.paths, &self.env, dry_run)
            }
            CategoryId::AurCache => {
                aur::clean_aur_cache(&self.paths, &self.env, &self.safety, dry_run)
            }
            CategoryId::UserAppCache => {
                user_cache::clean_user_app_cache(&self.paths, &self.safety, dry_run)
            }
            CategoryId::DeveloperCaches => dev_caches::clean_developer_caches(
                &self.paths,
                &self.safety,
                |lbl, p| config.is_excluded(lbl, p),
                dry_run,
            ),
            CategoryId::BrowserCache => {
                browsers::clean_browser_caches(&self.paths, &self.safety, dry_run)
            }
            CategoryId::Thumbnails => {
                thumbnails::clean_thumbnails(&self.paths, &self.safety, dry_run)
            }
            CategoryId::TempFiles => temp_files::clean_temp_files(
                &self.paths,
                &self.safety,
                config.temp_file_min_age_hours,
                dry_run,
            ),
            CategoryId::SystemdJournal => journal::clean_journal(
                &self.paths,
                &self.env,
                &self.safety,
                config.journal_max_size_mb,
                dry_run,
            ),
            CategoryId::SystemdCoredumps => coredumps::clean_coredumps(
                &self.paths,
                &self.env,
                &self.safety,
                config.coredump_min_age_days,
                |lbl, p| config.is_excluded(lbl, p),
                dry_run,
            ),
            CategoryId::FlatpakUnused => {
                flatpak::clean_flatpak(&self.paths, &self.env, &self.safety, dry_run)
            }
            CategoryId::ContainerCache => {
                containers::clean_containers(&self.paths, &self.env, dry_run)
            }
            CategoryId::Trash => trash::clean_trash(&self.paths, &self.safety, dry_run),
        }
    }
}

/// Formats byte counts into clean human-readable strings (e.g., `2.41 GB`, `350.0 MB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;

    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
