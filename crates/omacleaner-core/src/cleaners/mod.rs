pub mod aur;
pub mod browsers;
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
    BrowserCache,
    Thumbnails,
    TempFiles,
    SystemdJournal,
    FlatpakUnused,
    Trash,
}

impl CategoryId {
    pub const ALL: &'static [CategoryId] = &[
        CategoryId::PacmanCache,
        CategoryId::AurCache,
        CategoryId::OrphanedPackages,
        CategoryId::UserAppCache,
        CategoryId::BrowserCache,
        CategoryId::Thumbnails,
        CategoryId::TempFiles,
        CategoryId::SystemdJournal,
        CategoryId::FlatpakUnused,
        CategoryId::Trash,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            CategoryId::PacmanCache => "pacman_cache",
            CategoryId::AurCache => "aur_cache",
            CategoryId::OrphanedPackages => "orphaned_packages",
            CategoryId::UserAppCache => "user_app_cache",
            CategoryId::BrowserCache => "browser_cache",
            CategoryId::Thumbnails => "thumbnails",
            CategoryId::TempFiles => "temp_files",
            CategoryId::SystemdJournal => "systemd_journal",
            CategoryId::FlatpakUnused => "flatpak_unused",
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
            CategoryId::BrowserCache => "Browser Caches",
            CategoryId::Thumbnails => "Thumbnail Cache",
            CategoryId::TempFiles => "Outdated Temporary Files",
            CategoryId::SystemdJournal => "Systemd Journal Logs",
            CategoryId::FlatpakUnused => "Flatpak Unused Runtimes & Cache",
            CategoryId::Trash => "Trash Bin",
        }
    }

    pub fn subtitle(&self) -> &'static str {
        match self {
            CategoryId::PacmanCache => "Old package archives in /var/cache/pacman/pkg while retaining recent versions",
            CategoryId::AurCache => "Cached PKGBUILD builds and archives from yay and paru",
            CategoryId::OrphanedPackages => "Unused dependency packages no longer required by any installed software",
            CategoryId::UserAppCache => "Shader caches, tool caches, and regenerable app data in ~/.cache",
            CategoryId::BrowserCache => "Disk & GPU caches for Chromium, Brave, Firefox, Zen, and Chrome (sessions untouched)",
            CategoryId::Thumbnails => "Cached image and video preview thumbnails in ~/.cache/thumbnails",
            CategoryId::TempFiles => "Stale user-owned files in /tmp and /var/tmp past the configured age threshold",
            CategoryId::SystemdJournal => "Archived system logs in /var/log/journal exceeding your configured limit",
            CategoryId::FlatpakUnused => "Orphaned Flatpak runtimes and ~/.var/app/*/cache directories",
            CategoryId::Trash => "Files waiting for permanent deletion in ~/.local/share/Trash",
        }
    }

    pub fn icon_name(&self) -> &'static str {
        match self {
            CategoryId::PacmanCache => "package-x-generic-symbolic",
            CategoryId::AurCache => "system-software-install-symbolic",
            CategoryId::OrphanedPackages => "list-remove-all-symbolic",
            CategoryId::UserAppCache => "applications-system-symbolic",
            CategoryId::BrowserCache => "web-browser-symbolic",
            CategoryId::Thumbnails => "image-x-generic-symbolic",
            CategoryId::TempFiles => "folder-templates-symbolic",
            CategoryId::SystemdJournal => "utilities-terminal-symbolic",
            CategoryId::FlatpakUnused => "application-x-addon-symbolic",
            CategoryId::Trash => "user-trash-symbolic",
        }
    }

    pub fn risk_level(&self) -> RiskLevel {
        match self {
            CategoryId::Thumbnails | CategoryId::TempFiles | CategoryId::AurCache => {
                RiskLevel::Safe
            }
            CategoryId::PacmanCache
            | CategoryId::UserAppCache
            | CategoryId::BrowserCache
            | CategoryId::SystemdJournal
            | CategoryId::FlatpakUnused => RiskLevel::Low,
            CategoryId::OrphanedPackages | CategoryId::Trash => RiskLevel::ConfirmationRequired,
        }
    }

    pub fn requires_confirmation(&self) -> bool {
        matches!(self.risk_level(), RiskLevel::ConfirmationRequired)
    }

    pub fn requires_root(&self) -> bool {
        matches!(
            self,
            CategoryId::PacmanCache | CategoryId::OrphanedPackages | CategoryId::SystemdJournal
        )
    }

    pub fn is_quick_clean_default(&self) -> bool {
        matches!(
            self,
            CategoryId::AurCache
                | CategoryId::UserAppCache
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

    /// Scans all 10 cleanup categories, emitting real-time progress events if `on_progress` is supplied.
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
        match category {
            CategoryId::PacmanCache => {
                pacman::scan_pacman_cache(&self.paths, &self.env, config.pacman_keep_versions)
            }
            CategoryId::OrphanedPackages => pacman::scan_orphaned_packages(&self.paths, &self.env),
            CategoryId::AurCache => aur::scan_aur_cache(&self.paths, &self.env),
            CategoryId::UserAppCache => user_cache::scan_user_app_cache(&self.paths),
            CategoryId::BrowserCache => browsers::scan_browser_caches(&self.paths),
            CategoryId::Thumbnails => thumbnails::scan_thumbnails(&self.paths),
            CategoryId::TempFiles => {
                temp_files::scan_temp_files(&self.paths, config.temp_file_min_age_hours)
            }
            CategoryId::SystemdJournal => {
                journal::scan_journal(&self.paths, &self.env, config.journal_max_size_mb)
            }
            CategoryId::FlatpakUnused => flatpak::scan_flatpak(&self.paths, &self.env),
            CategoryId::Trash => trash::scan_trash(&self.paths),
        }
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
                warnings.push(msg.clone());
                summaries.push(CategoryCleanSummary {
                    category,
                    bytes_freed: 0,
                    items_cleaned: 0,
                    status: "Skipped (confirmation required)".to_string(),
                });
                continue;
            }

            let res = match category {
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
                CategoryId::FlatpakUnused => {
                    flatpak::clean_flatpak(&self.paths, &self.env, &self.safety, dry_run)
                }
                CategoryId::Trash => trash::clean_trash(&self.paths, &self.safety, dry_run),
            };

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
