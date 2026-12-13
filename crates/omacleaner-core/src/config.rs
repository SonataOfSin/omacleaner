use crate::cleaners::CategoryId;
use crate::paths::SystemPaths;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleFrequency {
    Daily,
    Weekly,
    Monthly,
}

impl ScheduleFrequency {
    pub fn as_systemd_calendar(&self) -> &'static str {
        match self {
            ScheduleFrequency::Daily => "daily",
            ScheduleFrequency::Weekly => "weekly",
            ScheduleFrequency::Monthly => "monthly",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            ScheduleFrequency::Daily => "Daily",
            ScheduleFrequency::Weekly => "Weekly",
            ScheduleFrequency::Monthly => "Monthly",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    /// Number of recent package versions to retain in `/var/cache/pacman/pkg`.
    pub pacman_keep_versions: usize,
    /// Target maximum size for systemd journal logs in megabytes (`journalctl --vacuum-size`).
    pub journal_max_size_mb: u64,
    /// Minimum age in hours before temporary files in `/tmp` and `/var/tmp` are eligible for cleanup.
    pub temp_file_min_age_hours: u64,
    /// Minimum file size in megabytes flagged as an "unusually large file" by the Disk Analyzer.
    pub large_file_threshold_mb: u64,
    /// Theme selection (`auto` follows Omarchy's live `colors.toml` or named preset).
    pub theme_preference: String,
    /// Whether scheduled automatic maintenance via `systemd --user` timer is active.
    pub auto_maintenance_enabled: bool,
    /// Schedule cadence for automatic maintenance.
    pub schedule_frequency: ScheduleFrequency,
    /// Low-risk categories explicitly enabled for unattended automatic maintenance.
    /// High-confirmation categories (`orphaned_packages`, `trash`) are strictly rejected here.
    pub auto_clean_categories: BTreeSet<CategoryId>,
    /// User's selected categories for interactive cleanup.
    pub selected_categories: BTreeSet<CategoryId>,
    /// Whether to invoke ClamAV (`clamscan`) alongside the native Rust antivirus engine when installed.
    #[serde(default = "default_true")]
    pub av_use_clamav_when_available: bool,
    /// Whether scheduled automatic maintenance also runs a quick security check.
    #[serde(default = "default_true")]
    pub av_auto_scan_on_maintenance: bool,
    /// SHA-256 hex digests explicitly trusted by the user (excluded from threat detections).
    #[serde(default)]
    pub trusted_sha256_hashes: BTreeSet<String>,
}

fn default_true() -> bool {
    true
}

impl Default for AppConfig {
    fn default() -> Self {
        let mut auto_clean = BTreeSet::new();
        auto_clean.insert(CategoryId::Thumbnails);
        auto_clean.insert(CategoryId::TempFiles);
        auto_clean.insert(CategoryId::UserAppCache);
        auto_clean.insert(CategoryId::AurCache);

        let mut selected = BTreeSet::new();
        selected.insert(CategoryId::PacmanCache);
        selected.insert(CategoryId::AurCache);
        selected.insert(CategoryId::UserAppCache);
        selected.insert(CategoryId::BrowserCache);
        selected.insert(CategoryId::Thumbnails);
        selected.insert(CategoryId::TempFiles);
        selected.insert(CategoryId::SystemdJournal);
        selected.insert(CategoryId::FlatpakUnused);

        Self {
            pacman_keep_versions: 2,
            journal_max_size_mb: 500,
            temp_file_min_age_hours: 48,
            large_file_threshold_mb: 100,
            theme_preference: "auto".to_string(),
            auto_maintenance_enabled: false,
            schedule_frequency: ScheduleFrequency::Weekly,
            auto_clean_categories: auto_clean,
            selected_categories: selected,
            av_use_clamav_when_available: true,
            av_auto_scan_on_maintenance: true,
            trusted_sha256_hashes: BTreeSet::new(),
        }
    }
}

impl AppConfig {
    pub fn config_path(paths: &SystemPaths) -> PathBuf {
        paths.app_config_dir().join("config.json")
    }

    pub fn load(paths: &SystemPaths) -> Self {
        let path = Self::config_path(paths);
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(mut cfg) = serde_json::from_str::<Self>(&raw) {
                cfg.sanitize();
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save(&self, paths: &SystemPaths) -> Result<()> {
        let mut sanitized = self.clone();
        sanitized.sanitize();
        let dir = paths.app_config_dir();
        fs::create_dir_all(&dir)?;
        let path = Self::config_path(paths);
        let json = serde_json::to_string_pretty(&sanitized)?;
        fs::write(path, json)?;
        Ok(())
    }

    /// Enforces safety bounds on configuration values (e.g., never allowing confirmation-required
    /// categories in unattended auto-maintenance, keeping at least 1 Pacman package version, etc.).
    pub fn sanitize(&mut self) {
        self.pacman_keep_versions = self.pacman_keep_versions.clamp(1, 5);
        self.journal_max_size_mb = self.journal_max_size_mb.clamp(50, 10_240);
        self.temp_file_min_age_hours = self.temp_file_min_age_hours.clamp(1, 720);
        self.large_file_threshold_mb = self.large_file_threshold_mb.clamp(10, 10_240);

        // Never allow confirmation-gated categories in unattended automatic maintenance!
        self.auto_clean_categories
            .retain(|cat| cat.is_allowed_in_auto_maintenance());
    }
}
