use crate::cleaners::CategoryId;
use crate::paths::SystemPaths;
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryCleanSummary {
    pub category: CategoryId,
    pub bytes_freed: u64,
    pub items_cleaned: usize,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupHistoryEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub trigger: String, // "Quick Clean", "Deep Clean", "Scheduled Maintenance", "CLI", "Dry Run"
    pub dry_run: bool,
    pub total_bytes_freed: u64,
    pub total_items_cleaned: usize,
    pub duration_ms: u64,
    pub categories: Vec<CategoryCleanSummary>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct HistoryStore {
    paths: SystemPaths,
}

impl HistoryStore {
    pub fn new(paths: SystemPaths) -> Self {
        Self { paths }
    }

    pub fn history_file(&self) -> PathBuf {
        self.paths.app_data_dir().join("history.json")
    }

    pub fn log_file(&self) -> PathBuf {
        self.paths.app_log_dir().join("omacleaner.log")
    }

    pub fn load_entries(&self) -> Vec<CleanupHistoryEntry> {
        let path = self.history_file();
        let Ok(raw) = fs::read_to_string(&path) else {
            return Vec::new();
        };
        serde_json::from_str::<Vec<CleanupHistoryEntry>>(&raw).unwrap_or_default()
    }

    pub fn record_entry(&self, entry: CleanupHistoryEntry) -> Result<()> {
        fs::create_dir_all(self.paths.app_data_dir())?;
        let mut entries = self.load_entries();
        entries.insert(0, entry.clone());
        if entries.len() > 200 {
            entries.truncate(200);
        }
        let serialized = serde_json::to_string_pretty(&entries)?;
        fs::write(self.history_file(), serialized)?;

        let mode_str = if entry.dry_run { "DRY-RUN" } else { "CLEAN" };
        let summary_line = format!(
            "[{}] {} ({}) freed={} bytes items={} duration={}ms warnings={}",
            entry.timestamp.to_rfc3339(),
            mode_str,
            entry.trigger,
            entry.total_bytes_freed,
            entry.total_items_cleaned,
            entry.duration_ms,
            entry.warnings.len()
        );
        self.append_audit_log(&summary_line)?;
        for cat in &entry.categories {
            let detail = format!(
                "  -> category={} freed={} items={} status={}",
                cat.category.as_str(),
                cat.bytes_freed,
                cat.items_cleaned,
                cat.status
            );
            let _ = self.append_audit_log(&detail);
        }
        Ok(())
    }

    pub fn append_audit_log(&self, message: &str) -> Result<()> {
        let log_dir = self.paths.app_log_dir();
        fs::create_dir_all(&log_dir)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log_file())?;
        writeln!(file, "{message}")?;
        Ok(())
    }

    pub fn read_recent_logs(&self, max_lines: usize) -> Vec<String> {
        let Ok(raw) = fs::read_to_string(self.log_file()) else {
            return Vec::new();
        };
        let all: Vec<String> = raw.lines().map(|s| s.to_string()).collect();
        let start = all.len().saturating_sub(max_lines);
        all[start..].to_vec()
    }

    pub fn clear_entries(&self) -> Result<()> {
        if self.history_file().exists() {
            fs::write(self.history_file(), "[]\n")?;
        }
        let _ = self.append_audit_log(&format!(
            "[{}] HISTORY-CLEARED by user",
            Utc::now().to_rfc3339()
        ));
        Ok(())
    }
}
