use crate::antivirus::{compute_file_sha256, compute_sha256_hex};
use crate::history::HistoryStore;
use crate::paths::SystemPaths;
use crate::safety::{compute_path_size, file_allocated_or_len, SafetyGuard};
use anyhow::Result;
use chrono::Utc;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageCategorySlice {
    pub name: String,
    pub color_role: String, // "accent", "info", "warning", "success", "danger", "muted"
    pub bytes: u64,
    pub share_percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryUsageEntry {
    pub name: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub share_of_used_percent: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeFileEntry {
    pub name: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub category_hint: String,
}

impl Ord for LargeFileEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.bytes
            .cmp(&other.bytes)
            .then_with(|| self.path.cmp(&other.path))
    }
}

impl PartialOrd for LargeFileEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// A verified regenerable project build directory (e.g. `<project>/target` next to `Cargo.toml`)
/// that has not been touched in `stale_days`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaleBuildArtifact {
    pub project_name: String,
    pub ecosystem: String,
    pub artifact_path: PathBuf,
    pub bytes: u64,
    pub stale_days: u64,
}

/// A cryptographically verified group of byte-for-byte identical files (matching exact byte length,
/// 8 KB head/tail pre-fingerprint, and full FIPS-180-4 SHA-256 digest).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateFileGroup {
    pub sha256: String,
    pub each_bytes: u64,
    pub wasted_bytes: u64,
    pub files: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskAnalysisReport {
    pub mount_target: PathBuf,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub scan_duration_ms: u64,
    pub categories: Vec<StorageCategorySlice>,
    pub largest_directories: Vec<DirectoryUsageEntry>,
    pub largest_files: Vec<LargeFileEntry>,
    #[serde(default)]
    pub stale_build_artifacts: Vec<StaleBuildArtifact>,
    #[serde(default)]
    pub duplicate_groups: Vec<DuplicateFileGroup>,
    #[serde(default)]
    pub total_stale_build_bytes: u64,
    #[serde(default)]
    pub total_duplicate_wasted_bytes: u64,
}

impl DiskAnalysisReport {
    pub fn used_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.used_bytes as f64 / self.total_bytes as f64) * 100.0
        }
    }
}

pub struct DiskAnalyzer {
    paths: SystemPaths,
}

impl DiskAnalyzer {
    pub fn new(paths: SystemPaths) -> Self {
        Self { paths }
    }

    /// Performs a bounded, read-only parallel storage analysis with default stale-build (`14d`)
    /// and duplicate (`5 MB` or `1 MB` in sandbox) thresholds.
    pub fn analyze(&self, large_file_threshold_mb: u64) -> DiskAnalysisReport {
        let dup_mb = if self.paths.is_sandboxed { 1 } else { 5 };
        let stale_days = if self.paths.is_sandboxed { 7 } else { 14 };
        self.analyze_detailed(large_file_threshold_mb, stale_days, dup_mb)
    }

    /// Performs full read-only storage analysis including stale project build artifact discovery
    /// and 3-stage cryptographic SHA-256 duplicate file detection.
    pub fn analyze_detailed(
        &self,
        large_file_threshold_mb: u64,
        stale_build_min_age_days: u64,
        duplicate_min_size_mb: u64,
    ) -> DiskAnalysisReport {
        let start = Instant::now();
        let min_large_bytes = if self.paths.is_sandboxed {
            large_file_threshold_mb.max(1) * 1024 * 1024
        } else {
            large_file_threshold_mb.max(10) * 1024 * 1024
        };
        let min_dup_bytes = if self.paths.is_sandboxed {
            (duplicate_min_size_mb * 1024 * 1024).min(64 * 1024)
        } else {
            duplicate_min_size_mb.max(1) * 1024 * 1024
        };

        let probe_path = if self.paths.home.exists() {
            &self.paths.home
        } else {
            &self.paths.root
        };
        let (mut total_bytes, mut used_bytes, mut available_bytes) =
            statvfs_bytes(probe_path).unwrap_or((0, 0, 0));

        // Enumerate top-level home subdirectories in parallel for immediate responsiveness
        let mut home_children: Vec<PathBuf> = Vec::new();
        if let Ok(rd) = fs::read_dir(&self.paths.home) {
            for entry in rd.flatten() {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.file_type().is_dir() {
                        home_children.push(p);
                    }
                }
            }
        }

        let safety = SafetyGuard::new(self.paths.clone());
        let dir_scans: Vec<DirScanOutcome> = home_children
            .par_iter()
            .map(|dir| {
                scan_tree_bounded(
                    dir,
                    min_large_bytes,
                    min_dup_bytes,
                    stale_build_min_age_days,
                    &safety,
                    6,
                    25_000,
                )
            })
            .collect();

        // Also inspect top-level loose files in $HOME
        let mut loose_home_bytes = 0u64;
        let mut all_large_files: Vec<LargeFileEntry> = Vec::new();
        let mut dup_candidates: Vec<(u64, PathBuf)> = Vec::new();
        if let Ok(rd) = fs::read_dir(&self.paths.home) {
            for entry in rd.flatten() {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.file_type().is_file() {
                        let sz = file_allocated_or_len(&meta);
                        loose_home_bytes = loose_home_bytes.saturating_add(sz);
                        if meta.len() >= min_dup_bytes && !is_hidden_path(&p, &self.paths.home) {
                            dup_candidates.push((meta.len(), p.clone()));
                        }
                        if sz >= min_large_bytes {
                            all_large_files.push(LargeFileEntry {
                                name: p
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("file")
                                    .to_string(),
                                path: p.clone(),
                                bytes: sz,
                                category_hint: classify_file_hint(&p),
                            });
                        }
                    }
                }
            }
        }

        let pacman_bytes = compute_path_size(&self.paths.pacman_pkg_cache);
        let journal_bytes = compute_path_size(&self.paths.journal_dir);
        let coredump_bytes = compute_path_size(&self.paths.coredump_dir);

        // Aggregate category buckets
        let mut caches_bytes = pacman_bytes;
        let mut docs_code_bytes = 0u64;
        let mut downloads_bytes = 0u64;
        let mut media_bytes = 0u64;
        let mut apps_runtimes_bytes = 0u64;
        let mut logs_trash_bytes = journal_bytes.saturating_add(coredump_bytes);
        let mut other_home_bytes = loose_home_bytes;

        let mut dir_entries_raw: Vec<(PathBuf, u64)> = Vec::new();
        if pacman_bytes > 0 {
            dir_entries_raw.push((self.paths.pacman_pkg_cache.clone(), pacman_bytes));
        }
        if journal_bytes > 0 {
            dir_entries_raw.push((self.paths.journal_dir.clone(), journal_bytes));
        }
        if coredump_bytes > 0 {
            dir_entries_raw.push((self.paths.coredump_dir.clone(), coredump_bytes));
        }

        let mut stale_build_artifacts: Vec<StaleBuildArtifact> = Vec::new();

        for outcome in dir_scans {
            let dir = outcome.root;
            let sz = outcome.total_bytes;
            all_large_files.extend(outcome.large_files);
            stale_build_artifacts.extend(outcome.stale_builds);

            let name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            // Only surface user-facing directories (not hidden `.cache`/`.local`/`.config`) for duplicate detection
            if !name.starts_with('.') {
                dup_candidates.extend(outcome.dup_candidates);
            }

            if sz > 0 {
                dir_entries_raw.push((dir.clone(), sz));
            }

            match name.as_str() {
                ".cache" => caches_bytes = caches_bytes.saturating_add(sz),
                "documents" | "projects" | "code" | "repos" | "work" | "workspace" | "desktop"
                | "src" | "dev" => {
                    docs_code_bytes = docs_code_bytes.saturating_add(sz);
                }
                "downloads" => downloads_bytes = downloads_bytes.saturating_add(sz),
                "pictures" | "photos" | "videos" | "movies" | "music" => {
                    media_bytes = media_bytes.saturating_add(sz);
                }
                ".local" => {
                    let trash_sz = compute_path_size(&self.paths.trash_dir());
                    logs_trash_bytes = logs_trash_bytes.saturating_add(trash_sz);
                    apps_runtimes_bytes =
                        apps_runtimes_bytes.saturating_add(sz.saturating_sub(trash_sz));
                }
                ".var" | ".cargo" | ".rustup" | ".npm" | ".nvm" | ".pyenv" | ".docker" | ".bun"
                | ".gradle" => {
                    apps_runtimes_bytes = apps_runtimes_bytes.saturating_add(sz);
                }
                _ => {
                    other_home_bytes = other_home_bytes.saturating_add(sz);
                }
            }
        }

        let scanned_sum = caches_bytes
            .saturating_add(docs_code_bytes)
            .saturating_add(downloads_bytes)
            .saturating_add(media_bytes)
            .saturating_add(apps_runtimes_bytes)
            .saturating_add(logs_trash_bytes)
            .saturating_add(other_home_bytes);

        if self.paths.is_sandboxed && total_bytes == 0 {
            used_bytes = scanned_sum;
            available_bytes = scanned_sum.saturating_mul(2).max(10 * 1024 * 1024 * 1024);
            total_bytes = used_bytes + available_bytes;
        }

        let denom = scanned_sum.max(1) as f64;
        let raw_slices = [
            ("System & App Caches", "accent", caches_bytes),
            ("Documents & Projects", "info", docs_code_bytes),
            ("Downloads", "warning", downloads_bytes),
            ("Media (Photos/Video/Audio)", "success", media_bytes),
            ("Apps, Toolchains & Data", "muted", apps_runtimes_bytes),
            ("Logs & Trash", "danger", logs_trash_bytes),
            ("Other Home Files", "muted", other_home_bytes),
        ];

        let mut categories: Vec<StorageCategorySlice> = raw_slices
            .into_iter()
            .filter(|(_, _, b)| *b > 0)
            .map(|(name, role, bytes)| StorageCategorySlice {
                name: name.to_string(),
                color_role: role.to_string(),
                bytes,
                share_percent: (bytes as f64 / denom) * 100.0,
            })
            .collect();
        categories.sort_by_key(|a| std::cmp::Reverse(a.bytes));

        dir_entries_raw.sort_by_key(|a| std::cmp::Reverse(a.1));
        let used_denom = used_bytes.max(scanned_sum).max(1) as f64;
        let largest_directories: Vec<DirectoryUsageEntry> = dir_entries_raw
            .into_iter()
            .take(12)
            .map(|(path, bytes)| DirectoryUsageEntry {
                name: path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| path.display().to_string()),
                path,
                bytes,
                share_of_used_percent: ((bytes as f64 / used_denom) * 100.0).min(100.0),
            })
            .collect();

        all_large_files.sort_by_key(|a| std::cmp::Reverse(a.bytes));
        all_large_files.truncate(25);

        stale_build_artifacts.sort_by_key(|a| std::cmp::Reverse(a.bytes));
        let total_stale_build_bytes: u64 = stale_build_artifacts.iter().map(|s| s.bytes).sum();
        stale_build_artifacts.truncate(20);

        let mut duplicate_groups = detect_exact_duplicates(dup_candidates);
        let total_duplicate_wasted_bytes: u64 =
            duplicate_groups.iter().map(|g| g.wasted_bytes).sum();
        duplicate_groups.truncate(20);

        DiskAnalysisReport {
            mount_target: probe_path.to_path_buf(),
            total_bytes,
            used_bytes,
            available_bytes,
            scan_duration_ms: start.elapsed().as_millis() as u64,
            categories,
            largest_directories,
            largest_files: all_large_files,
            stale_build_artifacts,
            duplicate_groups,
            total_stale_build_bytes,
            total_duplicate_wasted_bytes,
        }
    }

    /// Explicitly cleans a single verified project build artifact directory (e.g. `<project>/target`),
    /// recording an audit log entry. Never touches source files or non-artifact directories.
    pub fn clean_stale_build_artifact(
        &self,
        artifact_dir: &Path,
        dry_run: bool,
    ) -> Result<(u64, usize, String)> {
        let safety = SafetyGuard::new(self.paths.clone());
        let ecosystem = safety.validate_build_artifact_dir(artifact_dir)?;
        let (bytes, items) = safety.safe_delete_build_artifact(artifact_dir, dry_run)?;
        let history = HistoryStore::new(self.paths.clone());
        let _ = history.append_audit_log(&format!(
            "[{}] {} path={} ecosystem=\"{}\" bytes={} items={}",
            Utc::now().to_rfc3339(),
            if dry_run {
                "DRY-RUN-STALE-BUILD"
            } else {
                "CLEAN-STALE-BUILD"
            },
            artifact_dir.display(),
            ecosystem,
            bytes,
            items
        ));
        Ok((
            bytes,
            items,
            format!(
                "{} {} ({})",
                if dry_run { "Would clean" } else { "Cleaned" },
                artifact_dir.display(),
                ecosystem
            ),
        ))
    }

    /// Safely moves a duplicate user file into Freedesktop Trash (`~/.local/share/Trash`)
    /// so space can be reviewed or restored anytime before emptying Trash.
    pub fn move_duplicate_to_trash(&self, duplicate_path: &Path) -> Result<PathBuf> {
        let safety = SafetyGuard::new(self.paths.clone());
        let dest = safety.move_user_file_to_trash(duplicate_path)?;
        let history = HistoryStore::new(self.paths.clone());
        let _ = history.append_audit_log(&format!(
            "[{}] TRASH-DUPLICATE original={} trash_dest={}",
            Utc::now().to_rfc3339(),
            duplicate_path.display(),
            dest.display()
        ));
        Ok(dest)
    }
}

struct DirScanOutcome {
    root: PathBuf,
    total_bytes: u64,
    large_files: Vec<LargeFileEntry>,
    stale_builds: Vec<StaleBuildArtifact>,
    dup_candidates: Vec<(u64, PathBuf)>,
}

fn scan_tree_bounded(
    root: &Path,
    min_large_file_bytes: u64,
    min_dup_bytes: u64,
    stale_build_min_age_days: u64,
    safety: &SafetyGuard,
    max_depth: usize,
    max_entries: usize,
) -> DirScanOutcome {
    let mut total_bytes = 0u64;
    let mut top_heap: BinaryHeap<Reverse<LargeFileEntry>> = BinaryHeap::new();
    let mut stale_builds: Vec<StaleBuildArtifact> = Vec::new();
    let mut dup_candidates: Vec<(u64, PathBuf)> = Vec::new();
    let mut visited = 0usize;
    let now = SystemTime::now();

    let root_is_hidden = root
        .file_name()
        .and_then(|s| s.to_str())
        .map(|n| n.starts_with('.'))
        .unwrap_or(false);

    // Track artifact directories we already summarized so we don't nest-report `target/debug/...`
    let mut claimed_build_roots: Vec<PathBuf> = Vec::new();

    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .max_depth(max_depth)
        .into_iter()
        .flatten()
    {
        visited += 1;
        if visited > max_entries {
            break;
        }
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };

        if meta.file_type().is_dir() && !root_is_hidden {
            if !claimed_build_roots.iter().any(|r| path.starts_with(r)) {
                if let Ok(ecosystem) = safety.validate_build_artifact_dir(path) {
                    claimed_build_roots.push(path.to_path_buf());
                    let age_days = directory_age_days(path, &meta, now);
                    if age_days >= stale_build_min_age_days {
                        let sz = compute_path_size(path);
                        if sz >= 1024 * 1024 || (sz > 0 && stale_build_min_age_days <= 7) {
                            let project_name = path
                                .parent()
                                .and_then(|p| p.file_name())
                                .and_then(|s| s.to_str())
                                .unwrap_or("project")
                                .to_string();
                            stale_builds.push(StaleBuildArtifact {
                                project_name,
                                ecosystem: ecosystem.to_string(),
                                artifact_path: path.to_path_buf(),
                                bytes: sz,
                                stale_days: age_days,
                            });
                        }
                    }
                }
            }
            continue;
        }

        if meta.file_type().is_file() {
            let sz = file_allocated_or_len(&meta);
            total_bytes = total_bytes.saturating_add(sz);

            // Only consider regular user files outside build artifact trees / `.git` for duplicate detection
            if !root_is_hidden
                && meta.len() >= min_dup_bytes
                && !claimed_build_roots.iter().any(|r| path.starts_with(r))
                && !is_inside_vcs_or_build(path)
            {
                dup_candidates.push((meta.len(), path.to_path_buf()));
            }

            if sz >= min_large_file_bytes {
                let path_buf = path.to_path_buf();
                let item = LargeFileEntry {
                    name: path_buf
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("file")
                        .to_string(),
                    category_hint: classify_file_hint(&path_buf),
                    path: path_buf,
                    bytes: sz,
                };
                top_heap.push(Reverse(item));
                if top_heap.len() > 20 {
                    top_heap.pop();
                }
            }
        }
    }

    let large_files = top_heap.into_iter().map(|Reverse(x)| x).collect();
    DirScanOutcome {
        root: root.to_path_buf(),
        total_bytes,
        large_files,
        stale_builds,
        dup_candidates,
    }
}

fn directory_age_days(dir: &Path, meta: &fs::Metadata, now: SystemTime) -> u64 {
    let mut newest = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    if let Ok(rd) = fs::read_dir(dir) {
        for child in rd.flatten().take(32) {
            if let Ok(cm) = fs::symlink_metadata(child.path()) {
                if let Ok(m) = cm.modified() {
                    if m > newest {
                        newest = m;
                    }
                }
            }
        }
    }
    now.duration_since(newest)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

fn is_hidden_path(path: &Path, home: &Path) -> bool {
    path.strip_prefix(home)
        .unwrap_or(path)
        .components()
        .any(|c| {
            c.as_os_str()
                .to_str()
                .map(|s| s.starts_with('.'))
                .unwrap_or(false)
        })
}

fn is_inside_vcs_or_build(path: &Path) -> bool {
    path.components().any(|c| {
        matches!(
            c.as_os_str().to_str(),
            Some(".git" | "node_modules" | "target" | "__pycache__" | ".venv" | ".next" | ".gradle")
        )
    })
}

/// Three-stage zero-false-positive duplicate detector:
/// 1. Exact logical byte length grouping (0 disk reads for unique sizes)
/// 2. 8 KB (4 KB head + 4 KB tail) quick SHA-256 pre-fingerprint
/// 3. Full streaming FIPS-180-4 SHA-256 digest verification
fn detect_exact_duplicates(candidates: Vec<(u64, PathBuf)>) -> Vec<DuplicateFileGroup> {
    let mut by_size: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();
    for (sz, path) in candidates {
        if sz > 0 {
            by_size.entry(sz).or_default().push(path);
        }
    }

    let size_buckets: Vec<(u64, Vec<PathBuf>)> = by_size
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .collect();

    let mut groups: Vec<DuplicateFileGroup> = size_buckets
        .into_par_iter()
        .flat_map(|(sz, mut paths)| {
            paths.sort();
            paths.dedup();
            if paths.len() < 2 {
                return Vec::new();
            }

            // Stage 2: 8 KB head+tail pre-hash
            let mut by_prehash: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
            for p in paths {
                if let Some(pre) = head_tail_fingerprint(&p, sz) {
                    by_prehash.entry(pre).or_default().push(p);
                }
            }

            // Stage 3: Full SHA-256 verification (capped at 512 MB per file for bounded latency)
            let mut verified_groups = Vec::new();
            for (_pre, pre_matched) in by_prehash {
                if pre_matched.len() < 2 || sz > 512 * 1024 * 1024 {
                    continue;
                }
                let mut by_sha: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
                for p in pre_matched {
                    if let Some(sha) = compute_file_sha256(&p) {
                        by_sha.entry(sha).or_default().push(p);
                    }
                }
                for (sha256, mut files) in by_sha {
                    if files.len() >= 2 {
                        files.sort();
                        let wasted_bytes = sz.saturating_mul((files.len() - 1) as u64);
                        verified_groups.push(DuplicateFileGroup {
                            sha256,
                            each_bytes: sz,
                            wasted_bytes,
                            files,
                        });
                    }
                }
            }
            verified_groups
        })
        .collect();

    groups.sort_by(|a, b| {
        b.wasted_bytes
            .cmp(&a.wasted_bytes)
            .then_with(|| a.sha256.cmp(&b.sha256))
    });
    groups
}

fn head_tail_fingerprint(path: &Path, size: u64) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut buf = Vec::with_capacity(8192);
    if size <= 8192 {
        f.read_to_end(&mut buf).ok()?;
    } else {
        let mut head = [0u8; 4096];
        f.read_exact(&mut head).ok()?;
        buf.extend_from_slice(&head);
        f.seek(SeekFrom::End(-4096)).ok()?;
        let mut tail = [0u8; 4096];
        f.read_exact(&mut tail).ok()?;
        buf.extend_from_slice(&tail);
    }
    Some(compute_sha256_hex(&buf))
}

fn classify_file_hint(path: &Path) -> String {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "iso" | "img" | "qcow2" | "vdi" | "vmdk" => "Disk / VM Image".to_string(),
        "zst" | "xz" | "gz" | "tar" | "zip" | "7z" | "rar" => "Archive / Package".to_string(),
        "mp4" | "mkv" | "mov" | "webm" | "avi" => "Video Media".to_string(),
        "log" | "journal" => "Log File".to_string(),
        "rlib" | "so" | "a" | "o" => "Compiled Artifact".to_string(),
        "gguf" | "safetensors" | "bin" | "onnx" => "AI Model Weights".to_string(),
        _ => "Large File".to_string(),
    }
}

pub fn statvfs_bytes(path: &Path) -> Option<(u64, u64, u64)> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    let total = (stat.f_blocks as u64).saturating_mul(frsize);
    let avail = (stat.f_bavail as u64).saturating_mul(frsize);
    let free_all = (stat.f_bfree as u64).saturating_mul(frsize);
    let used = total.saturating_sub(free_all);
    Some((total, used, avail))
}
