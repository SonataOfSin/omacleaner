use crate::paths::SystemPaths;
use crate::safety::{compute_path_size, file_allocated_or_len};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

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

    /// Performs a bounded, read-only parallel storage analysis without ever deleting or modifying files.
    pub fn analyze(&self, large_file_threshold_mb: u64) -> DiskAnalysisReport {
        let start = Instant::now();
        let min_large_bytes = if self.paths.is_sandboxed {
            // Allow smaller threshold if configured low in tests, otherwise respect MB threshold
            large_file_threshold_mb.max(1) * 1024 * 1024
        } else {
            large_file_threshold_mb.max(10) * 1024 * 1024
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

        let dir_scans: Vec<(PathBuf, u64, Vec<LargeFileEntry>)> = home_children
            .par_iter()
            .map(|dir| scan_tree_bounded(dir, min_large_bytes, 6, 25_000))
            .collect();

        // Also inspect top-level loose files in $HOME
        let mut loose_home_bytes = 0u64;
        let mut all_large_files: Vec<LargeFileEntry> = Vec::new();
        if let Ok(rd) = fs::read_dir(&self.paths.home) {
            for entry in rd.flatten() {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.file_type().is_file() {
                        let sz = file_allocated_or_len(&meta);
                        loose_home_bytes = loose_home_bytes.saturating_add(sz);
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

        // Aggregate category buckets
        let mut caches_bytes = pacman_bytes;
        let mut docs_code_bytes = 0u64;
        let mut downloads_bytes = 0u64;
        let mut media_bytes = 0u64;
        let mut apps_runtimes_bytes = 0u64;
        let mut logs_trash_bytes = journal_bytes;
        let mut other_home_bytes = loose_home_bytes;

        let mut dir_entries_raw: Vec<(PathBuf, u64)> = Vec::new();
        if pacman_bytes > 0 {
            dir_entries_raw.push((self.paths.pacman_pkg_cache.clone(), pacman_bytes));
        }
        if journal_bytes > 0 {
            dir_entries_raw.push((self.paths.journal_dir.clone(), journal_bytes));
        }

        for (dir, sz, large_list) in dir_scans {
            all_large_files.extend(large_list);
            if sz > 0 {
                dir_entries_raw.push((dir.clone(), sz));
            }
            let name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            match name.as_str() {
                ".cache" => caches_bytes = caches_bytes.saturating_add(sz),
                "documents" | "projects" | "code" | "repos" | "work" | "workspace" | "desktop" => {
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
                ".var" | ".cargo" | ".rustup" | ".npm" | ".nvm" | ".pyenv" | ".docker" => {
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

        if self.paths.is_sandboxed {
            // In sandbox tests, report deterministic capacity proportional to sandbox contents if desired,
            // while still preserving real statvfs availability if larger.
            if total_bytes == 0 {
                used_bytes = scanned_sum;
                available_bytes = scanned_sum.saturating_mul(2).max(10 * 1024 * 1024 * 1024);
                total_bytes = used_bytes + available_bytes;
            }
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
        categories.sort_by(|a, b| b.bytes.cmp(&a.bytes));

        dir_entries_raw.sort_by(|a, b| b.1.cmp(&a.1));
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

        all_large_files.sort_by(|a, b| b.bytes.cmp(&a.bytes));
        all_large_files.truncate(25);

        DiskAnalysisReport {
            mount_target: probe_path.to_path_buf(),
            total_bytes,
            used_bytes,
            available_bytes,
            scan_duration_ms: start.elapsed().as_millis() as u64,
            categories,
            largest_directories,
            largest_files: all_large_files,
        }
    }
}

fn scan_tree_bounded(
    root: &Path,
    min_large_file_bytes: u64,
    max_depth: usize,
    max_entries: usize,
) -> (PathBuf, u64, Vec<LargeFileEntry>) {
    let mut total_bytes = 0u64;
    let mut top_heap: BinaryHeap<Reverse<LargeFileEntry>> = BinaryHeap::new();
    let mut visited = 0usize;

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
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.file_type().is_file() {
            let sz = file_allocated_or_len(&meta);
            total_bytes = total_bytes.saturating_add(sz);
            if sz >= min_large_file_bytes {
                let path = entry.path().to_path_buf();
                let item = LargeFileEntry {
                    name: path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("file")
                        .to_string(),
                    category_hint: classify_file_hint(&path),
                    path,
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
    (root.to_path_buf(), total_bytes, large_files)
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

fn statvfs_bytes(path: &Path) -> Option<(u64, u64, u64)> {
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
