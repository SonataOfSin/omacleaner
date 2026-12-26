use crate::cleaners::{CategoryId, CategoryScanResult, ScanItem};
use crate::paths::SystemPaths;
use crate::safety::{compute_path_size, SafetyGuard};
use anyhow::Result;
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const PROTECTED_TMP_PREFIXES: &[&str] = &[
    ".X11-unix",
    ".XIM-unix",
    ".ICE-unix",
    ".font-unix",
    ".Test-unix",
    "systemd-private-",
    "hypr",
    "wayland-",
    "pipewire-",
    "pulse-",
    "tmux-",
    "ssh-",
    "nvim.",
    "dbus-",
    "sddm-",
    "runtime-",
    "omarchy-",
];

pub fn scan_temp_files(paths: &SystemPaths, min_age_hours: u64) -> CategoryScanResult {
    let current_uid = unsafe { libc::geteuid() };
    let age_threshold = Duration::from_secs(min_age_hours.max(1) * 3600);
    let now = SystemTime::now();
    let open_files = collect_current_user_open_files(paths);

    let mut items = Vec::new();
    let mut reclaimable = 0u64;
    let mut total_inspected = 0u64;

    for tmp_root in [&paths.tmp_dir, &paths.var_tmp_dir] {
        let Ok(rd) = fs::read_dir(tmp_root) else {
            continue;
        };

        for entry in rd.flatten() {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };

            if PROTECTED_TMP_PREFIXES.iter().any(|p| fname.starts_with(p))
                || fname.ends_with(".lock")
                || fname.ends_with(".sock")
                || fname.ends_with(".pid")
            {
                continue;
            }

            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };

            // Only touch files owned by the active user (unless sandboxed test root)
            if !paths.is_sandboxed && meta.uid() != current_uid {
                continue;
            }

            let ft = meta.file_type();
            if ft.is_socket() || ft.is_fifo() || ft.is_block_device() || ft.is_char_device() {
                continue;
            }

            let size = compute_path_size(&path);
            total_inspected = total_inspected.saturating_add(size);
            if size == 0 {
                continue;
            }

            if !is_older_than(&path, &meta, now, age_threshold) {
                continue;
            }

            if is_path_or_child_open(&path, &open_files) {
                continue;
            }

            reclaimable = reclaimable.saturating_add(size);
            items.push(ScanItem {
                label: fname.to_string(),
                path: Some(path.clone()),
                size_bytes: size,
                detail: format!(
                    "Stale temporary entry in {} (unused for >{}h)",
                    tmp_root.display(),
                    min_age_hours.max(1)
                ),
                safe_to_clean: true,
            });
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let status_note = if items.is_empty() {
        format!(
            "No stale user temp files older than {}h",
            min_age_hours.max(1)
        )
    } else {
        format!(
            "{} stale temporary item(s) older than {}h",
            items.len(),
            min_age_hours.max(1)
        )
    };

    CategoryScanResult {
        category: CategoryId::TempFiles,
        available: true,
        requires_root: false,
        requires_confirmation: false,
        reclaimable_bytes: reclaimable,
        total_inspected_bytes: total_inspected,
        item_count: items.len(),
        items,
        status_note,
        blocked_reason: None,
    }
}

pub fn clean_temp_files(
    paths: &SystemPaths,
    safety: &SafetyGuard,
    min_age_hours: u64,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let scan = scan_temp_files(paths, min_age_hours);
    let mut freed = 0u64;
    let mut cleaned = 0usize;

    for item in &scan.items {
        if !item.safe_to_clean {
            continue;
        }
        if let Some(p) = &item.path {
            let (b, _) = safety.safe_delete_path(p, dry_run)?;
            freed = freed.saturating_add(b);
            cleaned += 1;
        }
    }

    Ok((
        freed,
        cleaned,
        if dry_run {
            format!("Dry-run: would remove {cleaned} stale temporary item(s)")
        } else {
            format!("Removed {cleaned} stale temporary item(s)")
        },
    ))
}

fn is_older_than(
    path: &Path,
    meta: &fs::Metadata,
    now: SystemTime,
    min_age: Duration,
) -> bool {
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    let Ok(elapsed) = now.duration_since(mtime) else {
        return false;
    };
    if elapsed < min_age {
        return false;
    }

    // If directory, verify none of its immediate children were modified recently or are sockets
    if meta.is_dir() {
        if let Ok(rd) = fs::read_dir(path) {
            for child in rd.flatten().take(128) {
                let Ok(cm) = fs::symlink_metadata(child.path()) else {
                    continue;
                };
                if cm.file_type().is_socket() || cm.file_type().is_fifo() {
                    return false;
                }
                if let Ok(cm_time) = cm.modified() {
                    if let Ok(ce) = now.duration_since(cm_time) {
                        if ce < min_age {
                            return false;
                        }
                    } else {
                        return false;
                    }
                }
            }
        }
    }

    true
}

fn collect_current_user_open_files(paths: &SystemPaths) -> HashSet<PathBuf> {
    let mut set = HashSet::new();
    if paths.is_sandboxed {
        return set;
    }
    let Ok(proc_rd) = fs::read_dir("/proc") else {
        return set;
    };
    for entry in proc_rd.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if !s.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten().take(64) {
            if let Ok(target) = fs::read_link(fd.path()) {
                if target.starts_with("/tmp") || target.starts_with("/var/tmp") {
                    set.insert(target);
                }
            }
        }
    }
    set
}

fn is_path_or_child_open(path: &Path, open_files: &HashSet<PathBuf>) -> bool {
    open_files
        .iter()
        .any(|open| open == path || open.starts_with(path))
}
