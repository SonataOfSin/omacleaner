use crate::cleaners::{CategoryId, CategoryScanResult, ScanItem};
use crate::env_detect::EnvironmentInfo;
use crate::paths::SystemPaths;
use crate::safety::{compute_path_size, SafetyGuard};
use anyhow::{bail, Result};
use std::fs;
use std::time::{Duration, SystemTime};

pub fn scan_coredumps(
    paths: &SystemPaths,
    env: &EnvironmentInfo,
    min_age_days: u64,
) -> CategoryScanResult {
    let dir = &paths.coredump_dir;
    if !dir.exists() && (!env.has_coredumpctl || paths.is_sandboxed) {
        return CategoryScanResult {
            category: CategoryId::SystemdCoredumps,
            available: false,
            requires_root: !paths.is_sandboxed,
            requires_confirmation: false,
            reclaimable_bytes: 0,
            total_inspected_bytes: 0,
            item_count: 0,
            items: Vec::new(),
            status_note: "Systemd coredump directory (/var/lib/systemd/coredump) not present"
                .to_string(),
            blocked_reason: None,
        };
    }

    let now = SystemTime::now();
    let min_age = Duration::from_secs(min_age_days * 86_400);
    let mut items = Vec::new();
    let mut reclaimable = 0u64;
    let mut inspected = 0u64;

    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if fname.starts_with('.') {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            if !is_coredump_filename(fname) {
                continue;
            }

            let sz = compute_path_size(&path);
            inspected = inspected.saturating_add(sz);
            if sz == 0 {
                continue;
            }

            let eligible = if min_age_days == 0 {
                true
            } else {
                meta.modified()
                    .ok()
                    .and_then(|m| now.duration_since(m).ok())
                    .map(|elapsed| elapsed >= min_age)
                    .unwrap_or(false)
            };

            if eligible {
                reclaimable = reclaimable.saturating_add(sz);
                items.push(ScanItem {
                    label: fname.to_string(),
                    path: Some(path),
                    size_bytes: sz,
                    detail: if min_age_days == 0 {
                        "Archived systemd crash dump".to_string()
                    } else {
                        format!("Archived systemd crash dump (older than {min_age_days}d)")
                    },
                    safe_to_clean: true,
                });
            }
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let status_note = if items.is_empty() {
        if inspected > 0 && min_age_days > 0 {
            format!("No crash dumps older than {min_age_days} day(s)")
        } else {
            "No archived crash core dumps found".to_string()
        }
    } else {
        format!("{} archived crash core dump(s) reclaimable", items.len())
    };

    CategoryScanResult {
        category: CategoryId::SystemdCoredumps,
        available: true,
        requires_root: !paths.is_sandboxed,
        requires_confirmation: false,
        reclaimable_bytes: reclaimable,
        total_inspected_bytes: inspected,
        item_count: items.len(),
        items,
        status_note,
        blocked_reason: None,
    }
}

pub fn clean_coredumps(
    paths: &SystemPaths,
    env: &EnvironmentInfo,
    safety: &SafetyGuard,
    min_age_days: u64,
    excluded_check: impl Fn(&str, Option<&std::path::Path>) -> bool,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let scan = scan_coredumps(paths, env, min_age_days);
    if scan.items.is_empty() {
        return Ok((0, 0, "No crash core dumps to remove".to_string()));
    }

    if !paths.is_sandboxed && !env.is_root && !dry_run {
        bail!("Root authorization via Polkit is required to clean /var/lib/systemd/coredump");
    }

    let mut freed = 0u64;
    let mut cleaned = 0usize;
    for item in &scan.items {
        if excluded_check(&item.label, item.path.as_deref()) {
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
            format!("Dry-run: would remove {cleaned} systemd coredump archive(s)")
        } else {
            format!("Removed {cleaned} archived systemd crash dump(s)")
        },
    ))
}

fn is_coredump_filename(fname: &str) -> bool {
    fname.starts_with("core.")
        || fname.ends_with(".coredump")
        || fname.contains(".coredump.")
        || (fname.contains("core")
            && (fname.ends_with(".zst") || fname.ends_with(".lz4") || fname.ends_with(".xz")))
}
