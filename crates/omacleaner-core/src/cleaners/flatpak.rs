use crate::cleaners::pacman::parse_human_size;
use crate::cleaners::{CategoryId, CategoryScanResult, ScanItem};
use crate::env_detect::EnvironmentInfo;
use crate::paths::SystemPaths;
use crate::privilege::PrivilegeRunner;
use crate::safety::{compute_path_size, SafetyGuard};
use anyhow::Result;
use std::fs;

pub fn scan_flatpak(paths: &SystemPaths, env: &EnvironmentInfo) -> CategoryScanResult {
    let app_dir = &paths.flatpak_user_app_dir;
    if !env.has_flatpak && !app_dir.exists() {
        return CategoryScanResult {
            category: CategoryId::FlatpakUnused,
            available: false,
            requires_root: false,
            requires_confirmation: false,
            reclaimable_bytes: 0,
            total_inspected_bytes: 0,
            item_count: 0,
            items: Vec::new(),
            status_note: "Flatpak is not installed on this system".to_string(),
            blocked_reason: None,
        };
    }

    let mut items = Vec::new();
    let mut reclaimable = 0u64;

    // 1. Inspect per-app Flatpak caches (~/.var/app/<app-id>/cache/*) — never touching data/ or config/
    if let Ok(rd) = fs::read_dir(app_dir) {
        for entry in rd.flatten() {
            let app_path = entry.path();
            let Some(app_id) = app_path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let cache_sub = app_path.join("cache");
            if !cache_sub.is_dir() {
                continue;
            }
            let Ok(cache_entries) = fs::read_dir(&cache_sub) else {
                continue;
            };
            for sub in cache_entries.flatten() {
                let sub_path = sub.path();
                let sz = compute_path_size(&sub_path);
                if sz == 0 {
                    continue;
                }
                let sub_name = sub_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("cache");
                reclaimable = reclaimable.saturating_add(sz);
                items.push(ScanItem {
                    label: format!("Flatpak Cache: {app_id}/{sub_name}"),
                    path: Some(sub_path),
                    size_bytes: sz,
                    detail: format!("Sandboxed app cache inside ~/.var/app/{app_id}/cache"),
                    safe_to_clean: true,
                });
            }
        }
    }

    // 2. Query unused Flatpak runtimes via `flatpak list --unused` when flatpak binary is installed
    if !paths.is_sandboxed && env.has_flatpak {
        if let Ok(out) = PrivilegeRunner::run_user(
            "flatpak",
            &["list", "--unused", "--columns=application,branch,size"],
            &[("LC_ALL", "C")],
        ) {
            if out.exit_code == 0 {
                for line in out.stdout.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let cols: Vec<&str> = trimmed.split('\t').collect();
                    let runtime_id = cols.first().copied().unwrap_or(trimmed).trim();
                    let branch = cols.get(1).copied().unwrap_or("").trim();
                    let sz = cols
                        .get(2)
                        .and_then(|s| parse_human_size(s))
                        .unwrap_or(120 * 1024 * 1024);
                    reclaimable = reclaimable.saturating_add(sz);
                    items.push(ScanItem {
                        label: if branch.is_empty() {
                            format!("Unused Runtime: {runtime_id}")
                        } else {
                            format!("Unused Runtime: {runtime_id} ({branch})")
                        },
                        path: None,
                        size_bytes: sz,
                        detail: "Orphaned Flatpak runtime (flatpak uninstall --unused)".to_string(),
                        safe_to_clean: true,
                    });
                }
            }
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let status_note = if items.is_empty() {
        "No unused Flatpak runtimes or app caches found".to_string()
    } else {
        format!("{} Flatpak runtime / cache item(s) reclaimable", items.len())
    };

    CategoryScanResult {
        category: CategoryId::FlatpakUnused,
        available: true,
        requires_root: false,
        requires_confirmation: false,
        reclaimable_bytes: reclaimable,
        total_inspected_bytes: reclaimable,
        item_count: items.len(),
        items,
        status_note,
        blocked_reason: None,
    }
}

pub fn clean_flatpak(
    paths: &SystemPaths,
    env: &EnvironmentInfo,
    safety: &SafetyGuard,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let scan = scan_flatpak(paths, env);
    if !scan.available || scan.items.is_empty() {
        return Ok((0, 0, "Nothing to clean for Flatpak".to_string()));
    }

    let mut freed = 0u64;
    let mut cleaned = 0usize;
    let mut has_unused_runtimes = false;
    let mut runtime_est_bytes = 0u64;

    for item in &scan.items {
        if let Some(path) = &item.path {
            let (b, _) = safety.safe_delete_path(path, dry_run)?;
            freed = freed.saturating_add(b);
            cleaned += 1;
        } else {
            has_unused_runtimes = true;
            runtime_est_bytes = runtime_est_bytes.saturating_add(item.size_bytes);
            cleaned += 1;
        }
    }

    if has_unused_runtimes && !paths.is_sandboxed && env.has_flatpak && !dry_run {
        let out = PrivilegeRunner::run_user(
            "flatpak",
            &["uninstall", "--unused", "-y", "--noninteractive"],
            &[],
        )?;
        if out.exit_code == 0 {
            freed = freed.saturating_add(runtime_est_bytes);
        }
    } else if has_unused_runtimes && dry_run {
        freed = freed.saturating_add(runtime_est_bytes);
    }

    Ok((
        freed,
        cleaned,
        if dry_run {
            format!("Dry-run: would clean {cleaned} Flatpak item(s)")
        } else {
            format!("Cleaned {cleaned} Flatpak cache & unused runtime item(s)")
        },
    ))
}
