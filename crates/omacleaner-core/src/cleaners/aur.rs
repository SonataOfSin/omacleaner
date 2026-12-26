use crate::cleaners::{CategoryId, CategoryScanResult, ScanItem};
use crate::env_detect::{list_running_process_names, EnvironmentInfo};
use crate::paths::SystemPaths;
use crate::safety::{compute_path_size, SafetyGuard};
use anyhow::{bail, Result};
use std::fs;

const PRESERVED_AUR_FILES: &[&str] = &["completion.cache", "vcs.json", "config.json"];

pub fn scan_aur_cache(paths: &SystemPaths, env: &EnvironmentInfo) -> CategoryScanResult {
    let helpers = [
        ("yay", paths.cache_dir.join("yay")),
        ("paru", paths.cache_dir.join("paru")),
        ("paru-clone", paths.cache_dir.join("paru/clone")),
    ];

    let any_dir_exists = helpers[..2].iter().any(|(_, p)| p.exists());
    if !any_dir_exists && !env.has_yay && !env.has_paru {
        return CategoryScanResult {
            category: CategoryId::AurCache,
            available: false,
            requires_root: false,
            requires_confirmation: false,
            reclaimable_bytes: 0,
            total_inspected_bytes: 0,
            item_count: 0,
            items: Vec::new(),
            status_note: "No AUR helper caches (yay / paru) found".to_string(),
            blocked_reason: None,
        };
    }

    let running = list_running_process_names(paths);
    let busy = running.contains("yay") || running.contains("paru") || running.contains("makepkg");
    let blocked_reason = if busy {
        Some("AUR build helper (yay / paru / makepkg) is currently running".to_string())
    } else {
        None
    };

    let mut items = Vec::new();
    let mut reclaimable = 0u64;

    for (helper_name, helper_root) in &[
        ("yay", paths.cache_dir.join("yay")),
        ("paru", paths.cache_dir.join("paru")),
    ] {
        let Ok(rd) = fs::read_dir(helper_root) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if PRESERVED_AUR_FILES.contains(&name) {
                continue;
            }
            let size = compute_path_size(&path);
            if size == 0 {
                continue;
            }
            reclaimable = reclaimable.saturating_add(size);
            items.push(ScanItem {
                label: format!("{helper_name}: {name}"),
                path: Some(path),
                size_bytes: size,
                detail: format!("Cached AUR build directory / package archive ({helper_name})"),
                safe_to_clean: !busy,
            });
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let status_note = if items.is_empty() {
        "AUR helper cache is clean".to_string()
    } else {
        format!("{} cached AUR build item(s) in ~/.cache", items.len())
    };

    CategoryScanResult {
        category: CategoryId::AurCache,
        available: true,
        requires_root: false,
        requires_confirmation: false,
        reclaimable_bytes: reclaimable,
        total_inspected_bytes: reclaimable,
        item_count: items.len(),
        items,
        status_note,
        blocked_reason,
    }
}

pub fn clean_aur_cache(
    paths: &SystemPaths,
    env: &EnvironmentInfo,
    safety: &SafetyGuard,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let scan = scan_aur_cache(paths, env);
    if let Some(reason) = scan.blocked_reason {
        bail!("{reason}");
    }

    let mut freed = 0u64;
    let mut count = 0usize;
    for item in &scan.items {
        if let Some(path) = &item.path {
            let (b, _) = safety.safe_delete_path(path, dry_run)?;
            freed = freed.saturating_add(b);
            count += 1;
        }
    }

    Ok((
        freed,
        count,
        if dry_run {
            format!("Dry-run: would clean {count} AUR cache item(s)")
        } else {
            format!("Cleaned {count} AUR build cache item(s)")
        },
    ))
}
