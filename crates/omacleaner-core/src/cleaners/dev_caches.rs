use crate::cleaners::{CategoryId, CategoryScanResult, ScanItem};
use crate::env_detect::list_running_process_names;
use crate::paths::SystemPaths;
use crate::safety::{compute_path_size, SafetyGuard};
use anyhow::Result;
use std::fs;

pub fn scan_developer_caches(paths: &SystemPaths) -> CategoryScanResult {
    let roots = paths.developer_cache_roots();
    let any_exists = roots.iter().any(|(_, p)| p.exists());
    if !any_exists {
        return CategoryScanResult {
            category: CategoryId::DeveloperCaches,
            available: true,
            requires_root: false,
            requires_confirmation: false,
            reclaimable_bytes: 0,
            total_inspected_bytes: 0,
            item_count: 0,
            items: Vec::new(),
            status_note: "No Cargo, npm, Bun, Gradle, or Composer archive caches present".to_string(),
            blocked_reason: None,
        };
    }

    let running = list_running_process_names(paths);
    let mut items = Vec::new();
    let mut reclaimable = 0u64;
    let mut inspected = 0u64;

    for (group_label, root_dir) in roots {
        if !root_dir.exists() {
            continue;
        }

        let tool_busy = is_tool_running_for_root(group_label, &running);
        let Ok(rd) = fs::read_dir(&root_dir) else {
            continue;
        };

        let mut child_paths = Vec::new();
        let mut group_bytes = 0u64;
        for entry in rd.flatten() {
            let p = entry.path();
            let sz = compute_path_size(&p);
            if sz > 0 {
                group_bytes = group_bytes.saturating_add(sz);
                child_paths.push((p, sz));
            }
        }

        inspected = inspected.saturating_add(group_bytes);
        if group_bytes == 0 {
            continue;
        }

        for (child_path, sz) in child_paths {
            let child_name = child_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("cache-entry");
            if !tool_busy {
                reclaimable = reclaimable.saturating_add(sz);
            }
            items.push(ScanItem {
                label: format!("{group_label}: {child_name}"),
                path: Some(child_path.clone()),
                size_bytes: sz,
                detail: if tool_busy {
                    format!(
                        "Active build tool detected — skipping {} while in use",
                        child_path.display()
                    )
                } else {
                    format!(
                        "Regenerable package tarball/download cache ({})",
                        root_dir.display()
                    )
                },
                safe_to_clean: !tool_busy,
            });
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let safe_count = items.iter().filter(|i| i.safe_to_clean).count();
    let status_note = if items.is_empty() {
        "Developer package manager caches are clean".to_string()
    } else if safe_count == 0 {
        "Paused while Cargo/npm/Gradle build tools are actively running".to_string()
    } else {
        format!("{safe_count} toolchain archive cache item(s) ready to prune")
    };

    CategoryScanResult {
        category: CategoryId::DeveloperCaches,
        available: true,
        requires_root: false,
        requires_confirmation: false,
        reclaimable_bytes: reclaimable,
        total_inspected_bytes: inspected,
        item_count: safe_count,
        items,
        status_note,
        blocked_reason: None,
    }
}

pub fn clean_developer_caches(
    paths: &SystemPaths,
    safety: &SafetyGuard,
    excluded_check: impl Fn(&str, Option<&std::path::Path>) -> bool,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let scan = scan_developer_caches(paths);
    let mut freed = 0u64;
    let mut cleaned = 0usize;

    for item in &scan.items {
        if !item.safe_to_clean {
            continue;
        }
        if excluded_check(&item.label, item.path.as_deref()) {
            continue;
        }
        if let Some(path) = &item.path {
            let (b, _) = safety.safe_delete_path(path, dry_run)?;
            freed = freed.saturating_add(b);
            cleaned += 1;
        }
    }

    Ok((
        freed,
        cleaned,
        if dry_run {
            format!("Dry-run: would prune {cleaned} developer cache item(s)")
        } else {
            format!("Pruned {cleaned} developer toolchain cache item(s)")
        },
    ))
}

fn is_tool_running_for_root(
    group_label: &str,
    running: &std::collections::HashSet<String>,
) -> bool {
    let lower = group_label.to_ascii_lowercase();
    if lower.contains("cargo") {
        running.contains("cargo") || running.contains("rustc")
    } else if lower.contains("npm") {
        running.contains("npm")
    } else if lower.contains("bun") {
        running.contains("bun")
    } else if lower.contains("gradle") {
        running.contains("gradle")
    } else if lower.contains("maven") {
        running.contains("mvn")
    } else {
        false
    }
}
