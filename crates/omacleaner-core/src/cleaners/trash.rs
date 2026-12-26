use crate::cleaners::{CategoryId, CategoryScanResult, ScanItem};
use crate::paths::SystemPaths;
use crate::safety::{compute_path_size, SafetyGuard};
use anyhow::Result;
use std::fs;

pub fn scan_trash(paths: &SystemPaths) -> CategoryScanResult {
    let trash_root = paths.trash_dir();
    let files_dir = trash_root.join("files");
    let info_dir = trash_root.join("info");

    if !files_dir.exists() && !info_dir.exists() {
        return CategoryScanResult {
            category: CategoryId::Trash,
            available: true,
            requires_root: false,
            requires_confirmation: true,
            reclaimable_bytes: 0,
            total_inspected_bytes: 0,
            item_count: 0,
            items: Vec::new(),
            status_note: "Trash is empty".to_string(),
            blocked_reason: None,
        };
    }

    let mut items = Vec::new();
    let mut reclaimable = 0u64;

    if let Ok(rd) = fs::read_dir(&files_dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let mut sz = compute_path_size(&path);
            let info_file = info_dir.join(format!("{name}.trashinfo"));
            if info_file.exists() {
                sz = sz.saturating_add(compute_path_size(&info_file));
            }
            reclaimable = reclaimable.saturating_add(sz);
            items.push(ScanItem {
                label: name.to_string(),
                path: Some(path),
                size_bytes: sz,
                detail: "Deleted item in ~/.local/share/Trash (permanent deletion)".to_string(),
                safe_to_clean: true,
            });
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let status_note = if items.is_empty() {
        "Trash is empty".to_string()
    } else {
        format!(
            "{} item(s) in Trash — permanent deletion requires confirmation",
            items.len()
        )
    };

    CategoryScanResult {
        category: CategoryId::Trash,
        available: true,
        requires_root: false,
        requires_confirmation: true,
        reclaimable_bytes: reclaimable,
        total_inspected_bytes: reclaimable,
        item_count: items.len(),
        items,
        status_note,
        blocked_reason: None,
    }
}

pub fn clean_trash(
    paths: &SystemPaths,
    safety: &SafetyGuard,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let trash_root = paths.trash_dir();
    let files_dir = trash_root.join("files");
    let info_dir = trash_root.join("info");

    let mut freed = 0u64;
    let mut count = 0usize;

    for sub in [&files_dir, &info_dir] {
        let Ok(rd) = fs::read_dir(sub) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let (b, _) = safety.safe_delete_path(&p, dry_run)?;
            freed = freed.saturating_add(b);
            if sub == &files_dir {
                count += 1;
            }
        }
    }

    Ok((
        freed,
        count,
        if dry_run {
            format!("Dry-run: would permanently empty {count} Trash item(s)")
        } else {
            format!("Emptied {count} item(s) from Trash")
        },
    ))
}
