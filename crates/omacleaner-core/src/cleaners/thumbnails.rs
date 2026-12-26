use crate::cleaners::{CategoryId, CategoryScanResult, ScanItem};
use crate::paths::SystemPaths;
use crate::safety::{compute_path_size, SafetyGuard};
use anyhow::Result;
use std::fs;

const THUMBNAIL_BUCKETS: &[&str] = &["normal", "large", "x-large", "xx-large", "fail"];

pub fn scan_thumbnails(paths: &SystemPaths) -> CategoryScanResult {
    let thumb_root = paths.thumbnails_dir();
    if !thumb_root.exists() {
        return CategoryScanResult {
            category: CategoryId::Thumbnails,
            available: true,
            requires_root: false,
            requires_confirmation: false,
            reclaimable_bytes: 0,
            total_inspected_bytes: 0,
            item_count: 0,
            items: Vec::new(),
            status_note: "Thumbnail cache is empty".to_string(),
            blocked_reason: None,
        };
    }

    let mut items = Vec::new();
    let mut reclaimable = 0u64;

    for bucket in THUMBNAIL_BUCKETS {
        let dir = thumb_root.join(bucket);
        if !dir.exists() {
            continue;
        }
        let size = compute_path_size(&dir);
        if size == 0 {
            continue;
        }
        let file_count = fs::read_dir(&dir).map(|r| r.count()).unwrap_or(0);
        reclaimable = reclaimable.saturating_add(size);
        items.push(ScanItem {
            label: format!("Thumbnails ({bucket})"),
            path: Some(dir),
            size_bytes: size,
            detail: format!("{file_count} cached preview thumbnail file(s) in ~/.cache/thumbnails/{bucket}"),
            safe_to_clean: true,
        });
    }

    // Also inspect any stray PNG files placed directly under ~/.cache/thumbnails
    if let Ok(rd) = fs::read_dir(&thumb_root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                let sz = compute_path_size(&p);
                if sz > 0 {
                    reclaimable = reclaimable.saturating_add(sz);
                    let name = p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("thumbnail")
                        .to_string();
                    items.push(ScanItem {
                        label: name,
                        path: Some(p),
                        size_bytes: sz,
                        detail: "Loose thumbnail preview file".to_string(),
                        safe_to_clean: true,
                    });
                }
            }
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let status_note = if items.is_empty() {
        "Thumbnail cache is clean".to_string()
    } else {
        format!("{} thumbnail bucket(s) ready to clear", items.len())
    };

    CategoryScanResult {
        category: CategoryId::Thumbnails,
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

pub fn clean_thumbnails(
    paths: &SystemPaths,
    safety: &SafetyGuard,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let scan = scan_thumbnails(paths);
    let mut freed = 0u64;
    let mut count = 0usize;

    for item in &scan.items {
        if let Some(p) = &item.path {
            let (b, i) = safety.safe_delete_path(p, dry_run)?;
            freed = freed.saturating_add(b);
            count += i;
        }
    }

    Ok((
        freed,
        count,
        if dry_run {
            format!("Dry-run: would delete {count} thumbnail item(s)")
        } else {
            format!("Cleared {count} cached thumbnail item(s)")
        },
    ))
}
