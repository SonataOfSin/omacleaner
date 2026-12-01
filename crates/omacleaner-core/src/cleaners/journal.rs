use crate::cleaners::pacman::parse_human_size;
use crate::cleaners::{format_bytes, CategoryId, CategoryScanResult, ScanItem};
use crate::env_detect::EnvironmentInfo;
use crate::paths::SystemPaths;
use crate::privilege::PrivilegeRunner;
use crate::safety::{compute_path_size, SafetyGuard};
use anyhow::{bail, Result};
use std::path::PathBuf;

pub fn scan_journal(
    paths: &SystemPaths,
    env: &EnvironmentInfo,
    max_size_mb: u64,
) -> CategoryScanResult {
    let limit_bytes = max_size_mb.max(50) * 1024 * 1024;

    if !paths.journal_dir.exists() && (!env.has_journalctl || paths.is_sandboxed) {
        return CategoryScanResult {
            category: CategoryId::SystemdJournal,
            available: false,
            requires_root: !paths.is_sandboxed,
            requires_confirmation: false,
            reclaimable_bytes: 0,
            total_inspected_bytes: 0,
            item_count: 0,
            items: Vec::new(),
            status_note: "Persistent systemd journal directory (/var/log/journal) not present"
                .to_string(),
            blocked_reason: None,
        };
    }

    let current_usage = if !paths.is_sandboxed && env.has_journalctl {
        query_journal_disk_usage().unwrap_or_else(|| compute_path_size(&paths.journal_dir))
    } else {
        compute_path_size(&paths.journal_dir)
    };

    let reclaimable = current_usage.saturating_sub(limit_bytes);
    let mut items = Vec::new();

    if paths.is_sandboxed {
        let archived = collect_archived_sandbox_journals(&paths.journal_dir);
        let archived_sum: u64 = archived.iter().map(|(_, sz)| *sz).sum();
        let effective_reclaimable = reclaimable.max(archived_sum);
        for (p, sz) in archived {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("archived.journal")
                .to_string();
            items.push(ScanItem {
                label: name,
                path: Some(p),
                size_bytes: sz,
                detail: "Archived / rotated systemd journal segment".to_string(),
                safe_to_clean: true,
            });
        }
        return CategoryScanResult {
            category: CategoryId::SystemdJournal,
            available: true,
            requires_root: false,
            requires_confirmation: false,
            reclaimable_bytes: effective_reclaimable,
            total_inspected_bytes: current_usage,
            item_count: items.len(),
            items,
            status_note: format!(
                "Using {} (target limit: {} MB)",
                format_bytes(current_usage),
                max_size_mb
            ),
            blocked_reason: None,
        };
    }

    if reclaimable > 0 {
        items.push(ScanItem {
            label: format!("Systemd Journal Vacuum (above {} MB cap)", max_size_mb),
            path: Some(paths.journal_dir.clone()),
            size_bytes: reclaimable,
            detail: format!(
                "Current journal usage is {}; journalctl --vacuum-size={}M will prune archived logs",
                format_bytes(current_usage),
                max_size_mb
            ),
            safe_to_clean: true,
        });
    }

    let status_note = if reclaimable == 0 {
        format!(
            "Within limit — using {} of {} MB cap",
            format_bytes(current_usage),
            max_size_mb
        )
    } else {
        format!(
            "Using {} (exceeds {} MB limit by {})",
            format_bytes(current_usage),
            max_size_mb,
            format_bytes(reclaimable)
        )
    };

    CategoryScanResult {
        category: CategoryId::SystemdJournal,
        available: true,
        requires_root: true,
        requires_confirmation: false,
        reclaimable_bytes: reclaimable,
        total_inspected_bytes: current_usage,
        item_count: items.len(),
        items,
        status_note,
        blocked_reason: None,
    }
}

pub fn clean_journal(
    paths: &SystemPaths,
    env: &EnvironmentInfo,
    safety: &SafetyGuard,
    max_size_mb: u64,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let scan = scan_journal(paths, env, max_size_mb);
    if scan.reclaimable_bytes == 0 {
        return Ok((0, 0, "Journal already within configured size limit".to_string()));
    }

    if paths.is_sandboxed {
        let mut freed = 0u64;
        let mut count = 0usize;
        for item in &scan.items {
            if let Some(p) = &item.path {
                let (b, _) = safety.safe_delete_path(p, dry_run)?;
                freed = freed.saturating_add(b);
                count += 1;
            }
        }
        return Ok((
            freed,
            count,
            if dry_run {
                format!("Dry-run: would vacuum {count} archived journal file(s)")
            } else {
                format!("Vacuumed {count} archived journal file(s)")
            },
        ));
    }

    if dry_run {
        return Ok((
            scan.reclaimable_bytes,
            1,
            format!("Dry-run: would run journalctl --vacuum-size={}M", max_size_mb),
        ));
    }

    let arg = format!("--vacuum-size={}M", max_size_mb.max(50));
    let before = query_journal_disk_usage().unwrap_or(scan.total_inspected_bytes);
    let out = PrivilegeRunner::run_privileged("journalctl", &[&arg], &[])?;
    if out.exit_code != 0 {
        bail!(
            "journalctl {} failed (code {}): {}",
            arg,
            out.exit_code,
            out.stderr.trim()
        );
    }
    let after = query_journal_disk_usage().unwrap_or(before.saturating_sub(scan.reclaimable_bytes));
    let freed = before.saturating_sub(after);

    Ok((
        freed,
        1,
        format!("Vacuumed systemd journal to {} MB limit", max_size_mb),
    ))
}

fn query_journal_disk_usage() -> Option<u64> {
    let out = PrivilegeRunner::run_user("journalctl", &["--disk-usage"], &[("LC_ALL", "C")]).ok()?;
    // Example: "Archived and active journals take up 1.2G in the file system."
    let text = out.stdout.trim();
    let marker = "take up ";
    let idx = text.find(marker)? + marker.len();
    let rest = &text[idx..];
    let token = rest.split_whitespace().next()?;
    parse_journal_token(token)
}

fn parse_journal_token(token: &str) -> Option<u64> {
    let trimmed = token.trim_end_matches('.');
    let split_pos = trimmed.find(|c: char| c.is_ascii_alphabetic())?;
    let (num, unit) = trimmed.split_at(split_pos);
    parse_human_size(&format!("{num} {unit}"))
}

fn collect_archived_sandbox_journals(journal_dir: &PathBuf) -> Vec<(PathBuf, u64)> {
    let mut list = Vec::new();
    for entry in walkdir::WalkDir::new(journal_dir)
        .follow_links(false)
        .max_depth(3)
        .into_iter()
        .flatten()
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        // Archived journals contain `@` before `.journal` or end in `.journal~`
        if (name.contains('@') && name.ends_with(".journal")) || name.ends_with(".journal~") {
            let sz = compute_path_size(p);
            list.push((p.to_path_buf(), sz));
        }
    }
    list
}
