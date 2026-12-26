use crate::cleaners::{CategoryId, CategoryScanResult, ScanItem};
use crate::env_detect::{list_running_process_names, EnvironmentInfo};
use crate::paths::SystemPaths;
use crate::privilege::PrivilegeRunner;
use crate::safety::{compute_path_size, file_allocated_or_len, SafetyGuard};
use anyhow::{bail, Result};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Parsed Arch Linux `.pkg.tar.{zst,xz,gz}` archive metadata.
#[derive(Debug, Clone)]
struct PkgArchive {
    pkgname: String,
    version: String,
    path: PathBuf,
    sig_path: Option<PathBuf>,
    total_bytes: u64,
}

pub fn scan_pacman_cache(
    paths: &SystemPaths,
    env: &EnvironmentInfo,
    keep_versions: usize,
) -> CategoryScanResult {
    let cache_dir = &paths.pacman_pkg_cache;
    if !cache_dir.exists() && !env.has_pacman {
        return CategoryScanResult {
            category: CategoryId::PacmanCache,
            available: false,
            requires_root: true,
            requires_confirmation: false,
            reclaimable_bytes: 0,
            total_inspected_bytes: 0,
            item_count: 0,
            items: Vec::new(),
            status_note: "Pacman package cache not present on this system".to_string(),
            blocked_reason: None,
        };
    }

    let running = list_running_process_names(paths);
    let locked = paths.pacman_db_lock.exists() || running.contains("pacman");
    let blocked_reason = if locked {
        Some("Pacman database lock (/var/lib/pacman/db.lck) or active transaction detected".to_string())
    } else {
        None
    };

    let (candidates, total_bytes) = find_evictable_pkg_archives(cache_dir, keep_versions.max(1));
    let reclaimable: u64 = candidates.iter().map(|c| c.total_bytes).sum();

    let items: Vec<ScanItem> = candidates
        .iter()
        .map(|pkg| ScanItem {
            label: format!("{} ({})", pkg.pkgname, pkg.version),
            path: Some(pkg.path.clone()),
            size_bytes: pkg.total_bytes,
            detail: format!(
                "Outdated cached package archive (keeping {} latest version(s))",
                keep_versions.max(1)
            ),
            safe_to_clean: blocked_reason.is_none(),
        })
        .collect();

    let status_note = if items.is_empty() {
        format!(
            "Clean — retaining up to {} recent version(s) per package",
            keep_versions.max(1)
        )
    } else {
        format!(
            "{} outdated package archive(s) eligible for removal",
            items.len()
        )
    };

    CategoryScanResult {
        category: CategoryId::PacmanCache,
        available: true,
        requires_root: !paths.is_sandboxed,
        requires_confirmation: false,
        reclaimable_bytes: reclaimable,
        total_inspected_bytes: total_bytes,
        item_count: items.len(),
        items,
        status_note,
        blocked_reason,
    }
}

pub fn clean_pacman_cache(
    paths: &SystemPaths,
    env: &EnvironmentInfo,
    safety: &SafetyGuard,
    keep_versions: usize,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let running = list_running_process_names(paths);
    if paths.pacman_db_lock.exists() || running.contains("pacman") {
        bail!("Pacman is currently locked (/var/lib/pacman/db.lck); aborting cache cleanup safely");
    }

    let keep = keep_versions.clamp(1, 5);
    let (candidates, _) = find_evictable_pkg_archives(&paths.pacman_pkg_cache, keep);
    if candidates.is_empty() {
        return Ok((0, 0, "No outdated package archives to remove".to_string()));
    }

    // Prefer official `paccache` on live Arch/Omarchy systems when available
    if !paths.is_sandboxed && env.has_paccache && !dry_run {
        let before = compute_path_size(&paths.pacman_pkg_cache);
        let keep_arg = format!("-rk{keep}");
        let out = PrivilegeRunner::run_privileged("paccache", &[&keep_arg], &[])?;
        if out.exit_code != 0 {
            bail!(
                "paccache exited with code {}: {}",
                out.exit_code,
                out.stderr.trim()
            );
        }
        // Also prune uninstalled packages keeping 0 or 1? Keep 0 uninstalled old tarballs safely
        let _ = PrivilegeRunner::run_privileged("paccache", &["-ruk0"], &[]);
        let after = compute_path_size(&paths.pacman_pkg_cache);
        let freed = before.saturating_sub(after);
        return Ok((
            freed,
            candidates.len(),
            format!("Cleaned via official paccache (kept {keep} latest versions)"),
        ));
    }

    // Sandbox, dry-run, or direct root fallback without paccache installed
    if !paths.is_sandboxed && !env.is_root && !dry_run {
        bail!(
            "Root privileges or 'pacman-contrib' (paccache + pkexec) required to clean /var/cache/pacman/pkg"
        );
    }

    let mut freed_bytes = 0u64;
    let mut removed_count = 0usize;
    for pkg in &candidates {
        let (b, _) = safety.safe_delete_path(&pkg.path, dry_run)?;
        freed_bytes = freed_bytes.saturating_add(b);
        if let Some(sig) = &pkg.sig_path {
            let (sb, _) = safety.safe_delete_path(sig, dry_run)?;
            freed_bytes = freed_bytes.saturating_add(sb);
        }
        removed_count += 1;
    }

    Ok((
        freed_bytes,
        removed_count,
        if dry_run {
            format!("Dry-run: would prune {removed_count} archive(s)")
        } else {
            format!("Pruned {removed_count} outdated package archive(s) (kept {keep} latest)")
        },
    ))
}

pub fn scan_orphaned_packages(paths: &SystemPaths, env: &EnvironmentInfo) -> CategoryScanResult {
    let running = list_running_process_names(paths);
    let locked = paths.pacman_db_lock.exists() || running.contains("pacman");

    // In sandbox mode, allow reading simulated orphan packages from var/lib/pacman/orphans.mock
    let mock_file = paths.root.join("var/lib/pacman/orphans.mock");
    if paths.is_sandboxed && mock_file.exists() {
        let raw = fs::read_to_string(&mock_file).unwrap_or_default();
        let mut items = Vec::new();
        let mut total_bytes = 0u64;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            // Format: pkgname:bytes
            let mut parts = trimmed.split(':');
            let pkg = parts.next().unwrap_or("").trim();
            let size: u64 = parts.next().and_then(|s| s.trim().parse().ok()).unwrap_or(4 * 1024 * 1024);
            if pkg.is_empty() || SafetyGuard::is_protected_package(pkg) {
                continue;
            }
            total_bytes = total_bytes.saturating_add(size);
            items.push(ScanItem {
                label: pkg.to_string(),
                path: None,
                size_bytes: size,
                detail: "Orphaned dependency (pacman -Qdtq)".to_string(),
                safe_to_clean: !locked,
            });
        }
        return CategoryScanResult {
            category: CategoryId::OrphanedPackages,
            available: true,
            requires_root: false,
            requires_confirmation: true,
            reclaimable_bytes: total_bytes,
            total_inspected_bytes: total_bytes,
            item_count: items.len(),
            items,
            status_note: if locked {
                "Pacman database is currently locked".to_string()
            } else {
                "Orphaned dependencies verified against Omarchy critical shield".to_string()
            },
            blocked_reason: if locked {
                Some("Pacman database lock detected".to_string())
            } else {
                None
            },
        };
    }

    if !env.has_pacman {
        return CategoryScanResult {
            category: CategoryId::OrphanedPackages,
            available: false,
            requires_root: true,
            requires_confirmation: true,
            reclaimable_bytes: 0,
            total_inspected_bytes: 0,
            item_count: 0,
            items: Vec::new(),
            status_note: "Pacman package manager not detected".to_string(),
            blocked_reason: None,
        };
    }

    let Ok(out) = PrivilegeRunner::run_user("pacman", &["-Qdtq"], &[]) else {
        return CategoryScanResult {
            category: CategoryId::OrphanedPackages,
            available: true,
            requires_root: true,
            requires_confirmation: true,
            reclaimable_bytes: 0,
            total_inspected_bytes: 0,
            item_count: 0,
            items: Vec::new(),
            status_note: "Unable to query pacman orphan database".to_string(),
            blocked_reason: None,
        };
    };

    let candidates: Vec<&str> = out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|pkg| !pkg.is_empty() && !SafetyGuard::is_protected_package(pkg))
        .collect();

    let sizes = query_pacman_installed_sizes_batch(&candidates);
    let mut items = Vec::new();
    let mut total_bytes = 0u64;
    for pkg in candidates {
        let size = sizes.get(pkg).copied().unwrap_or(0);
        total_bytes = total_bytes.saturating_add(size);
        items.push(ScanItem {
            label: pkg.to_string(),
            path: None,
            size_bytes: size,
            detail: "Unused dependency package (pacman -Qdtq)".to_string(),
            safe_to_clean: !locked,
        });
    }

    let status_note = if items.is_empty() {
        "No orphaned packages found".to_string()
    } else {
        format!(
            "{} unused dependency package(s) — review before removal",
            items.len()
        )
    };

    CategoryScanResult {
        category: CategoryId::OrphanedPackages,
        available: true,
        requires_root: true,
        requires_confirmation: true,
        reclaimable_bytes: total_bytes,
        total_inspected_bytes: total_bytes,
        item_count: items.len(),
        items,
        status_note,
        blocked_reason: if locked {
            Some("Pacman database lock (/var/lib/pacman/db.lck) is active".to_string())
        } else {
            None
        },
    }
}

pub fn clean_orphaned_packages(
    paths: &SystemPaths,
    env: &EnvironmentInfo,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let scan = scan_orphaned_packages(paths, env);
    if let Some(reason) = scan.blocked_reason {
        bail!("{reason}");
    }
    if scan.items.is_empty() {
        return Ok((0, 0, "No orphaned packages to remove".to_string()));
    }

    let pkg_names: Vec<String> = scan
        .items
        .iter()
        .map(|i| i.label.clone())
        .filter(|name| !SafetyGuard::is_protected_package(name))
        .collect();

    if pkg_names.is_empty() {
        return Ok((0, 0, "All candidate packages are protected".to_string()));
    }

    if dry_run {
        return Ok((
            scan.reclaimable_bytes,
            pkg_names.len(),
            format!("Dry-run: would remove {} orphan package(s)", pkg_names.len()),
        ));
    }

    if paths.is_sandboxed {
        let mock_file = paths.root.join("var/lib/pacman/orphans.mock");
        if mock_file.exists() {
            // Keep only protected entries in mock file
            let raw = fs::read_to_string(&mock_file).unwrap_or_default();
            let remaining: Vec<&str> = raw
                .lines()
                .filter(|line| {
                    let name = line.split(':').next().unwrap_or("").trim();
                    !name.is_empty() && SafetyGuard::is_protected_package(name)
                })
                .collect();
            fs::write(&mock_file, remaining.join("\n"))?;
        }
        return Ok((
            scan.reclaimable_bytes,
            pkg_names.len(),
            format!("Removed {} orphaned package(s) in sandbox", pkg_names.len()),
        ));
    }

    let mut args: Vec<&str> = vec!["-Rns", "--noconfirm"];
    for p in &pkg_names {
        args.push(p.as_str());
    }
    let out = PrivilegeRunner::run_privileged(
        "pacman",
        &args,
        &[("OMARCHY_ALLOW_DIRECT_PACMAN", "1")],
    )?;
    if out.exit_code != 0 {
        bail!(
            "pacman -Rns failed (code {}): {}",
            out.exit_code,
            out.stderr.trim()
        );
    }

    Ok((
        scan.reclaimable_bytes,
        pkg_names.len(),
        format!("Removed {} orphaned package(s) via pacman -Rns", pkg_names.len()),
    ))
}

fn query_pacman_installed_sizes_batch(pkgs: &[&str]) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    if pkgs.is_empty() {
        return map;
    }
    let mut args = Vec::with_capacity(pkgs.len() + 1);
    args.push("-Qi");
    args.extend_from_slice(pkgs);
    let Ok(out) = PrivilegeRunner::run_user("pacman", &args, &[("LC_ALL", "C")]) else {
        return map;
    };

    let mut current_name: Option<String> = None;
    for line in out.stdout.lines() {
        if let Some(rest) = line.strip_prefix("Name") {
            if let Some(val) = rest.split(':').nth(1) {
                current_name = Some(val.trim().to_string());
            }
        } else if let Some(rest) = line.strip_prefix("Installed Size") {
            if let (Some(name), Some(val)) = (current_name.take(), rest.split(':').nth(1)) {
                if let Some(sz) = parse_human_size(val.trim()) {
                    map.insert(name, sz);
                }
            }
        }
    }
    map
}

pub fn parse_human_size(text: &str) -> Option<u64> {
    let mut parts = text.split_whitespace();
    let num: f64 = parts.next()?.replace(',', ".").parse().ok()?;
    let unit = parts.next().unwrap_or("B").to_ascii_uppercase();
    let mult: f64 = match unit.as_str() {
        "KIB" | "KB" | "K" => 1024.0,
        "MIB" | "MB" | "M" => 1024.0 * 1024.0,
        "GIB" | "GB" | "G" => 1024.0 * 1024.0 * 1024.0,
        "TIB" | "TB" | "T" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    Some((num * mult) as u64)
}

fn find_evictable_pkg_archives(cache_dir: &Path, keep_versions: usize) -> (Vec<PkgArchive>, u64) {
    let Ok(rd) = fs::read_dir(cache_dir) else {
        return (Vec::new(), 0);
    };

    let mut grouped: BTreeMap<String, Vec<PkgArchive>> = BTreeMap::new();
    let mut total_inspected = 0u64;

    for entry in rd.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.ends_with(".sig") || fname.starts_with("download-") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }

        let Some((pkgname, version)) = parse_arch_pkg_filename(fname) else {
            continue;
        };

        let mut pkg_bytes = file_allocated_or_len(&meta);
        let candidate_sig = PathBuf::from(format!("{}.sig", path.display()));
        let sig_path = if let Ok(sig_meta) = fs::symlink_metadata(&candidate_sig) {
            pkg_bytes = pkg_bytes.saturating_add(file_allocated_or_len(&sig_meta));
            Some(candidate_sig)
        } else {
            None
        };

        total_inspected = total_inspected.saturating_add(pkg_bytes);
        grouped.entry(pkgname.clone()).or_default().push(PkgArchive {
            pkgname,
            version,
            path,
            sig_path,
            total_bytes: pkg_bytes,
        });
    }

    let mut evictable = Vec::new();
    for (_name, mut versions) in grouped {
        // Sort newest first using ALPM-compatible version comparison
        versions.sort_by(|a, b| compare_alpm_versions(&b.version, &a.version));
        if versions.len() > keep_versions {
            for old in versions.into_iter().skip(keep_versions) {
                evictable.push(old);
            }
        }
    }

    evictable.sort_by_key(|a| std::cmp::Reverse(a.total_bytes));
    (evictable, total_inspected)
}

/// Parses `<pkgname>-<pkgver>-<pkgrel>-<arch>.pkg.tar.{zst,xz,gz,bz2}`
pub fn parse_arch_pkg_filename(filename: &str) -> Option<(String, String)> {
    let stem = filename
        .strip_suffix(".pkg.tar.zst")
        .or_else(|| filename.strip_suffix(".pkg.tar.xz"))
        .or_else(|| filename.strip_suffix(".pkg.tar.gz"))
        .or_else(|| filename.strip_suffix(".pkg.tar.bz2"))
        .or_else(|| filename.strip_suffix(".pkg.tar"))?;

    // Split from right: -<arch>, -<pkgrel>, -<pkgver>, remaining is <pkgname>
    let (before_arch, _arch) = stem.rsplit_once('-')?;
    let (before_rel, pkgrel) = before_arch.rsplit_once('-')?;
    let (pkgname, pkgver) = before_rel.rsplit_once('-')?;
    if pkgname.is_empty() || pkgver.is_empty() || pkgrel.is_empty() {
        return None;
    }
    Some((pkgname.to_string(), format!("{pkgver}-{pkgrel}")))
}

/// ALPM-compatible epoch:pkgver-pkgrel comparator for deterministic package ordering.
pub fn compare_alpm_versions(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (epoch_a, rest_a) = split_epoch(a);
    let (epoch_b, rest_b) = split_epoch(b);
    match epoch_a.cmp(&epoch_b) {
        Ordering::Equal => {}
        ord => return ord,
    }

    let tokens_a = tokenize_version(rest_a);
    let tokens_b = tokenize_version(rest_b);
    for (ta, tb) in tokens_a.iter().zip(tokens_b.iter()) {
        let ord = match (ta, tb) {
            (VerToken::Num(na), VerToken::Num(nb)) => na.cmp(nb),
            (VerToken::Alpha(sa), VerToken::Alpha(sb)) => sa.cmp(sb),
            (VerToken::Num(_), VerToken::Alpha(_)) => Ordering::Greater,
            (VerToken::Alpha(_), VerToken::Num(_)) => Ordering::Less,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    tokens_a.len().cmp(&tokens_b.len())
}

#[derive(Debug, PartialEq, Eq)]
enum VerToken {
    Num(u128),
    Alpha(String),
}

fn split_epoch(v: &str) -> (u64, &str) {
    if let Some((e, rest)) = v.split_once(':') {
        if let Ok(ep) = e.parse::<u64>() {
            return (ep, rest);
        }
    }
    (0, v)
}

fn tokenize_version(s: &str) -> Vec<VerToken> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut is_num: Option<bool> = None;

    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            let digit = ch.is_ascii_digit();
            if let Some(prev_digit) = is_num {
                if prev_digit != digit && !cur.is_empty() {
                    push_token(&mut out, &cur, prev_digit);
                    cur.clear();
                }
            }
            is_num = Some(digit);
            cur.push(ch);
        } else if !cur.is_empty() {
            if let Some(prev_digit) = is_num {
                push_token(&mut out, &cur, prev_digit);
            }
            cur.clear();
            is_num = None;
        }
    }
    if !cur.is_empty() {
        if let Some(prev_digit) = is_num {
            push_token(&mut out, &cur, prev_digit);
        }
    }
    out
}

fn push_token(out: &mut Vec<VerToken>, s: &str, digit: bool) {
    if digit {
        out.push(VerToken::Num(s.parse::<u128>().unwrap_or(0)));
    } else {
        out.push(VerToken::Alpha(s.to_string()));
    }
}
