use crate::cleaners::pacman::parse_human_size;
use crate::cleaners::{CategoryId, CategoryScanResult, ScanItem};
use crate::env_detect::EnvironmentInfo;
use crate::paths::SystemPaths;
use crate::privilege::PrivilegeRunner;
use anyhow::Result;
use std::env;
use std::fs;
use std::path::PathBuf;

pub fn scan_containers(paths: &SystemPaths, env_info: &EnvironmentInfo) -> CategoryScanResult {
    let mock_file = paths.root.join("var/lib/containers/prune.mock");
    if paths.is_sandboxed && mock_file.exists() {
        let raw = fs::read_to_string(&mock_file).unwrap_or_default();
        let mut items = Vec::new();
        let mut reclaimable = 0u64;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            // Format: engine:label:bytes
            let parts: Vec<&str> = trimmed.split(':').collect();
            if parts.len() < 3 {
                continue;
            }
            let engine = parts[0].trim();
            let label = parts[1].trim();
            let sz: u64 = parts[2].trim().parse().unwrap_or(0);
            if sz == 0 {
                continue;
            }
            reclaimable = reclaimable.saturating_add(sz);
            items.push(ScanItem {
                label: format!("{engine}: {label}"),
                path: None,
                size_bytes: sz,
                detail: format!(
                    "Unused {engine} build cache / dangling image layer (running/stopped containers & volumes untouched)"
                ),
                safe_to_clean: true,
            });
        }
        let item_count = items.len();
        let status_note = if items.is_empty() {
            "No dangling container layers or build cache".to_string()
        } else {
            format!("{item_count} dangling container cache slice(s) reclaimable")
        };
        return CategoryScanResult {
            category: CategoryId::ContainerCache,
            available: true,
            requires_root: false,
            requires_confirmation: false,
            reclaimable_bytes: reclaimable,
            total_inspected_bytes: reclaimable,
            item_count,
            items,
            status_note,
            blocked_reason: None,
        };
    }

    if !env_info.has_docker && !env_info.has_podman {
        return CategoryScanResult {
            category: CategoryId::ContainerCache,
            available: false,
            requires_root: false,
            requires_confirmation: false,
            reclaimable_bytes: 0,
            total_inspected_bytes: 0,
            item_count: 0,
            items: Vec::new(),
            status_note: "Docker / Podman not installed on this system".to_string(),
            blocked_reason: None,
        };
    }

    let mut items = Vec::new();
    let mut reclaimable = 0u64;

    if !paths.is_sandboxed && env_info.has_podman {
        if let Ok(out) = PrivilegeRunner::run_user(
            "podman",
            &[
                "images",
                "--filter",
                "dangling=true",
                "--format",
                "{{.ID}}\t{{.Size}}",
            ],
            &[("LC_ALL", "C")],
        ) {
            if out.exit_code == 0 {
                for line in out.stdout.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let mut cols = trimmed.split('\t');
                    let id = cols.next().unwrap_or("layer").trim();
                    let sz = cols.next().and_then(parse_human_size).unwrap_or(0);
                    if sz > 0 {
                        reclaimable = reclaimable.saturating_add(sz);
                        items.push(ScanItem {
                            label: format!("Podman Dangling Image ({id})"),
                            path: None,
                            size_bytes: sz,
                            detail: "Untagged dangling Podman image layer (containers & volumes untouched)".to_string(),
                            safe_to_clean: true,
                        });
                    }
                }
            }
        }
    }

    if !paths.is_sandboxed && env_info.has_docker && is_docker_socket_present() {
        if let Ok(out) = PrivilegeRunner::run_user(
            "docker",
            &["system", "df", "--format", "{{.Type}}\t{{.Reclaimable}}"],
            &[("LC_ALL", "C")],
        ) {
            if out.exit_code == 0 {
                for line in out.stdout.lines() {
                    let mut cols = line.split('\t');
                    let kind = cols.next().unwrap_or("").trim();
                    let rec_raw = cols.next().unwrap_or("").trim();
                    // Only consider Build Cache (safe — never touches stopped containers or volumes!)
                    if !kind.eq_ignore_ascii_case("Build Cache") {
                        continue;
                    }
                    // Strip trailing "(100%)"
                    let size_part = rec_raw.split('(').next().unwrap_or(rec_raw).trim();
                    if let Some(sz) = parse_docker_size(size_part) {
                        if sz > 0 {
                            reclaimable = reclaimable.saturating_add(sz);
                            items.push(ScanItem {
                                label: "Docker BuildKit Cache".to_string(),
                                path: None,
                                size_bytes: sz,
                                detail: "Reclaimable Docker builder cache (containers, images & volumes untouched)".to_string(),
                                safe_to_clean: true,
                            });
                        }
                    }
                }
            }
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let status_note = if items.is_empty() {
        "No dangling Podman layers or Docker build cache found".to_string()
    } else {
        format!("{} dangling container cache item(s) reclaimable", items.len())
    };

    CategoryScanResult {
        category: CategoryId::ContainerCache,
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

pub fn clean_containers(
    paths: &SystemPaths,
    env_info: &EnvironmentInfo,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let scan = scan_containers(paths, env_info);
    if !scan.available || scan.items.is_empty() {
        return Ok((0, 0, "No dangling container caches to prune".to_string()));
    }

    if dry_run {
        return Ok((
            scan.reclaimable_bytes,
            scan.items.len(),
            format!(
                "Dry-run: would prune {} dangling container cache item(s)",
                scan.items.len()
            ),
        ));
    }

    if paths.is_sandboxed {
        let mock_file = paths.root.join("var/lib/containers/prune.mock");
        if mock_file.exists() {
            fs::write(&mock_file, "")?;
        }
        return Ok((
            scan.reclaimable_bytes,
            scan.items.len(),
            format!(
                "Pruned {} dangling container cache item(s) in sandbox",
                scan.items.len()
            ),
        ));
    }

    let has_podman_items = scan
        .items
        .iter()
        .any(|i| i.label.starts_with("Podman "));
    let has_docker_items = scan
        .items
        .iter()
        .any(|i| i.label.starts_with("Docker "));

    if has_podman_items && env_info.has_podman {
        let _ = PrivilegeRunner::run_user("podman", &["image", "prune", "-f"], &[]);
    }
    if has_docker_items && env_info.has_docker && is_docker_socket_present() {
        // Strictly prune Docker builder cache ONLY — never containers, images, or volumes!
        let _ = PrivilegeRunner::run_user("docker", DOCKER_PRUNE_ARGS, &[]);
    }

    Ok((
        scan.reclaimable_bytes,
        scan.items.len(),
        format!(
            "Pruned {} container build cache / dangling Podman layer item(s)",
            scan.items.len()
        ),
    ))
}

const DOCKER_PRUNE_ARGS: &[&str] = &["builder", "prune", "-f"];

fn is_docker_socket_present() -> bool {
    if let Ok(rt) = env::var("XDG_RUNTIME_DIR") {
        if PathBuf::from(rt).join("docker.sock").exists() {
            return true;
        }
    }
    PathBuf::from("/var/run/docker.sock").exists() || PathBuf::from("/run/docker.sock").exists()
}

fn parse_docker_size(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed == "0B" || trimmed.is_empty() {
        return Some(0);
    }
    let pos = trimmed.find(|c: char| c.is_ascii_alphabetic())?;
    let (num, unit) = trimmed.split_at(pos);
    parse_human_size(&format!("{} {}", num.trim(), unit.trim()))
}

#[cfg(test)]
mod tests {
    use super::DOCKER_PRUNE_ARGS;

    #[test]
    fn docker_prune_only_touches_builder_cache() {
        assert_eq!(DOCKER_PRUNE_ARGS, &["builder", "prune", "-f"]);
        assert!(!DOCKER_PRUNE_ARGS.contains(&"image"));
        assert!(!DOCKER_PRUNE_ARGS.contains(&"container"));
        assert!(!DOCKER_PRUNE_ARGS.contains(&"volume"));
        assert!(!DOCKER_PRUNE_ARGS.contains(&"system"));
    }
}
