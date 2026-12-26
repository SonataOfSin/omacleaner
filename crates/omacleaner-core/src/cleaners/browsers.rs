use crate::cleaners::{CategoryId, CategoryScanResult, ScanItem};
use crate::env_detect::list_running_process_names;
use crate::paths::SystemPaths;
use crate::safety::{compute_path_size, SafetyGuard};
use anyhow::Result;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Top-level directory names under `~/.cache` belonging to browsers so `user_cache` does not double-count them.
pub const BROWSER_TOP_CACHE_DIRS: &[&str] = &[
    "chromium",
    "BraveSoftware",
    "google-chrome",
    "mozilla",
    "zen",
    "librewolf",
    "vivaldi",
    "thorium",
];

struct BrowserSpec {
    display_name: &'static str,
    rel_cache_root: &'static str,
    process_names: &'static [&'static str],
    engine: BrowserEngine,
}

#[derive(Clone, Copy)]
enum BrowserEngine {
    ChromiumFamily,
    GeckoFamily,
}

const BROWSER_SPECS: &[BrowserSpec] = &[
    BrowserSpec {
        display_name: "Chromium",
        rel_cache_root: "chromium",
        process_names: &["chromium", "chromium-browser"],
        engine: BrowserEngine::ChromiumFamily,
    },
    BrowserSpec {
        display_name: "Brave Browser",
        rel_cache_root: "BraveSoftware/Brave-Browser",
        process_names: &["brave", "brave-browser"],
        engine: BrowserEngine::ChromiumFamily,
    },
    BrowserSpec {
        display_name: "Google Chrome",
        rel_cache_root: "google-chrome",
        process_names: &["chrome", "google-chrome", "google-chrome-stable"],
        engine: BrowserEngine::ChromiumFamily,
    },
    BrowserSpec {
        display_name: "Vivaldi",
        rel_cache_root: "vivaldi",
        process_names: &["vivaldi", "vivaldi-bin"],
        engine: BrowserEngine::ChromiumFamily,
    },
    BrowserSpec {
        display_name: "Thorium",
        rel_cache_root: "thorium",
        process_names: &["thorium", "thorium-browser"],
        engine: BrowserEngine::ChromiumFamily,
    },
    BrowserSpec {
        display_name: "Firefox",
        rel_cache_root: "mozilla/firefox",
        process_names: &["firefox", "firefox-bin"],
        engine: BrowserEngine::GeckoFamily,
    },
    BrowserSpec {
        display_name: "Zen Browser",
        rel_cache_root: "zen",
        process_names: &["zen", "zen-bin"],
        engine: BrowserEngine::GeckoFamily,
    },
    BrowserSpec {
        display_name: "LibreWolf",
        rel_cache_root: "librewolf",
        process_names: &["librewolf", "librewolf-bin"],
        engine: BrowserEngine::GeckoFamily,
    },
];

pub fn scan_browser_caches(paths: &SystemPaths) -> CategoryScanResult {
    let running = list_running_process_names(paths);
    let mut items = Vec::new();
    let mut reclaimable = 0u64;
    let mut total_inspected = 0u64;
    let mut skipped_running = Vec::new();
    let mut detected_browsers = 0usize;

    for spec in BROWSER_SPECS {
        let root = paths.cache_dir.join(spec.rel_cache_root);
        if !root.exists() {
            continue;
        }
        detected_browsers += 1;

        let is_running = is_browser_running(spec, &running);
        if is_running {
            skipped_running.push(spec.display_name);
        }

        let sub_targets = collect_browser_cache_subdirs(&root, spec.engine);
        for target in sub_targets {
            let size = compute_path_size(&target);
            total_inspected = total_inspected.saturating_add(size);
            if size == 0 {
                continue;
            }
            if !is_running {
                reclaimable = reclaimable.saturating_add(size);
            }
            let rel_display = target
                .strip_prefix(&paths.cache_dir)
                .unwrap_or(&target)
                .display()
                .to_string();
            items.push(ScanItem {
                label: format!("{} ({})", spec.display_name, rel_display),
                path: Some(target),
                size_bytes: size,
                detail: if is_running {
                    format!(
                        "{} is currently open — close browser to clean safely (cookies/logins never touched)",
                        spec.display_name
                    )
                } else {
                    format!(
                        "{} HTTP/GPU cache only — bookmarks, passwords & cookies preserved",
                        spec.display_name
                    )
                },
                safe_to_clean: !is_running,
            });
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));

    let status_note = if detected_browsers == 0 {
        "No browser cache directories found in ~/.cache".to_string()
    } else if !skipped_running.is_empty() {
        format!(
            "Paused for open browser(s): {} (close to clean)",
            skipped_running.join(", ")
        )
    } else if items.is_empty() {
        "Detected browser caches are already clean".to_string()
    } else {
        format!(
            "{} cache store(s) across {} detected browser(s)",
            items.len(),
            detected_browsers
        )
    };

    CategoryScanResult {
        category: CategoryId::BrowserCache,
        available: true,
        requires_root: false,
        requires_confirmation: false,
        reclaimable_bytes: reclaimable,
        total_inspected_bytes: total_inspected,
        item_count: items.iter().filter(|i| i.safe_to_clean).count(),
        items,
        status_note,
        blocked_reason: None,
    }
}

pub fn clean_browser_caches(
    paths: &SystemPaths,
    safety: &SafetyGuard,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let scan = scan_browser_caches(paths);
    let mut freed = 0u64;
    let mut cleaned = 0usize;
    let mut skipped_open = 0usize;

    for item in &scan.items {
        if !item.safe_to_clean {
            skipped_open += 1;
            continue;
        }
        if let Some(target) = &item.path {
            let (b, _) = safety.safe_delete_path(target, dry_run)?;
            freed = freed.saturating_add(b);
            cleaned += 1;
        }
    }

    let note = if skipped_open > 0 {
        format!("Cleaned {cleaned} browser cache dir(s); skipped {skipped_open} from open browser(s)")
    } else if dry_run {
        format!("Dry-run: would clean {cleaned} browser cache dir(s)")
    } else {
        format!("Cleaned {cleaned} browser cache dir(s)")
    };

    Ok((freed, cleaned, note))
}

fn is_browser_running(spec: &BrowserSpec, running: &HashSet<String>) -> bool {
    spec.process_names
        .iter()
        .any(|p| running.contains(&p.to_ascii_lowercase()))
}

fn collect_browser_cache_subdirs(root: &Path, engine: BrowserEngine) -> Vec<PathBuf> {
    let mut targets = Vec::new();
    let Ok(rd) = fs::read_dir(root) else {
        return targets;
    };

    match engine {
        BrowserEngine::ChromiumFamily => {
            const PROFILE_CACHE_SUBDIRS: &[&str] = &[
                "Cache",
                "Code Cache",
                "GPUCache",
                "Media Cache",
                "DawnWebGPUCache",
                "DawnGraphiteCache",
            ];
            const TOP_SHADER_DIRS: &[&str] = &["ShaderCache", "GrShaderCache", "GraphiteDawnCache"];

            for entry in rd.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if TOP_SHADER_DIRS.contains(&name) && path.is_dir() {
                    targets.push(path);
                    continue;
                }
                if (name == "Default"
                    || name.starts_with("Profile ")
                    || name == "Guest Profile"
                    || name == "System Profile")
                    && path.is_dir()
                {
                    for sub in PROFILE_CACHE_SUBDIRS {
                        let candidate = path.join(sub);
                        if candidate.exists() {
                            targets.push(candidate);
                        }
                    }
                }
            }
        }
        BrowserEngine::GeckoFamily => {
            const GECKO_CACHE_SUBDIRS: &[&str] =
                &["cache2", "startupCache", "thumbnails", "OfflineCache"];
            for entry in rd.flatten() {
                let profile_dir = entry.path();
                if !profile_dir.is_dir() {
                    continue;
                }
                for sub in GECKO_CACHE_SUBDIRS {
                    let candidate = profile_dir.join(sub);
                    if candidate.exists() {
                        targets.push(candidate);
                    }
                }
            }
        }
    }

    targets
}
