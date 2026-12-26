use crate::cleaners::browsers::BROWSER_TOP_CACHE_DIRS;
use crate::cleaners::{CategoryId, CategoryScanResult, ScanItem};
use crate::paths::SystemPaths;
use crate::safety::{compute_path_size, SafetyGuard};
use anyhow::Result;
use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

/// Top-level `~/.cache` directories handled by dedicated cleaners or critical live desktop runtime
/// state that should never be swept by the generic User Application Cache cleaner.
const EXCLUDED_CACHE_DIRS: &[&str] = &[
    "thumbnails",
    "yay",
    "paru",
    "hyprland",
    "quickshell",
    "omarchy",
    "omacleaner",
    "omacleaner-build",
    "keyring",
    "fontconfig", // kept warm to avoid slow app startup font rebuilds unless explicitly needed
    "ibus",
    "fcitx5",
    "pipewire",
    "speech-dispatcher",
];

pub fn scan_user_app_cache(paths: &SystemPaths) -> CategoryScanResult {
    let cache_dir = &paths.cache_dir;
    if !cache_dir.exists() {
        return CategoryScanResult {
            category: CategoryId::UserAppCache,
            available: true,
            requires_root: false,
            requires_confirmation: false,
            reclaimable_bytes: 0,
            total_inspected_bytes: 0,
            item_count: 0,
            items: Vec::new(),
            status_note: "No ~/.cache directory present yet".to_string(),
            blocked_reason: None,
        };
    }

    let mut items = Vec::new();
    let mut reclaimable = 0u64;
    let mut inspected = 0u64;

    if let Ok(rd) = fs::read_dir(cache_dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            if EXCLUDED_CACHE_DIRS
                .iter()
                .any(|ex| ex.trim().eq_ignore_ascii_case(name))
            {
                continue;
            }
            if BROWSER_TOP_CACHE_DIRS
                .iter()
                .any(|b| b.eq_ignore_ascii_case(name))
            {
                continue;
            }
            if contains_live_socket_or_lock(&path) {
                continue;
            }

            let size = compute_path_size(&path);
            inspected = inspected.saturating_add(size);
            if size == 0 {
                continue;
            }

            reclaimable = reclaimable.saturating_add(size);
            let label = classify_cache_label(name);
            let detail = format!("Regenerable user application cache (~/.cache/{name})");
            items.push(ScanItem {
                label,
                path: Some(path),
                size_bytes: size,
                detail,
                safe_to_clean: true,
            });
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let status_note = if items.is_empty() {
        "Application caches are minimal".to_string()
    } else {
        format!(
            "{} regenerable application cache folder(s) detected",
            items.len()
        )
    };

    CategoryScanResult {
        category: CategoryId::UserAppCache,
        available: true,
        requires_root: false,
        requires_confirmation: false,
        reclaimable_bytes: reclaimable,
        total_inspected_bytes: inspected,
        item_count: items.len(),
        items,
        status_note,
        blocked_reason: None,
    }
}

pub fn clean_user_app_cache(
    paths: &SystemPaths,
    safety: &SafetyGuard,
    dry_run: bool,
) -> Result<(u64, usize, String)> {
    let scan = scan_user_app_cache(paths);
    let mut freed = 0u64;
    let mut cleaned = 0usize;

    for item in &scan.items {
        if !item.safe_to_clean {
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
            format!("Dry-run: would clear {cleaned} application cache folder(s)")
        } else {
            format!("Cleared {cleaned} application cache folder(s)")
        },
    ))
}

fn contains_live_socket_or_lock(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_socket() || meta.file_type().is_fifo() {
        return true;
    }
    if !meta.file_type().is_dir() {
        return false;
    }
    let Ok(rd) = fs::read_dir(path) else {
        return false;
    };
    for entry in rd.flatten().take(64) {
        let p = entry.path();
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.file_type().is_socket() || m.file_type().is_fifo() {
                return true;
            }
        }
        if let Some(n) = p.file_name().and_then(|s| s.to_str()) {
            if n.ends_with(".lock") || n == "lock" {
                return true;
            }
        }
    }
    false
}

fn classify_cache_label(dir_name: &str) -> String {
    match dir_name {
        "mesa_shader_cache" | "mesa_shader_cache_db" | "mesa_shader_cache_sf" => {
            format!("Mesa GPU Shader Cache ({dir_name})")
        }
        "nvidia" => "NVIDIA GLCache / Compute Cache".to_string(),
        "pip" => "Python pip Wheel & HTTP Cache".to_string(),
        "uv" => "Python uv Package Cache".to_string(),
        "ruff" => "Python Ruff Linter Cache".to_string(),
        "mypy" => "Python mypy Typecheck Cache".to_string(),
        "go-build" => "Go Compiler Build Cache".to_string(),
        "zig" => "Zig Global Compiler Cache".to_string(),
        "sccache" | "ccache" => format!("Compiler Object Cache ({dir_name})"),
        "pnpm" => "pnpm Content-Addressable Store Cache".to_string(),
        "yarn" => "Yarn Package Cache".to_string(),
        "npm" => "npm Package Cache".to_string(),
        "ms-playwright" | "Cypress" => format!("Browser Test Runner Cache ({dir_name})"),
        "huggingface" => "Hugging Face Hub Model/Dataset Cache".to_string(),
        "spotify" => "Spotify Streaming Audio Cache".to_string(),
        "obsidian" => "Obsidian Render Cache".to_string(),
        "zed" => "Zed Editor Telemetry & Language Cache".to_string(),
        "nvim" => "Neovim Plugin & Lua Bytecode Cache".to_string(),
        "kdenlive" => "Kdenlive Proxy & Preview Cache".to_string(),
        _ => format!("App Cache: {dir_name}"),
    }
}
