use crate::paths::SystemPaths;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentInfo {
    pub distro_name: String,
    pub is_omarchy: bool,
    pub omarchy_version: Option<String>,
    pub is_arch_based: bool,
    pub active_theme_name: Option<String>,
    pub has_pacman: bool,
    pub has_paccache: bool,
    pub has_yay: bool,
    pub has_paru: bool,
    pub has_flatpak: bool,
    pub has_journalctl: bool,
    pub has_systemctl: bool,
    pub has_pkexec: bool,
    pub has_omarchy_cli: bool,
    pub has_clamscan: bool,
    pub has_freshclam: bool,
    pub has_docker: bool,
    pub has_podman: bool,
    pub has_coredumpctl: bool,
    pub has_notify_send: bool,
    pub has_btrfs: bool,
    pub is_root: bool,
}

impl EnvironmentInfo {
    pub fn detect(paths: &SystemPaths) -> Self {
        let os_release_path = if paths.is_sandboxed {
            paths.root.join("etc/os-release")
        } else {
            PathBuf::from("/etc/os-release")
        };

        let os_release = fs::read_to_string(&os_release_path).unwrap_or_default();
        let mut distro_name = "Linux".to_string();
        let mut id = String::new();
        let mut id_like = String::new();

        for line in os_release.lines() {
            if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                distro_name = val.trim_matches('"').to_string();
            } else if let Some(val) = line.strip_prefix("ID=") {
                id = val.trim_matches('"').to_ascii_lowercase();
            } else if let Some(val) = line.strip_prefix("ID_LIKE=") {
                id_like = val.trim_matches('"').to_ascii_lowercase();
            }
        }

        let omarchy_v4_state = paths.state_dir.join("omarchy/current");
        let omarchy_v3_cfg = paths.config_dir.join("omarchy/current");
        let omarchy_usr = paths.root.join("usr/share/omarchy");
        let has_omarchy_cli = binary_exists("omarchy", paths);

        let is_omarchy = id == "omarchy"
            || distro_name.to_ascii_lowercase().contains("omarchy")
            || omarchy_v4_state.exists()
            || omarchy_v3_cfg.exists()
            || omarchy_usr.exists()
            || has_omarchy_cli;

        let omarchy_version = if omarchy_v4_state.exists() || omarchy_usr.exists() {
            Some("4.x (Quattro)".to_string())
        } else if omarchy_v3_cfg.exists() {
            Some("3.x".to_string())
        } else if is_omarchy {
            Some("Detected".to_string())
        } else {
            None
        };

        if is_omarchy && !distro_name.to_ascii_lowercase().contains("omarchy") {
            distro_name = format!("Omarchy Linux ({distro_name})");
        }

        let has_pacman = binary_exists("pacman", paths) || paths.pacman_pkg_cache.exists();
        let is_arch_based =
            is_omarchy || id == "arch" || id_like.contains("arch") || has_pacman;

        let active_theme_name = read_active_omarchy_theme_name(paths);

        let is_root = unsafe { libc::geteuid() == 0 };

        Self {
            distro_name,
            is_omarchy,
            omarchy_version,
            is_arch_based,
            active_theme_name,
            has_pacman,
            has_paccache: binary_exists("paccache", paths),
            has_yay: binary_exists("yay", paths),
            has_paru: binary_exists("paru", paths),
            has_flatpak: binary_exists("flatpak", paths),
            has_journalctl: binary_exists("journalctl", paths),
            has_systemctl: binary_exists("systemctl", paths),
            has_pkexec: binary_exists("pkexec", paths),
            has_omarchy_cli,
            has_clamscan: binary_exists("clamscan", paths),
            has_freshclam: binary_exists("freshclam", paths),
            has_docker: binary_exists("docker", paths),
            has_podman: binary_exists("podman", paths),
            has_coredumpctl: binary_exists("coredumpctl", paths),
            has_notify_send: binary_exists("notify-send", paths),
            has_btrfs: binary_exists("btrfs", paths) || paths.root.join(".snapshots").exists(),
            is_root,
        }
    }
}

pub fn binary_exists(bin_name: &str, paths: &SystemPaths) -> bool {
    if paths.is_sandboxed {
        let sandbox_bin = paths.root.join("usr/bin").join(bin_name);
        return sandbox_bin.is_file();
    }
    resolve_binary(bin_name).is_some()
}

pub fn resolve_binary(bin_name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn read_active_omarchy_theme_name(paths: &SystemPaths) -> Option<String> {
    let candidates = [
        paths.state_dir.join("omarchy/current/theme.name"),
        paths.config_dir.join("omarchy/current/theme.name"),
    ];
    for c in &candidates {
        if let Ok(name) = fs::read_to_string(c) {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    // Check symlink target name if theme directory is a symlink
    for link in [
        paths.state_dir.join("omarchy/current/theme"),
        paths.config_dir.join("omarchy/current/theme"),
    ] {
        if let Ok(target) = fs::read_link(&link) {
            if let Some(name) = target.file_name().and_then(|s| s.to_str()) {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// Scans `/proc` (or sandbox `proc` mock) for active process command names so cleaners
/// can skip active browsers or package managers safely without shelling out to `ps`.
pub fn list_running_process_names(paths: &SystemPaths) -> HashSet<String> {
    let mut names = HashSet::new();
    let proc_root = if paths.is_sandboxed {
        paths.root.join("proc")
    } else {
        PathBuf::from("/proc")
    };

    let Ok(entries) = fs::read_dir(&proc_root) else {
        return names;
    };

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let comm_path = entry.path().join("comm");
        if let Ok(comm) = fs::read_to_string(&comm_path) {
            let trimmed = comm.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                names.insert(trimmed);
            }
        }
        let cmdline_path = entry.path().join("cmdline");
        if let Ok(bytes) = fs::read(&cmdline_path) {
            if let Some(first) = bytes.split(|b| *b == 0).next() {
                if let Ok(arg0) = std::str::from_utf8(first) {
                    let base = Path::new(arg0)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(arg0)
                        .trim()
                        .to_ascii_lowercase();
                    if !base.is_empty() {
                        names.insert(base);
                    }
                }
            }
        }
    }
    names
}
