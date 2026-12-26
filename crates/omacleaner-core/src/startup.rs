use crate::env_detect::EnvironmentInfo;
use crate::paths::SystemPaths;
use crate::privilege::PrivilegeRunner;
use crate::safety::SafetyGuard;
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

const DISABLED_LUA_PREFIX: &str = "-- [omacleaner:disabled] ";
const DISABLED_CONF_PREFIX: &str = "# [omacleaner:disabled] ";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupSource {
    HyprlandLua { file: PathBuf, line_index: usize },
    HyprlandConf { file: PathBuf, line_index: usize },
    XdgDesktop {
        user_file: PathBuf,
        origin_file: PathBuf,
    },
    SystemdUserService { unit_name: String },
}

impl StartupSource {
    pub fn kind_badge(&self) -> &'static str {
        match self {
            StartupSource::HyprlandLua { .. } => "Omarchy 4 (autostart.lua)",
            StartupSource::HyprlandConf { .. } => "Hyprland (autostart.conf)",
            StartupSource::XdgDesktop { .. } => "XDG Autostart (.desktop)",
            StartupSource::SystemdUserService { .. } => "Systemd User Unit",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    pub id: String,
    pub name: String,
    pub command: String,
    pub description: String,
    pub enabled: bool,
    pub is_system_critical: bool,
    pub recommendation_note: Option<String>,
    pub source: StartupSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackgroundServiceInfo {
    pub unit_name: String,
    pub description: String,
    pub scope: String, // "user" or "system"
    pub active_state: String,
    pub memory_bytes: u64,
    pub cpu_time_ms: u64,
    pub is_system_critical: bool,
    pub can_manage_without_root: bool,
}

pub struct StartupOptimizer {
    paths: SystemPaths,
    env: EnvironmentInfo,
}

impl StartupOptimizer {
    pub fn new(paths: SystemPaths) -> Self {
        let env = EnvironmentInfo::detect(&paths);
        Self { paths, env }
    }

    /// Discovers startup items across Omarchy 4 `autostart.lua`, Hyprland `autostart.conf`,
    /// and XDG `~/.config/autostart` + `/etc/xdg/autostart`.
    pub fn list_startup_entries(&self) -> Vec<StartupEntry> {
        let mut entries = Vec::new();

        // 1. Omarchy 4 ~/.config/hypr/autostart.lua
        let lua_path = self.paths.hypr_config_dir().join("autostart.lua");
        if lua_path.exists() {
            entries.extend(parse_hypr_lua(&lua_path));
        }

        // 2. Omarchy 3 / Hyprland ~/.config/hypr/autostart.conf
        let conf_path = self.paths.hypr_config_dir().join("autostart.conf");
        if conf_path.exists() {
            entries.extend(parse_hypr_conf(&conf_path));
        }

        // 3. XDG Autostart .desktop entries (user overrides system by filename)
        entries.extend(self.collect_xdg_autostart());

        entries
    }

    /// Safely enables or disables a startup entry. System-critical items are strictly blocked.
    pub fn set_startup_enabled(&self, entry: &StartupEntry, enabled: bool) -> Result<()> {
        if entry.is_system_critical && !enabled {
            bail!(
                "Refusing to disable '{}' because it is protected as a critical desktop/system component",
                entry.name
            );
        }

        match &entry.source {
            StartupSource::HyprlandLua { file, line_index } => {
                toggle_line_in_config(file, *line_index, enabled, DISABLED_LUA_PREFIX)
            }
            StartupSource::HyprlandConf { file, line_index } => {
                toggle_line_in_config(file, *line_index, enabled, DISABLED_CONF_PREFIX)
            }
            StartupSource::XdgDesktop {
                user_file,
                origin_file,
            } => toggle_xdg_desktop_file(user_file, origin_file, enabled),
            StartupSource::SystemdUserService { unit_name } => {
                if SafetyGuard::is_protected_service(unit_name) && !enabled {
                    bail!("Critical user service '{unit_name}' cannot be disabled");
                }
                let action = if enabled { "enable" } else { "disable" };
                let out = PrivilegeRunner::run_user(
                    "systemctl",
                    &["--user", action, "--now", unit_name],
                    &[],
                )?;
                if out.exit_code != 0 {
                    bail!(
                        "systemctl --user {} {} failed: {}",
                        action,
                        unit_name,
                        out.stderr.trim()
                    );
                }
                Ok(())
            }
        }
    }

    /// Lists active background services and their live RAM + CPU usage, flagging critical system daemons.
    pub fn list_background_services(&self) -> Vec<BackgroundServiceInfo> {
        let mut services = Vec::new();

        if !self.paths.is_sandboxed && self.env.has_systemctl {
            services.extend(query_systemd_services(true));
            services.extend(query_systemd_services(false));
        }

        // Fallback to `/proc` process telemetry if running inside a container/sandbox without live systemd PID 1
        if services.is_empty() {
            services.extend(scan_proc_background_processes(&self.paths));
        }

        services.sort_by_key(|a| std::cmp::Reverse(a.memory_bytes));
        services.truncate(40);
        services
    }

    fn collect_xdg_autostart(&self) -> Vec<StartupEntry> {
        let mut seen_filenames = HashSet::new();
        let mut out = Vec::new();

        let user_dir = self.paths.user_autostart_dir();
        let sys_dir = &self.paths.system_autostart_dir;

        for dir in [&user_dir, sys_dir] {
            let Ok(rd) = fs::read_dir(dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !fname.ends_with(".desktop") {
                    continue;
                }
                if !seen_filenames.insert(fname.to_string()) {
                    continue;
                }
                let user_target = user_dir.join(fname);
                if let Some(parsed) = parse_desktop_entry(&path, &user_target, &path) {
                    out.push(parsed);
                }
            }
        }

        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }
}

fn parse_hypr_lua(file: &Path) -> Vec<StartupEntry> {
    let Ok(raw) = fs::read_to_string(file) else {
        return Vec::new();
    };
    let mut entries = Vec::new();

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        let (enabled, active_part) = if let Some(rest) = trimmed.strip_prefix(DISABLED_LUA_PREFIX.trim()) {
            (false, rest.trim())
        } else if trimmed.starts_with("--") || trimmed.is_empty() {
            continue;
        } else {
            (true, trimmed)
        };

        if let Some(cmd) = extract_lua_autostart_cmd(active_part) {
            let critical = SafetyGuard::is_protected_service(&cmd);
            let name = prettify_command_name(&cmd);
            entries.push(StartupEntry {
                id: format!("lua:{}:{idx}", file.display()),
                name,
                recommendation_note: recommend_startup_note(&cmd, critical),
                command: cmd,
                description: format!("Session command in {}", file.display()),
                enabled,
                is_system_critical: critical,
                source: StartupSource::HyprlandLua {
                    file: file.to_path_buf(),
                    line_index: idx,
                },
            });
        }
    }
    entries
}

fn extract_lua_autostart_cmd(line: &str) -> Option<String> {
    for prefix in [
        "o.launch_on_start(",
        "hypr.exec_once(",
        "exec_once(",
    ] {
        if let Some(rest) = line.strip_prefix(prefix) {
            let inner = rest.trim().trim_end_matches(')').trim();
            let unquoted = inner.trim_matches('"').trim_matches('\'').trim();
            if !unquoted.is_empty() {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

fn parse_hypr_conf(file: &Path) -> Vec<StartupEntry> {
    let Ok(raw) = fs::read_to_string(file) else {
        return Vec::new();
    };
    let mut entries = Vec::new();

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        let (enabled, active_part) =
            if let Some(rest) = trimmed.strip_prefix(DISABLED_CONF_PREFIX.trim()) {
                (false, rest.trim())
            } else if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            } else {
                (true, trimmed)
            };

        if let Some(lhs_rhs) = active_part.strip_prefix("exec-once") {
            if let Some((_, rhs)) = lhs_rhs.split_once('=') {
                let cmd = rhs.trim().to_string();
                if !cmd.is_empty() {
                    let critical = SafetyGuard::is_protected_service(&cmd);
                    entries.push(StartupEntry {
                        id: format!("conf:{}:{idx}", file.display()),
                        name: prettify_command_name(&cmd),
                        recommendation_note: recommend_startup_note(&cmd, critical),
                        command: cmd,
                        description: format!("Hyprland exec-once in {}", file.display()),
                        enabled,
                        is_system_critical: critical,
                        source: StartupSource::HyprlandConf {
                            file: file.to_path_buf(),
                            line_index: idx,
                        },
                    });
                }
            }
        }
    }
    entries
}

fn parse_desktop_entry(
    file: &Path,
    user_file: &Path,
    origin_file: &Path,
) -> Option<StartupEntry> {
    let raw = fs::read_to_string(file).ok()?;
    let mut name = None;
    let mut exec = None;
    let mut comment = None;
    let mut hidden = false;
    let mut gnome_enabled = true;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("Name=") {
            if name.is_none() {
                name = Some(v.trim().to_string());
            }
        } else if let Some(v) = trimmed.strip_prefix("Exec=") {
            exec = Some(v.trim().to_string());
        } else if let Some(v) = trimmed.strip_prefix("Comment=") {
            if comment.is_none() {
                comment = Some(v.trim().to_string());
            }
        } else if let Some(v) = trimmed.strip_prefix("Hidden=") {
            hidden = v.trim().eq_ignore_ascii_case("true");
        } else if let Some(v) = trimmed.strip_prefix("X-GNOME-Autostart-enabled=") {
            gnome_enabled = !v.trim().eq_ignore_ascii_case("false");
        }
    }

    let exec_str = exec?;
    let display_name = name.unwrap_or_else(|| prettify_command_name(&exec_str));
    let critical = SafetyGuard::is_protected_service(&exec_str)
        || SafetyGuard::is_protected_service(&display_name);

    Some(StartupEntry {
        id: format!("xdg:{}", user_file.display()),
        name: display_name,
        recommendation_note: recommend_startup_note(&exec_str, critical),
        command: exec_str,
        description: comment.unwrap_or_else(|| format!("Autostart entry ({})", file.display())),
        enabled: !hidden && gnome_enabled,
        is_system_critical: critical,
        source: StartupSource::XdgDesktop {
            user_file: user_file.to_path_buf(),
            origin_file: origin_file.to_path_buf(),
        },
    })
}

fn toggle_line_in_config(
    file: &Path,
    line_index: usize,
    enable: bool,
    disabled_prefix: &str,
) -> Result<()> {
    let raw = fs::read_to_string(file)?;
    let mut lines: Vec<String> = raw.lines().map(|s| s.to_string()).collect();
    let line = lines
        .get_mut(line_index)
        .ok_or_else(|| anyhow!("Startup line index {} out of bounds in {}", line_index, file.display()))?;

    // Write timestamped backup before editing user config
    let backup = PathBuf::from(format!("{}.omacleaner.bak", file.display()));
    if !backup.exists() {
        let _ = fs::write(&backup, &raw);
    }

    let trimmed_start = line.trim_start();
    let leading_ws = &line[..line.len() - trimmed_start.len()];
    let marker = disabled_prefix.trim();

    if enable {
        if let Some(rest) = trimmed_start.strip_prefix(marker) {
            *line = format!("{leading_ws}{}", rest.trim_start());
        }
    } else if !trimmed_start.starts_with(marker) {
        *line = format!("{leading_ws}{disabled_prefix}{trimmed_start}");
    }

    let mut updated = lines.join("\n");
    if raw.ends_with('\n') {
        updated.push('\n');
    }
    fs::write(file, updated)?;
    Ok(())
}

fn toggle_xdg_desktop_file(user_file: &Path, origin_file: &Path, enable: bool) -> Result<()> {
    if let Some(parent) = user_file.parent() {
        fs::create_dir_all(parent)?;
    }

    let base_raw = if user_file.exists() {
        fs::read_to_string(user_file)?
    } else {
        fs::read_to_string(origin_file)?
    };

    let mut lines: Vec<String> = Vec::new();
    let mut wrote_hidden = false;
    let mut wrote_gnome = false;

    for line in base_raw.lines() {
        if line.trim_start().starts_with("Hidden=") {
            lines.push(format!("Hidden={}", if enable { "false" } else { "true" }));
            wrote_hidden = true;
        } else if line.trim_start().starts_with("X-GNOME-Autostart-enabled=") {
            lines.push(format!(
                "X-GNOME-Autostart-enabled={}",
                if enable { "true" } else { "false" }
            ));
            wrote_gnome = true;
        } else {
            lines.push(line.to_string());
        }
    }

    if !wrote_hidden {
        lines.push(format!("Hidden={}", if enable { "false" } else { "true" }));
    }
    if !wrote_gnome {
        lines.push(format!(
            "X-GNOME-Autostart-enabled={}",
            if enable { "true" } else { "false" }
        ));
    }

    lines.push(String::new());
    fs::write(user_file, lines.join("\n"))?;
    Ok(())
}

fn query_systemd_services(user_scope: bool) -> Vec<BackgroundServiceInfo> {
    let mut args = Vec::new();
    if user_scope {
        args.push("--user");
    }
    args.extend([
        "list-units",
        "--type=service",
        "--state=running",
        "--no-pager",
        "--no-legend",
    ]);

    let Ok(out) = PrivilegeRunner::run_user("systemctl", &args, &[("LC_ALL", "C")]) else {
        return Vec::new();
    };
    if out.exit_code != 0 {
        return Vec::new();
    }

    let mut raw_units: Vec<(String, String, String)> = Vec::new();
    for line in out.stdout.lines() {
        let trimmed = line.trim_start_matches('●').trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(unit_name) = parts.next() else {
            continue;
        };
        let _load = parts.next();
        let active = parts.next().unwrap_or("active").to_string();
        let _sub = parts.next();
        let desc: String = parts.collect::<Vec<&str>>().join(" ");
        raw_units.push((unit_name.to_string(), active, desc));
    }

    let unit_names: Vec<&str> = raw_units.iter().map(|(u, _, _)| u.as_str()).collect();
    let metrics = query_unit_metrics_batch(&unit_names, user_scope);

    let mut units = Vec::with_capacity(raw_units.len());
    for (unit_name, active, desc) in raw_units {
        let (mem, cpu_ms) = metrics.get(&unit_name).copied().unwrap_or((0, 0));
        let critical = SafetyGuard::is_protected_service(&unit_name);
        units.push(BackgroundServiceInfo {
            description: if desc.is_empty() {
                unit_name.clone()
            } else {
                desc
            },
            unit_name,
            scope: if user_scope {
                "user".to_string()
            } else {
                "system".to_string()
            },
            active_state: active,
            memory_bytes: mem,
            cpu_time_ms: cpu_ms,
            is_system_critical: critical,
            can_manage_without_root: user_scope && !critical,
        });
    }
    units
}

fn query_unit_metrics_batch(
    units: &[&str],
    user_scope: bool,
) -> std::collections::HashMap<String, (u64, u64)> {
    let mut map = std::collections::HashMap::new();
    if units.is_empty() {
        return map;
    }
    let mut args = Vec::with_capacity(units.len() + 4);
    if user_scope {
        args.push("--user");
    }
    args.push("show");
    args.push("--property=Id,MemoryCurrent,CPUUsageNSec");
    args.extend_from_slice(units);

    let Ok(out) = PrivilegeRunner::run_user("systemctl", &args, &[("LC_ALL", "C")]) else {
        return map;
    };

    let mut cur_id: Option<String> = None;
    let mut cur_mem = 0u64;
    let mut cur_cpu_ms = 0u64;

    for line in out.stdout.lines().chain(std::iter::once("")) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if let Some(id) = cur_id.take() {
                map.insert(id, (cur_mem, cur_cpu_ms));
            }
            cur_mem = 0;
            cur_cpu_ms = 0;
            continue;
        }
        if let Some(v) = trimmed.strip_prefix("Id=") {
            cur_id = Some(v.trim().to_string());
        } else if let Some(v) = trimmed.strip_prefix("MemoryCurrent=") {
            if let Ok(parsed) = v.trim().parse::<u64>() {
                if parsed < u64::MAX / 2 {
                    cur_mem = parsed;
                }
            }
        } else if let Some(v) = trimmed.strip_prefix("CPUUsageNSec=") {
            if let Ok(ns) = v.trim().parse::<u64>() {
                if ns < u64::MAX / 2 {
                    cur_cpu_ms = ns / 1_000_000;
                }
            }
        }
    }
    map
}

fn scan_proc_background_processes(paths: &SystemPaths) -> Vec<BackgroundServiceInfo> {
    let proc_dir = if paths.is_sandboxed {
        paths.root.join("proc")
    } else {
        PathBuf::from("/proc")
    };
    let Ok(rd) = fs::read_dir(&proc_dir) else {
        return Vec::new();
    };

    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    let mut list = Vec::new();

    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let comm = fs::read_to_string(entry.path().join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        if comm.is_empty() {
            continue;
        }
        let statm = fs::read_to_string(entry.path().join("statm")).unwrap_or_default();
        let rss_pages: u64 = statm
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mem_bytes = rss_pages.saturating_mul(page_size);
        let critical = SafetyGuard::is_protected_service(&comm);

        list.push(BackgroundServiceInfo {
            unit_name: format!("{comm} (PID {pid_str})"),
            description: format!("Active process '{comm}'"),
            scope: "process".to_string(),
            active_state: "running".to_string(),
            memory_bytes: mem_bytes,
            cpu_time_ms: 0,
            is_system_critical: critical,
            can_manage_without_root: false,
        });
    }
    list
}

fn prettify_command_name(cmd: &str) -> String {
    let first = cmd
        .split_whitespace()
        .find(|tok| !tok.contains('=') && *tok != "env" && *tok != "uwsm" && *tok != "app" && *tok != "--")
        .unwrap_or(cmd);
    let base = first.rsplit('/').next().unwrap_or(first);
    let mut chars = base.chars();
    match chars.next() {
        Some(c) => format!("{}{}", c.to_uppercase(), chars.as_str()),
        None => "Startup Item".to_string(),
    }
}

fn recommend_startup_note(cmd: &str, critical: bool) -> Option<String> {
    if critical {
        return Some("System / Omarchy core component — keep enabled".to_string());
    }
    let lower = cmd.to_ascii_lowercase();
    for heavy in [
        ("steam", "Game client updater — disable at login for faster boot & lower RAM"),
        ("discord", "Chat client — optional at login unless needed immediately"),
        ("vesktop", "Discord client — optional at login"),
        ("spotify", "Music player — safe to launch on demand instead of startup"),
        ("slack", "Workspace chat — optional at login"),
        ("teams", "Meeting app — safe to disable from automatic startup"),
        ("zoom", "Video conferencing — safe to disable from automatic startup"),
        ("dropbox", "Cloud sync daemon — disable if no longer syncing"),
        ("nextcloud", "Cloud sync client — keep enabled only if actively syncing"),
        ("qbittorrent", "Torrent client — disable at login to save bandwidth & disk I/O"),
    ] {
        if lower.contains(heavy.0) {
            return Some(heavy.1.to_string());
        }
    }
    None
}
