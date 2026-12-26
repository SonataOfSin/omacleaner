use crate::cleaners::{CleanExecutionReport, CleanupEngine};
use crate::config::{AppConfig, ScheduleFrequency};
use crate::env_detect::{resolve_binary, EnvironmentInfo};
use crate::paths::SystemPaths;
use crate::privilege::PrivilegeRunner;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::PathBuf;

pub const SERVICE_UNIT_NAME: &str = "omacleaner-maintenance.service";
pub const TIMER_UNIT_NAME: &str = "omacleaner-maintenance.timer";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintenanceStatus {
    pub enabled: bool,
    pub frequency: ScheduleFrequency,
    pub timer_unit_path: PathBuf,
    pub service_unit_path: PathBuf,
    pub systemd_timer_active: bool,
    pub next_run_hint: String,
    pub status_detail: String,
}

pub struct MaintenanceScheduler {
    paths: SystemPaths,
    env: EnvironmentInfo,
}

impl MaintenanceScheduler {
    pub fn new(paths: SystemPaths) -> Self {
        let env = EnvironmentInfo::detect(&paths);
        Self { paths, env }
    }

    pub fn service_path(&self) -> PathBuf {
        self.paths.systemd_user_dir().join(SERVICE_UNIT_NAME)
    }

    pub fn timer_path(&self) -> PathBuf {
        self.paths.systemd_user_dir().join(TIMER_UNIT_NAME)
    }

    /// Queries the current Automatic Maintenance schedule and systemd user timer state.
    pub fn status(&self, config: &AppConfig) -> MaintenanceStatus {
        let timer_path = self.timer_path();
        let service_path = self.service_path();
        let unit_files_present = timer_path.exists() && service_path.exists();

        let mut systemd_active = false;
        let mut next_run_hint = if config.auto_maintenance_enabled {
            format!("Scheduled ({})", config.schedule_frequency.label())
        } else {
            "Disabled".to_string()
        };

        if !self.paths.is_sandboxed && self.env.has_systemctl {
            if let Ok(out) =
                PrivilegeRunner::run_user("systemctl", &["--user", "is-active", TIMER_UNIT_NAME], &[])
            {
                systemd_active = out.stdout.trim() == "active";
            }
            if systemd_active {
                if let Ok(out) = PrivilegeRunner::run_user(
                    "systemctl",
                    &[
                        "--user",
                        "show",
                        TIMER_UNIT_NAME,
                        "--property=NextElapseUSecRealtime",
                    ],
                    &[("LC_ALL", "C")],
                ) {
                    if let Some(val) = out
                        .stdout
                        .lines()
                        .find_map(|l| l.strip_prefix("NextElapseUSecRealtime="))
                    {
                        let trimmed = val.trim();
                        if !trimmed.is_empty() && trimmed != "n/a" {
                            next_run_hint = trimmed.to_string();
                        }
                    }
                }
            }
        } else if self.paths.is_sandboxed && config.auto_maintenance_enabled && unit_files_present {
            systemd_active = true;
        }

        let status_detail = if config.auto_maintenance_enabled {
            if systemd_active {
                format!(
                    "Active native systemd --user timer ({}) — zero background RAM when idle",
                    config.schedule_frequency.label()
                )
            } else if unit_files_present {
                format!(
                    "Unit files installed ({}) — will activate automatically on user systemd session login",
                    config.schedule_frequency.label()
                )
            } else {
                "Enabled in config — apply schedule to write systemd --user timer".to_string()
            }
        } else {
            "Automatic background cleaning is currently turned off".to_string()
        };

        MaintenanceStatus {
            enabled: config.auto_maintenance_enabled,
            frequency: config.schedule_frequency,
            timer_unit_path: timer_path,
            service_unit_path: service_path,
            systemd_timer_active: systemd_active,
            next_run_hint,
            status_detail,
        }
    }

    /// Writes (or removes) `~/.config/systemd/user/omacleaner-maintenance.{service,timer}`
    /// and synchronizes `systemctl --user` when a live user bus is available.
    pub fn apply_schedule(&self, config: &mut AppConfig) -> Result<MaintenanceStatus> {
        config.sanitize();
        config.save(&self.paths)?;

        let unit_dir = self.paths.systemd_user_dir();
        fs::create_dir_all(&unit_dir)?;

        if config.auto_maintenance_enabled {
            let cli_exec = detect_cli_executable();
            let service_content = render_service_unit(&cli_exec);
            let timer_content = render_timer_unit(config.schedule_frequency);

            fs::write(self.service_path(), service_content)?;
            fs::write(self.timer_path(), timer_content)?;

            if !self.paths.is_sandboxed && self.env.has_systemctl {
                let _ = PrivilegeRunner::run_user("systemctl", &["--user", "daemon-reload"], &[]);
                let _ = PrivilegeRunner::run_user(
                    "systemctl",
                    &["--user", "enable", "--now", TIMER_UNIT_NAME],
                    &[],
                );
            }
        } else {
            if !self.paths.is_sandboxed && self.env.has_systemctl {
                let _ = PrivilegeRunner::run_user(
                    "systemctl",
                    &["--user", "disable", "--now", TIMER_UNIT_NAME],
                    &[],
                );
                let _ = PrivilegeRunner::run_user("systemctl", &["--user", "daemon-reload"], &[]);
            }
            if self.timer_path().exists() {
                let _ = fs::remove_file(self.timer_path());
            }
            if self.service_path().exists() {
                let _ = fs::remove_file(self.service_path());
            }
        }

        Ok(self.status(config))
    }

    /// Runs unattended automatic maintenance strictly for low-risk, explicitly enabled categories
    /// that do not require interactive confirmation or interactive Polkit prompts unless running as root/sandbox.
    /// Also executes an automatic Quick Security Shield check when `av_auto_scan_on_maintenance` is enabled.
    pub fn run_auto_maintenance(&self, dry_run: bool) -> CleanExecutionReport {
        let mut config = AppConfig::load(&self.paths);
        config.sanitize();

        let engine = CleanupEngine::new(self.paths.clone());
        let safe_categories: BTreeSet<_> = config
            .auto_clean_categories
            .iter()
            .copied()
            .filter(|c| c.is_allowed_in_auto_maintenance())
            .filter(|c| !c.requires_root() || engine.env.is_root || engine.paths.is_sandboxed)
            .collect();

        let mut report = engine.clean_selected(
            &safe_categories,
            &config,
            dry_run,
            false, // NEVER grant high-risk confirmation during unattended runs
            "Scheduled Maintenance",
            |_| {},
        );

        if config.av_auto_scan_on_maintenance {
            let av = crate::antivirus::AntivirusEngine::new(self.paths.clone());
            let av_rep = av.scan(crate::antivirus::AvScanScope::QuickScan, &config, |_| {});
            let threat_count = av_rep
                .findings
                .iter()
                .filter(|f| {
                    !matches!(
                        f.category,
                        crate::antivirus::ThreatCategory::InsecurePermission
                    )
                })
                .count();

            if threat_count > 0 {
                let alert = format!(
                    "Security Shield detected {threat_count} threat(s) during scheduled maintenance (Score: {}/100). Open OmaCleaner to review.",
                    av_rep.security_score
                );
                report.warnings.push(alert.clone());
                let _ = engine.history.append_audit_log(&format!(
                    "[{}] AUTO-MAINT-SECURITY-ALERT threats={} score={}",
                    chrono::Utc::now().to_rfc3339(),
                    threat_count,
                    av_rep.security_score
                ));
                if !self.paths.is_sandboxed && self.env.has_notify_send && !dry_run {
                    let _ = PrivilegeRunner::run_user(
                        "notify-send",
                        &[
                            "-u",
                            "critical",
                            "-a",
                            "OmaCleaner",
                            "OmaCleaner Security Alert",
                            &alert,
                        ],
                        &[],
                    );
                }
            }
        }

        report
    }
}

fn detect_cli_executable() -> String {
    if let Some(bin) = resolve_binary("omacleaner-cli") {
        return bin.display().to_string();
    }
    if let Ok(curr) = env::current_exe() {
        if let Some(dir) = curr.parent() {
            let sibling = dir.join("omacleaner-cli");
            if sibling.is_file() {
                return sibling.display().to_string();
            }
        }
    }
    "/usr/bin/omacleaner-cli".to_string()
}

fn render_service_unit(cli_exec: &str) -> String {
    format!(
        "[Unit]\n\
Description=OmaCleaner Automatic Low-Risk System Maintenance\n\
Documentation=https://github.com/SonataOfSin/omacleaner\n\
\n\
[Service]\n\
Type=oneshot\n\
ExecStart=\"{cli_exec}\" maintain --auto\n\
Nice=19\n\
IOSchedulingClass=idle\n"
    )
}

fn render_timer_unit(freq: ScheduleFrequency) -> String {
    let cal = freq.as_systemd_calendar();
    format!(
        "[Unit]\n\
Description=OmaCleaner Scheduled Maintenance Timer ({})\n\
\n\
[Timer]\n\
OnCalendar={cal}\n\
Persistent=true\n\
RandomizedDelaySec=15m\n\
\n\
[Install]\n\
WantedBy=timers.target\n",
        freq.label()
    )
}
