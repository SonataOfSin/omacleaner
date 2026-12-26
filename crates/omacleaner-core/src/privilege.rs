use crate::env_detect::resolve_binary;
use anyhow::{anyhow, bail, Result};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Executes system utilities safely using structured argument arrays (never `sh -c`),
/// supporting privilege elevation via Polkit (`pkexec`) when required.
pub struct PrivilegeRunner;

impl PrivilegeRunner {
    pub fn is_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    /// Runs an unprivileged command directly.
    pub fn run_user(program: &str, args: &[&str], envs: &[(&str, &str)]) -> Result<CommandOutput> {
        let bin = resolve_binary(program)
            .ok_or_else(|| anyhow!("Required utility '{}' is not installed on this system", program))?;

        let mut cmd = Command::new(bin);
        cmd.args(args);
        for (k, v) in envs {
            cmd.env(k, v);
        }

        let output = cmd.output()?;
        Ok(CommandOutput {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        })
    }

    /// Runs an official administrative utility (`paccache`, `pacman`, `journalctl`)
    /// directly when root, or via `pkexec` authorization prompt when non-root.
    /// Strictly allowlists permitted binaries and forbids `rm`.
    pub fn run_privileged(
        program: &str,
        args: &[&str],
        envs: &[(&str, &str)],
    ) -> Result<CommandOutput> {
        // Hard security allowlist: never allow `rm`, `sh`, `bash`, `dd`, etc.
        const ALLOWED_PRIVILEGED_PROGRAMS: &[&str] =
            &["paccache", "pacman", "journalctl", "systemctl", "freshclam"];
        if !ALLOWED_PRIVILEGED_PROGRAMS.contains(&program) {
            bail!(
                "Security policy blocked privileged execution of non-allowlisted binary '{}'",
                program
            );
        }

        let target_bin = resolve_binary(program)
            .ok_or_else(|| anyhow!("System utility '{}' is not installed", program))?;

        if Self::is_root() {
            let mut cmd = Command::new(target_bin);
            cmd.args(args);
            for (k, v) in envs {
                cmd.env(k, v);
            }
            let out = cmd.output()?;
            return Ok(CommandOutput {
                exit_code: out.status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&out.stdout).to_string(),
                stderr: String::from_utf8_lossy(&out.stderr).to_string(),
            });
        }

        let pkexec_bin = resolve_binary("pkexec").ok_or_else(|| {
            anyhow!(
                "Polkit 'pkexec' is unavailable to authorize privileged '{}' operation",
                program
            )
        })?;

        let mut cmd = Command::new(pkexec_bin);
        if !envs.is_empty() {
            cmd.arg("env");
            for (k, v) in envs {
                cmd.arg(format!("{k}={v}"));
            }
        }
        cmd.arg(target_bin);
        cmd.args(args);

        let out = cmd.output()?;
        let code = out.status.code().unwrap_or(-1);
        if code == 126 || code == 127 {
            bail!("Authorization dismissed or denied by Polkit (code {})", code);
        }

        Ok(CommandOutput {
            exit_code: code,
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        })
    }

    /// Resolves `omacleaner-cli` preferring `/usr/bin/omacleaner-cli` (bound to Polkit policy
    /// `org.omarchy.omacleaner.privileged-maintenance`), then sibling binary, then `PATH`.
    pub fn find_cli_binary() -> Option<std::path::PathBuf> {
        let sys_bin = std::path::PathBuf::from("/usr/bin/omacleaner-cli");
        if sys_bin.is_file() {
            return Some(sys_bin);
        }
        if let Ok(curr) = std::env::current_exe() {
            if let Some(dir) = curr.parent() {
                let sibling = dir.join("omacleaner-cli");
                if sibling.is_file() {
                    return Some(sibling);
                }
            }
        }
        resolve_binary("omacleaner-cli")
    }

    /// Executes multiple root-level cleanup categories in a single Polkit `pkexec` authorization
    /// via `omacleaner-cli privileged-batch`, eliminating repeated password dialogs.
    pub fn run_privileged_cli_batch(batch_args: &[&str]) -> Result<CommandOutput> {
        let cli_bin = Self::find_cli_binary()
            .ok_or_else(|| anyhow!("omacleaner-cli binary not found for privileged batch helper"))?;

        if Self::is_root() {
            let mut cmd = Command::new(&cli_bin);
            cmd.arg("--json").arg("privileged-batch").args(batch_args);
            let out = cmd.output()?;
            return Ok(CommandOutput {
                exit_code: out.status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&out.stdout).to_string(),
                stderr: String::from_utf8_lossy(&out.stderr).to_string(),
            });
        }

        let pkexec_bin = resolve_binary("pkexec").ok_or_else(|| {
            anyhow!("Polkit 'pkexec' is unavailable to authorize privileged maintenance")
        })?;

        let mut cmd = Command::new(pkexec_bin);
        cmd.arg(&cli_bin)
            .arg("--json")
            .arg("privileged-batch")
            .args(batch_args);

        let out = cmd.output()?;
        let code = out.status.code().unwrap_or(-1);
        if code == 126 || code == 127 {
            bail!("Authorization dismissed or denied by Polkit (code {})", code);
        }

        Ok(CommandOutput {
            exit_code: code,
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        })
    }
}
