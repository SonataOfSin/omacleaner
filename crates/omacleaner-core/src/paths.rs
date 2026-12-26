use std::env;
use std::path::{Path, PathBuf};

/// Resolves all system and XDG user directories for OmaCleaner.
/// Supports both real Linux/Omarchy installations and isolated disposable sandboxes
/// (via `SystemPaths::sandboxed()` or `OMACLEANER_SANDBOX_ROOT`) so cleanup operations
/// can be verified safely without touching host data.
#[derive(Debug, Clone)]
pub struct SystemPaths {
    pub root: PathBuf,
    pub home: PathBuf,
    pub cache_dir: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub state_dir: PathBuf,
    pub pacman_pkg_cache: PathBuf,
    pub pacman_db_lock: PathBuf,
    pub journal_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub var_tmp_dir: PathBuf,
    pub system_autostart_dir: PathBuf,
    pub flatpak_user_app_dir: PathBuf,
    pub coredump_dir: PathBuf,
    pub is_sandboxed: bool,
}

impl SystemPaths {
    /// Automatically detects paths from the host environment, or enters sandbox mode
    /// when `OMACLEANER_SANDBOX_ROOT` is set.
    pub fn detect() -> Self {
        if let Ok(sandbox) = env::var("OMACLEANER_SANDBOX_ROOT") {
            let trimmed = sandbox.trim();
            if !trimmed.is_empty() {
                return Self::sandboxed(Path::new(trimmed));
            }
        }
        Self::real()
    }

    /// Resolves real XDG and system paths for the active Linux user.
    pub fn real() -> Self {
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));

        let cache_dir = env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".cache"));

        let config_dir = env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));

        let data_dir = env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"));

        let state_dir = env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/state"));

        let flatpak_user_app_dir = home.join(".var/app");

        Self {
            root: PathBuf::from("/"),
            home,
            cache_dir,
            config_dir,
            data_dir,
            state_dir,
            pacman_pkg_cache: PathBuf::from("/var/cache/pacman/pkg"),
            pacman_db_lock: PathBuf::from("/var/lib/pacman/db.lck"),
            journal_dir: PathBuf::from("/var/log/journal"),
            tmp_dir: PathBuf::from("/tmp"),
            var_tmp_dir: PathBuf::from("/var/tmp"),
            system_autostart_dir: PathBuf::from("/etc/xdg/autostart"),
            flatpak_user_app_dir,
            coredump_dir: PathBuf::from("/var/lib/systemd/coredump"),
            is_sandboxed: false,
        }
    }

    /// Constructs a completely isolated filesystem layout rooted inside `sandbox_root`.
    pub fn sandboxed(sandbox_root: &Path) -> Self {
        let root = sandbox_root.to_path_buf();
        let home = root.join("home/omarchy");
        let cache_dir = home.join(".cache");
        let config_dir = home.join(".config");
        let data_dir = home.join(".local/share");
        let state_dir = home.join(".local/state");
        let flatpak_user_app_dir = home.join(".var/app");

        Self {
            pacman_pkg_cache: root.join("var/cache/pacman/pkg"),
            pacman_db_lock: root.join("var/lib/pacman/db.lck"),
            journal_dir: root.join("var/log/journal"),
            tmp_dir: root.join("tmp"),
            var_tmp_dir: root.join("var/tmp"),
            system_autostart_dir: root.join("etc/xdg/autostart"),
            coredump_dir: root.join("var/lib/systemd/coredump"),
            root,
            home,
            cache_dir,
            config_dir,
            data_dir,
            state_dir,
            flatpak_user_app_dir,
            is_sandboxed: true,
        }
    }

    pub fn trash_dir(&self) -> PathBuf {
        self.data_dir.join("Trash")
    }

    pub fn thumbnails_dir(&self) -> PathBuf {
        self.cache_dir.join("thumbnails")
    }

    pub fn app_config_dir(&self) -> PathBuf {
        self.config_dir.join("omacleaner")
    }

    pub fn app_data_dir(&self) -> PathBuf {
        self.data_dir.join("omacleaner")
    }

    pub fn app_log_dir(&self) -> PathBuf {
        self.app_data_dir().join("logs")
    }

    pub fn systemd_user_dir(&self) -> PathBuf {
        self.config_dir.join("systemd/user")
    }

    pub fn hypr_config_dir(&self) -> PathBuf {
        self.config_dir.join("hypr")
    }

    pub fn user_autostart_dir(&self) -> PathBuf {
        self.config_dir.join("autostart")
    }

    pub fn quarantine_dir(&self) -> PathBuf {
        self.app_data_dir().join("quarantine")
    }

    pub fn custom_signatures_file(&self) -> PathBuf {
        self.app_data_dir().join("signatures.json")
    }

    pub fn integrity_baseline_file(&self) -> PathBuf {
        self.app_data_dir().join("integrity_baseline.json")
    }

    /// Explicitly allowlisted developer package-manager download/tarball cache directories
    /// outside `~/.cache` (never including `bin/`, credentials, or installed toolchains).
    pub fn developer_cache_roots(&self) -> Vec<(&'static str, PathBuf)> {
        vec![
            ("Cargo Crate Archive Cache", self.home.join(".cargo/registry/cache")),
            ("npm Content Cache (_cacache)", self.home.join(".npm/_cacache")),
            ("npm Debug Logs (_logs)", self.home.join(".npm/_logs")),
            ("Bun Package Install Cache", self.home.join(".bun/install/cache")),
            ("Gradle Artifact Cache", self.home.join(".gradle/caches/modules-2/files-2.1")),
            ("Gradle Wrapper Download Cache", self.home.join(".gradle/wrapper/dists")),
            ("Composer Package Cache", self.home.join(".composer/cache")),
            ("Maven Repository Download Cache", self.home.join(".m2/repository/.cache")),
        ]
    }
}
