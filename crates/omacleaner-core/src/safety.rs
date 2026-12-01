use crate::paths::SystemPaths;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SafetyError {
    #[error("Refusing to delete empty or relative path: {0}")]
    RelativeOrEmptyPath(PathBuf),
    #[error("Refusing to delete protected personal or system path: {0}")]
    ProtectedPath(PathBuf),
    #[error("Refusing to delete path outside explicitly supported cleanup roots: {0}")]
    OutsideAllowedRoots(PathBuf),
    #[error("Refusing to delete root directory of cleanup location directly: {0}")]
    CleanupRootItself(PathBuf),
    #[error("Path contains parent-directory traversal ('..'): {0}")]
    TraversalDetected(PathBuf),
    #[error("Filesystem error inspecting target {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
}

/// System-critical packages on Arch / Omarchy Linux that must NEVER be auto-removed,
/// even if flagged in an unusual dependency state.
pub const PROTECTED_PACKAGE_PREFIXES: &[&str] = &[
    "base",
    "linux",
    "glibc",
    "systemd",
    "pacman",
    "limine",
    "grub",
    "efibootmgr",
    "mkinitcpio",
    "dracut",
    "btrfs-progs",
    "snapper",
    "cryptsetup",
    "hyprland",
    "hyprlock",
    "hypridle",
    "hyprsunset",
    "hyprpaper",
    "xdg-desktop-portal",
    "quickshell",
    "waybar",
    "walker",
    "mako",
    "omarchy",
    "pipewire",
    "wireplumber",
    "wayland",
    "mesa",
    "vulkan-",
    "nvidia",
    "networkmanager",
    "iwd",
    "bluez",
    "polkit",
    "sudo",
    "openssh",
    "bash",
    "zsh",
    "coreutils",
    "util-linux",
    "shadow",
    "filesystem",
];

/// System-critical systemd units & desktop daemons on Omarchy that must NEVER be disabled
/// through the Startup & Background Optimizer.
pub const PROTECTED_SERVICE_PREFIXES: &[&str] = &[
    "dbus",
    "systemd-",
    "polkit",
    "NetworkManager",
    "iwd",
    "wpa_supplicant",
    "bluetooth",
    "pipewire",
    "wireplumber",
    "xdg-desktop-portal",
    "hypr",
    "waybar",
    "quickshell",
    "mako",
    "walker",
    "swayosd",
    "omarchy",
    "limine",
    "snapper",
    "sshd",
    "udisks2",
    "upower",
    "rtkit-daemon",
    "seatd",
    "getty@",
    "user@",
];

/// Enforces hard safety invariants before any filesystem or package removal occurs.
#[derive(Debug, Clone)]
pub struct SafetyGuard {
    paths: SystemPaths,
    allowed_roots: Vec<PathBuf>,
    protected_prefixes: Vec<PathBuf>,
}

impl SafetyGuard {
    pub fn new(paths: SystemPaths) -> Self {
        let allowed_roots = vec![
            paths.cache_dir.clone(),
            paths.trash_dir(),
            paths.tmp_dir.clone(),
            paths.var_tmp_dir.clone(),
            paths.pacman_pkg_cache.clone(),
            paths.journal_dir.clone(),
            paths.flatpak_user_app_dir.clone(),
        ];

        // Personal & critical OS locations that are strictly off-limits even if symlinked
        let mut protected_prefixes = vec![
            paths.home.join("Documents"),
            paths.home.join("Pictures"),
            paths.home.join("Photos"),
            paths.home.join("Videos"),
            paths.home.join("Movies"),
            paths.home.join("Music"),
            paths.home.join("Downloads"),
            paths.home.join("Desktop"),
            paths.home.join("Projects"),
            paths.home.join("Work"),
            paths.home.join("Code"),
            paths.home.join("Repos"),
            paths.home.join("Windows"), // Omarchy shared Windows VM folder
            paths.home.join(".ssh"),
            paths.home.join(".gnupg"),
            paths.home.join(".password-store"),
            paths.home.join(".mozilla"),
            paths.config_dir.clone(),
            paths.state_dir.clone(),
            paths.data_dir.join("keyrings"),
            paths.data_dir.join("omarchy"),
            paths.data_dir.join("omacleaner"),
            paths.data_dir.join("nvim"),
            paths.root.join("boot"),
            paths.root.join("etc"),
            paths.root.join("usr"),
            paths.root.join("bin"),
            paths.root.join("sbin"),
            paths.root.join("lib"),
            paths.root.join("lib64"),
            paths.root.join(".snapshots"),
        ];

        // Add canonicalized forms when they exist on disk so symlink tricks cannot bypass checks
        let existing_canonical: Vec<PathBuf> = protected_prefixes
            .iter()
            .filter_map(|p| fs::canonicalize(p).ok())
            .collect();
        protected_prefixes.extend(existing_canonical);

        Self {
            paths,
            allowed_roots,
            protected_prefixes,
        }
    }

    /// Returns true if a package name matches the Arch/Omarchy critical protection shield.
    pub fn is_protected_package(pkg_name: &str) -> bool {
        let lower = pkg_name.trim().to_ascii_lowercase();
        PROTECTED_PACKAGE_PREFIXES
            .iter()
            .any(|prefix| lower == *prefix || lower.starts_with(prefix))
    }

    /// Returns true if a service/startup identifier is critical to Linux or Omarchy desktop operation.
    pub fn is_protected_service(unit_or_cmd: &str) -> bool {
        let trimmed = unit_or_cmd.trim();
        let base = trimmed
            .split_whitespace()
            .next()
            .unwrap_or(trimmed)
            .rsplit('/')
            .next()
            .unwrap_or(trimmed);
        let lower = base.to_ascii_lowercase();
        PROTECTED_SERVICE_PREFIXES.iter().any(|p| {
            let pl = p.to_ascii_lowercase();
            lower == pl || lower.starts_with(&pl)
        })
    }

    /// Validates that `target` is safe to delete:
    /// 1. Must be absolute and contain no `..` traversal components.
    /// 2. Must NOT be `/`, `$HOME`, or one of the top-level allowed roots itself.
    /// 3. Neither its lexical path nor its resolved parent directory may lie inside a protected location.
    /// 4. Must reside strictly beneath an explicitly supported cleanup root (and for `~/.var/app`,
    ///    strictly inside `~/.var/app/<app-id>/cache/`).
    pub fn validate_delete_target(&self, target: &Path) -> Result<(), SafetyError> {
        if !target.is_absolute() || target.as_os_str().is_empty() {
            return Err(SafetyError::RelativeOrEmptyPath(target.to_path_buf()));
        }

        for comp in target.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(SafetyError::TraversalDetected(target.to_path_buf()));
            }
        }

        if target == Path::new("/") || target == self.paths.root || target == self.paths.home {
            return Err(SafetyError::ProtectedPath(target.to_path_buf()));
        }

        // Check lexical path against protected locations
        for protected in &self.protected_prefixes {
            if target == protected || target.starts_with(protected) {
                return Err(SafetyError::ProtectedPath(target.to_path_buf()));
            }
        }

        // Resolve parent canonical path (never following `target` itself if `target` is a symlink,
        // because unlinking a symlink inside ~/.cache only removes the link, whereas following it
        // could point outside; still we verify the parent directory actually lives inside an allowed root!)
        let parent = target
            .parent()
            .ok_or_else(|| SafetyError::ProtectedPath(target.to_path_buf()))?;

        if let Ok(canon_parent) = fs::canonicalize(parent) {
            for protected in &self.protected_prefixes {
                if canon_parent == *protected || canon_parent.starts_with(protected) {
                    return Err(SafetyError::ProtectedPath(target.to_path_buf()));
                }
            }

            // Ensure canonical parent is also within canonicalized allowed roots
            let in_canon_allowed = self.allowed_roots.iter().any(|root| {
                if let Ok(canon_root) = fs::canonicalize(root) {
                    canon_parent == canon_root || canon_parent.starts_with(&canon_root)
                } else {
                    false
                }
            });

            if !in_canon_allowed {
                return Err(SafetyError::OutsideAllowedRoots(target.to_path_buf()));
            }
        }

        // Ensure target is strictly inside at least one allowed root (not the root itself)
        let mut matched_root: Option<&PathBuf> = None;
        for root in &self.allowed_roots {
            if target == root {
                return Err(SafetyError::CleanupRootItself(target.to_path_buf()));
            }
            if target.starts_with(root) {
                matched_root = Some(root);
                break;
            }
        }

        let Some(root) = matched_root else {
            return Err(SafetyError::OutsideAllowedRoots(target.to_path_buf()));
        };

        // Extra rule for ~/.var/app: ONLY ~/.var/app/<app-id>/cache/... is cleanable, never ~/.var/app/<app-id>/data or config!
        if root == &self.paths.flatpak_user_app_dir {
            let rel = target
                .strip_prefix(&self.paths.flatpak_user_app_dir)
                .map_err(|_| SafetyError::OutsideAllowedRoots(target.to_path_buf()))?;
            let mut comps = rel.components();
            let _app_id = comps
                .next()
                .ok_or_else(|| SafetyError::OutsideAllowedRoots(target.to_path_buf()))?;
            let sub = comps
                .next()
                .ok_or_else(|| SafetyError::OutsideAllowedRoots(target.to_path_buf()))?;
            if sub.as_os_str() != "cache" {
                return Err(SafetyError::ProtectedPath(target.to_path_buf()));
            }
            // Must be inside cache/ (or cache itself for an app)
        }

        Ok(())
    }

    /// Safely deletes a validated file or directory tree WITHOUT ever following symlinks
    /// into directories (`symlink_metadata`), returning `(bytes_freed, items_deleted)`.
    /// Never invokes `rm -rf`.
    pub fn safe_delete_path(&self, target: &Path, dry_run: bool) -> Result<(u64, usize), SafetyError> {
        self.validate_delete_target(target)?;

        let meta = match fs::symlink_metadata(target) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(source) => {
                return Err(SafetyError::Io {
                    path: target.to_path_buf(),
                    source,
                })
            }
        };

        let file_type = meta.file_type();
        if file_type.is_symlink() || file_type.is_file() {
            let bytes = file_allocated_or_len(&meta);
            if !dry_run {
                fs::remove_file(target).map_err(|source| SafetyError::Io {
                    path: target.to_path_buf(),
                    source,
                })?;
            }
            return Ok((bytes, 1));
        }

        if file_type.is_dir() {
            return self.delete_dir_recursive(target, dry_run);
        }

        // Skip sockets, FIFOs, block/char devices cleanly
        Ok((0, 0))
    }

    fn delete_dir_recursive(&self, dir: &Path, dry_run: bool) -> Result<(u64, usize), SafetyError> {
        self.validate_delete_target(dir)?;
        let mut total_bytes = 0u64;
        let mut total_items = 0usize;

        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(source) => {
                return Err(SafetyError::Io {
                    path: dir.to_path_buf(),
                    source,
                })
            }
        };

        for entry_res in entries {
            let entry = entry_res.map_err(|source| SafetyError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
            let child_path = entry.path();
            self.validate_delete_target(&child_path)?;

            let meta = fs::symlink_metadata(&child_path).map_err(|source| SafetyError::Io {
                path: child_path.clone(),
                source,
            })?;
            let ft = meta.file_type();

            if ft.is_symlink() || ft.is_file() {
                let bytes = file_allocated_or_len(&meta);
                if !dry_run {
                    fs::remove_file(&child_path).map_err(|source| SafetyError::Io {
                        path: child_path,
                        source,
                    })?;
                }
                total_bytes = total_bytes.saturating_add(bytes);
                total_items += 1;
            } else if ft.is_dir() {
                let (b, i) = self.delete_dir_recursive(&child_path, dry_run)?;
                total_bytes = total_bytes.saturating_add(b);
                total_items += i;
            }
        }

        if !dry_run {
            // Only remove dir if empty (sockets/locked files inside remain untouched without failing catastrophically)
            let _ = fs::remove_dir(dir);
        }

        Ok((total_bytes, total_items.max(1)))
    }
}

/// Computes actual disk bytes occupied by a file (preferring `len()`, while handling sparse files cleanly).
pub fn file_allocated_or_len(meta: &fs::Metadata) -> u64 {
    let blocks_bytes = meta.blocks().saturating_mul(512);
    let logical = meta.len();
    if blocks_bytes > 0 && blocks_bytes < logical {
        // Sparse file: report real disk blocks consumed
        blocks_bytes
    } else {
        logical
    }
}

/// Computes total non-symlink-following size of a path in bytes.
pub fn compute_path_size(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    let ft = meta.file_type();
    if ft.is_symlink() || ft.is_file() {
        return file_allocated_or_len(&meta);
    }
    if !ft.is_dir() {
        return 0;
    }

    let mut sum = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for entry in rd.flatten() {
            sum = sum.saturating_add(compute_path_size(&entry.path()));
        }
    }
    sum
}
