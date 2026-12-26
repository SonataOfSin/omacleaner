# OmaCleaner — System Cleaner, Storage Analyzer, Optimizer & 8-Layer Security Shield for Omarchy Linux

**OmaCleaner** (`v0.4.0`) is a native Rust + GTK4/libadwaita desktop maintenance and user-space security suite engineered for **Omarchy Linux** (3.x and 4.x *Quattro*) and Arch-based desktops. It combines intelligent space recovery across 13 categories, stale project build & SHA-256 duplicate analysis, session startup optimization, an 8-layer Linux AV/EDR security shield with cryptographic integrity baselining, and an 8-point **System Doctor** in a minimalist dark interface (and Quickshell top-bar plugin) that automatically follows your active Omarchy theme.

![OmaCleaner Preview](preview.png)

---

## Core Capabilities

### 1. Smart Cleanup Engine (13 Categories + Item Exclusions & Single-Prompt Polkit Batching)
Detects, previews, and safely cleans 13 distinct Linux & Omarchy maintenance categories with persistent per-item exclusion rules (`excluded_items`) and single-prompt batched Polkit (`pkexec`) authorization when multiple privileged categories are selected:
- **Pacman Package Cache** (`/var/cache/pacman/pkg`) — retains configurable recent versions (default `2`) via official `paccache` (`pacman-contrib`) or built-in ALPM version-ordered archive pruning; honors `/var/lib/pacman/db.lck` and never triggers `pacman -Syu`.
- **AUR Helper Cache** (`~/.cache/yay`, `~/.cache/paru`) — cleans compiled PKGBUILD source trees and tarballs while preserving helper state files (`vcs.json`, `completion.cache`).
- **Orphaned Packages** (`pacman -Qdtq`) — batches size queries in a single `pacman -Qi` pass, filters candidates against an Omarchy & Arch critical package shield, and requires explicit confirmation before invoking `pacman -Rns` via Polkit (`pkexec`) with `OMARCHY_ALLOW_DIRECT_PACMAN=1`.
- **User Application Caches** (`~/.cache`) — clears regenerable shader, compiler, streaming, and package caches (`mesa_shader_cache`, `pip`, `uv`, `go-build`, `pnpm`, `spotify`, `obsidian`, etc.) while skipping live Unix sockets and locks.
- **Developer Toolchain Caches** (`~/.cargo/registry/cache`, `~/.npm/_cacache`, `~/.npm/_logs`, `~/.bun/install/cache`, `~/.gradle/caches`, `~/.gradle/wrapper/dists`, `~/.composer/cache`, `~/.m2/repository/.cache`) — reclaims package tarball caches while shielding `~/.cargo/bin`, `~/.cargo/credentials*`, `~/.npmrc`, and `~/.pypirc`, and automatically skips cleanup while `cargo`/`rustc`/`npm`/`bun`/`gradle`/`mvn` builds are running.
- **Browser Caches** — dynamically detects **Chromium** (Omarchy default), **Brave**, **Google Chrome**, **Firefox**, **Zen Browser**, **LibreWolf**, and **Vivaldi**. Cleans HTTP/GPU caches only — **never** touches cookies, logins, bookmarks, history, or extensions, and skips any running browser.
- **Thumbnail Cache** (`~/.cache/thumbnails`) — clears cached preview thumbnails.
- **Outdated Temporary Files** (`/tmp`, `/var/tmp`) — removes stale user-owned temporary files past a configurable age threshold (default `48h`), skipping X11/Wayland/Hyprland/PipeWire/SSH/tmux sockets and open file descriptors.
- **Systemd Journal Logs** (`/var/log/journal`) — vacuums archived logs above your configured size limit via `journalctl --vacuum-size`.
- **Systemd Crash Coredumps** (`/var/lib/systemd/coredump`) — prunes aged `.zst`/`.lz4` crash dumps past a configurable retention window (default `3 days`) via `coredumpctl` or direct age-filtered cleanup.
- **Container Build & Image Cache** (Docker BuildKit & Podman) — prunes dangling image layers and build cache slices without ever touching running/stopped containers or named volumes.
- **Flatpak Unused Runtimes & App Caches** — prunes unused Flatpak runtimes (`flatpak uninstall --unused`) and `~/.var/app/*/cache` directories without touching `~/.var/app/*/data` or `config`.
- **Trash Bin** (`~/.local/share/Trash`) — permanently empties deleted files only after explicit user confirmation.

### 2. Visual Disk Analyzer, Stale Project Builds & Zero-False-Positive Duplicate Finder
- Displays mount capacity, used space, and free space via native `statvfs` with proportional category slices, **Largest Directories**, and **Unusually Large Files**.
- **Stale Project Build Artifact Discovery**: Locates idle regenerable build outputs (`target/` next to `Cargo.toml`, `node_modules/` / `.next/` / `.nuxt/` / `.turbo/` next to `package.json`, `build/` with `CMakeLists.txt` + `CMakeCache.txt`, `.gradle/`, `zig-cache/`) untouched for `stale_build_min_age_days` (default `14d`). Explicit one-click **Clean Build Dir** re-verifies the adjacent project manifest before removing build output and never touches source code.
- **3-Stage Cryptographic SHA-256 Duplicate Finder**: Groups identical files with zero false positives (exact byte size → 8 KB head/tail pre-fingerprint → streaming FIPS-180-4 SHA-256). Duplicate removal moves selected copies to the **Freedesktop Trash** (`~/.local/share/Trash` with RFC `.trashinfo` metadata) rather than permanently unlinking personal files.

### 3. System Doctor (8-Point Health Diagnostics & Markdown Report Export)
- Evaluates disk pressure, reclaimable junk & stale builds, security posture, unmerged `/etc/*.pacnew` & `*.pacsave` files, failed systemd system/user units, Pacman database lock health, unattended maintenance schedule status, and Btrfs snapshot footprint — producing a `0–100` health score, letter grade, actionable remediations, and exportable Markdown audit reports (`Ctrl+D` in GUI or `omacleaner-cli doctor --export report.md`).

### 4. Automatic Maintenance (`systemd --user`)
- Schedules **Daily**, **Weekly**, or **Monthly** low-risk maintenance via `~/.config/systemd/user/omacleaner-maintenance.{service,timer}` (`Nice=19`, `IOSchedulingClass=idle`, zero background daemon RAM when idle).
- Optional automatic **Quick Security Shield Scan** during scheduled runs (`av_auto_scan_on_maintenance`), logging security alerts and emitting desktop notifications via `notify-send` if threats are found.
- Hard safety locks prevent high-risk categories (`Orphaned Packages`, `Trash`) from ever running unattended.

### 5. Startup & Background Optimization
- Inspects and toggles **Omarchy 4 Lua autostart** (`~/.config/hypr/autostart.lua`), **Hyprland conf autostart** (`~/.config/hypr/autostart.conf`), and **XDG Autostart** (`~/.config/autostart/*.desktop`) with automatic `.omacleaner.bak` backups.
- Batches systemd user/system unit property queries into a single IPC call per scope to display active background services sorted by live memory usage while shielding critical desktop & OS daemons (`quickshell`, `waybar`, `mako`, `walker`, `hypridle`, `pipewire`, `wireplumber`, `dbus`, `NetworkManager`, `iwd`).

### 6. Antivirus & Security Shield — 8 Active Protection Layers + Integrity Baseline
Designed around how Linux AV/EDR tools catch modern developer-targeted threats while avoiding false positives on developer workstations:

1. **SHA-256 Signature DB** — zero-dependency FIPS-180-4 hasher, built-in indicators, and full custom signature management (`--add-signature`, `--list-signatures`, `--remove-signature`, plus GUI modal; stored `0600` in `~/.local/share/omacleaner/signatures.json`).
2. **YARA-Lite Multi-Pattern Heuristics** — multi-indicator rules for credential harvesters (`.npmrc`, `.pypirc`, `.aws/credentials`, `.kube/config`, `.ssh/id_*`, browser `Login Data` + exfiltration primitives), rootkit/GSocket droppers, systemd user implants, reverse shells, Stratum miners, pipe-to-shell droppers, and `LD_PRELOAD` hijacks.
3. **ELF Entropy & Masquerade Inspector** — Shannon entropy (`H = −Σ p·log₂p`) over the first 64 KB to flag UPX-packed or encrypted ELF payloads (`≥ 7.25` bits/byte or `UPX!`), ELF binaries masquerading as documents/media (`Heur.Linux.ElfMasquerade`), and hidden temp executables.
4. **Live `/proc` Memory, Kernel-Thread Spoof & Ptrace Guard** — detects fileless `/proc/<pid>/exe → /memfd:…` execution (exempting container runtimes like `runc`), deleted temp executables, injected `/tmp` or `/dev/shm` `.so` mappings, process `LD_PRELOAD` hijacks, userland binaries masquerading as kernel threads (`[kworker/...]`, `[kthreadd]`), and unauthorized `TracerPid` `ptrace()` memory attachment on sensitive credential daemons (`ssh-agent`, `gpg-agent`, keyrings, password managers).
5. **Rootkit & SUID Integrity Auditor** — non-empty `/etc/ld.so.preload` (`Rootkit.Linux.LdSoPreload`, review-only), suspicious SUID/SGID binaries in user/temp paths with one-click bit stripping inside `$HOME`, and `~/.ssh` (`0700`/`0600`), `~/.gnupg` (`0700`), and hook permission auditing with one-click repair.
6. **Live `/proc/net/{tcp,tcp6,udp,udp6}` C2 Socket & PID Attribution Guard** — parses kernel socket tables natively and correlates socket inodes against `/proc/<pid>/fd/*` (`socket:[inode]`) to attribute outbound C2/RAT/Stratum/IRC-botnet connections and backdoor listeners directly to their owning PID and binary.
7. **Persistence Surface Auditor** — inspects `~/.config/environment.d/*.conf` (`LD_PRELOAD`/`PROMPT_COMMAND`/`BASH_ENV` hijacks), user crontabs, SSH `~/.ssh/authorized_keys` forced-command (`command="..."`) backdoors, poisoned executable `.git/hooks/*` inside project/download repositories, and trojanized `.desktop` launchers.
8. **Cryptographic Persistence Integrity Baseline** — seals SHA-256 + permission snapshots (`0600`) of shell profiles, `~/.ssh/authorized_keys`, `~/.config/environment.d`, Omarchy hooks, Hyprland autostart configs, systemd user units, `/etc/ld.so.preload`, and `/etc/hosts`, flagging silent tampering or newly injected files (`Integrity.Linux.BaselineTamper`).

Supporting features:
- **Animated Security Score Ring & Quarantine Vault**: Isolates detected files inside `~/.local/share/omacleaner/quarantine/` (`0700`) using XOR armoring (`OMACLEANER_QVAULT_V1`) and `0400` permissions, with safe `0600` restoration, permanent deletion, and SHA-256 trust allowlisting.
- **Optional ClamAV Bridge**: Integrates `clamscan` detections and `freshclam` signature updates when installed.

> **Honest scope**: OmaCleaner's shield is a heuristic, user-space detector. It does not replace kernel-level EDR, cannot see kernel/eBPF rootkits that hide from `/proc`, and findings never delete files or kill processes without explicit user action.

### 7. Live Omarchy Theme Integration & Keyboard Shortcuts
- Automatically parses `~/.local/state/omarchy/current/theme/colors.toml` (Omarchy 4) or `~/.config/omarchy/current/theme/colors.toml` (Omarchy 3), plus 8 built-in presets (`Tokyo Night`, `Matte Black`, `Catppuccin Mocha`, `Kanagawa`, `Nord`, `Rosé Pine`, `Gruvbox Dark`, `Everforest`).
- **Keyboard Shortcuts**: `Ctrl+R` (Full System + Quick Security Scan), `Ctrl+D` (System Doctor), `Ctrl+1`..`Ctrl+7` (Switch Views), `Ctrl+Q` (Quit).

---

## Safety Guarantees

- **Strict Path Allowlist & Symlink No-Follow**: `SafetyGuard` validates every deletion path, blocks `..` traversal, refuses to follow symlinks (`symlink_metadata`), and protects `Documents`, `Pictures`, `Videos`, `Music`, `Downloads`, `Projects`, `Windows`, `.ssh`, `.gnupg`, `.cargo/bin`, `.cargo/credentials*`, `.npmrc`, `.pypirc`, `.config`, `.local/state`, `/boot`, `/etc`, `/usr`, and `/.snapshots`.
- **Reversible Duplicate Removal**: Duplicate copies are moved to `~/.local/share/Trash` with `.trashinfo` restoration metadata — never permanently unlinked.
- **Zero `sudo rm -rf`**: Never shells out to `rm -rf`. Privileged operations strictly invoke allowlisted utilities (`paccache`, `journalctl`, `pacman`, `coredumpctl`, `/usr/bin/omacleaner-cli`) with structured argument arrays via `pkexec`.
- **Dry-Run, Exclusions & Full Audit Trail**: Every cleanup category supports dry-run simulation, per-item exclusions, and full logging to `~/.local/share/omacleaner/logs/omacleaner.log` and `history.json`.

---

## Installation & Removal

### Option A: Omarchy Shell Plugin (`omarchy plugin add`) — Recommended
Install directly into Omarchy 4 (*Quattro*) as a native Quickshell top-bar widget and dropdown panel:
```bash
omarchy plugin add https://github.com/SonataOfSin/omacleaner.git --enable
```
Because `omarchy plugin add` never runs build scripts automatically, build and register the native GTK4 GUI (`omacleaner`), CLI (`omacleaner-cli`), and `Super + Space` launcher entry once by clicking **Build App** in the top-bar dropdown or running:
```bash
~/.config/omarchy/plugins/io.github.sonataofsin.omacleaner/install.sh
```
- Reposition or update via Omarchy's plugin manager:
  ```bash
  omarchy bar move io.github.sonataofsin.omacleaner --section right
  omarchy plugin update io.github.sonataofsin.omacleaner
  ```

### Option B: Native Arch / Omarchy Package (`makepkg`)
```bash
sudo env OMARCHY_ALLOW_DIRECT_PACMAN=1 pacman -S --needed base-devel cargo gtk4 libadwaita polkit pacman-contrib
cd packaging && makepkg -si
```

### Option C: Build from Source (`Makefile` / `Cargo`)
```bash
cargo build --release --locked --workspace
sudo make install
```

### Removal / Uninstall
- **If installed via `omarchy plugin add` + `install.sh`**:
  ```bash
  ~/.config/omarchy/plugins/io.github.sonataofsin.omacleaner/install.sh --uninstall
  omarchy plugin remove io.github.sonataofsin.omacleaner
  ```
- **If installed via `makepkg` / `omarchy pkg`**: `omarchy pkg drop omacleaner`
- **If installed via `Makefile`**: `sudo make uninstall`

---

## Dependencies & License

- **License**: [MIT License](LICENSE)
- **Required (Omarchy / Arch runtime)**: `quickshell` (shipped with Omarchy 4), `gtk4`, `libadwaita`, `polkit`, `systemd`
- **Build-only (when compiling from source)**: `cargo` (`rust`), `pkgconf`
- **Optional runtime integrations**: `pacman-contrib` (`paccache`), `flatpak`, `clamav`, `libnotify` (`notify-send`), `docker` / `podman`

---

## Command-Line & Headless Usage (`omacleaner-cli`)

All subcommands support `--json` for scripting and Quickshell integration:
```bash
# Environment status or single-shot combined summary payload
omacleaner-cli status
omacleaner-cli summary --json

# 8-point System Doctor diagnostics & Markdown health report export
omacleaner-cli doctor
omacleaner-cli doctor --export ~/omacleaner-health-report.md

# Scan all 13 cleanup categories, manage exclusions, or clean (Dry-Run / Quick / Deep)
omacleaner-cli scan
omacleaner-cli clean --deep --dry-run
omacleaner-cli clean --quick --exclude ~/.npm/_cacache --save-exclusions
omacleaner-cli clean --list-exclusions

# Storage, stale project build, and SHA-256 duplicate analysis
omacleaner-cli analyze
omacleaner-cli analyze --clean-build ~/Projects/my-app/target
omacleaner-cli analyze --trash-duplicate ~/Downloads/archive-copy.tar.zst

# 8-layer Antivirus & Security Shield, custom signatures, and integrity baseline
omacleaner-cli av --quick
omacleaner-cli av --full --quarantine-all
omacleaner-cli av --path ~/Downloads --fix-permissions
omacleaner-cli av --add-signature <64-hex-sha256>:Trojan.Custom.Sample
omacleaner-cli av --list-signatures
omacleaner-cli av --remove-signature <64-hex-sha256>
omacleaner-cli av --baseline-save
omacleaner-cli av --baseline-verify

# Startup optimizer, recommendations, scheduled maintenance, and audit history
omacleaner-cli recommendations
omacleaner-cli startup
omacleaner-cli schedule --enable true --frequency weekly --av-scan true
omacleaner-cli history
omacleaner-cli history --clear
```

---

## Running Tests
```bash
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```
