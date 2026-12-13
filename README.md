# OmaCleaner — System Cleaner, Storage Analyzer & Optimizer for Omarchy Linux

**OmaCleaner** is a native Rust + GTK4/libadwaita desktop maintenance utility engineered specifically for **Omarchy Linux** (3.x and 4.x *Quattro*) and Arch-based desktops. It combines intelligent space recovery, visual storage analysis, session startup management, and zero-overhead scheduled maintenance in a minimalist dark interface that automatically follows your active Omarchy theme.

---

## Core Capabilities

### 1. Smart Cleanup Engine
Detects, previews, and safely cleans 10 distinct Linux & Omarchy maintenance categories:
- **Pacman Package Cache** (`/var/cache/pacman/pkg`) — retains configurable recent versions (default `2`) via official `paccache` (`pacman-contrib`) or built-in ALPM version-ordered archive pruning; honors `/var/lib/pacman/db.lck` and never triggers `pacman -Syu`.
- **AUR Helper Cache** (`~/.cache/yay`, `~/.cache/paru`) — cleans compiled PKGBUILD source trees and tarballs while preserving helper state files (`vcs.json`, `completion.cache`).
- **Orphaned Packages** (`pacman -Qdtq`) — identifies unused dependencies, filters candidates against an Omarchy & Arch critical package shield, and requires explicit confirmation before invoking `pacman -Rns` via Polkit (`pkexec`) with `OMARCHY_ALLOW_DIRECT_PACMAN=1`.
- **User Application Caches** (`~/.cache`) — clears regenerable shader, compiler, streaming, and package caches (`mesa_shader_cache`, `pip`, `uv`, `go-build`, `pnpm`, `spotify`, `obsidian`, etc.) while skipping live Unix sockets and locks.
- **Browser Caches** — dynamically detects **Chromium** (Omarchy default), **Brave**, **Google Chrome**, **Firefox**, **Zen Browser**, **LibreWolf**, and **Vivaldi**. Cleans HTTP/GPU caches only — **never** touches cookies, logins, bookmarks, history, or extensions, and automatically skips any browser that is currently open.
- **Thumbnail Cache** (`~/.cache/thumbnails`) — clears cached preview thumbnails.
- **Outdated Temporary Files** (`/tmp`, `/var/tmp`) — removes stale user-owned temporary files past a configurable age threshold (default `48h`), skipping X11/Wayland/Hyprland/PipeWire/SSH/tmux sockets and open file descriptors.
- **Systemd Journal Logs** (`/var/log/journal`) — vacuums archived logs above your configured size limit via `journalctl --vacuum-size`.
- **Flatpak Unused Runtimes & App Caches** — prunes unused Flatpak runtimes (`flatpak uninstall --unused`) and `~/.var/app/*/cache` directories without touching `~/.var/app/*/data` or `config`.
- **Trash Bin** (`~/.local/share/Trash`) — permanently empties deleted files only after explicit user confirmation.

### 2. Visual Disk Analyzer
- Displays mount capacity, used space, and free space via native `statvfs`.
- Breaks down storage into proportional visual categories (`System & App Caches`, `Documents & Projects`, `Downloads`, `Media`, `Apps & Toolchains`, `Logs & Trash`).
- Identifies **Largest Directories** and **Unusually Large Files** with one-click **Open Containing Folder** inspection — strictly read-only, never auto-deleting personal files.

### 3. Automatic Maintenance (`systemd --user`)
- Schedules **Daily**, **Weekly**, or **Monthly** low-risk maintenance via `~/.config/systemd/user/omacleaner-maintenance.{service,timer}` (`Nice=19`, `IOSchedulingClass=idle`, zero background daemon RAM when idle).
- Enforces hard safety locks preventing high-risk categories (`Orphaned Packages`, `Trash`) from ever running unattended.

### 4. Startup & Background Optimization
- Inspects and toggles **Omarchy 4 Lua autostart** (`~/.config/hypr/autostart.lua`), **Hyprland conf autostart** (`~/.config/hypr/autostart.conf`), and **XDG Autostart** (`~/.config/autostart/*.desktop`) with automatic `.omacleaner.bak` backups.
- Displays active `systemd` user/system background services sorted by live memory usage while shielding critical desktop & OS daemons (`quickshell`, `waybar`, `mako`, `walker`, `hypridle`, `pipewire`, `wireplumber`, `dbus`, `NetworkManager`, `iwd`).

### 5. Antivirus & Security Shield — six detection layers
Designed from how modern Linux AV/EDR tools (ClamAV, rkhunter, YARA, Elastic Defend) actually catch 2026-era threats, with every rule tuned to avoid false positives on developer desktops. Every scan reports which layers ran (`active_engines`).

1. **SHA-256 Signature DB** — zero-dependency FIPS-180-4 hasher, built-in EICAR/test indicators, and your own hashes: `omacleaner-cli av --add-signature <sha256>:<Name>` (validated, stored `0600` in `~/.local/share/omacleaner/signatures.json`).
2. **YARA-Lite Multi-Pattern Heuristics** — rules that require *combinations* of indicators, not single keywords:
   - `Heur.Linux.CredentialHarvester` — ≥2 distinct credential stores (`.npmrc`/`_authToken`, `.pypirc`, `.aws/credentials`, `.kube/config`, `.ssh/id_*`, browser `Login Data`, …) plus a network exfiltration primitive (or one store plus a webhook/Telegram/Discord/paste endpoint).
   - `Heur.Linux.RootkitOrTunnelDropper` — writes to `/etc/ld.so.preload`, compiles `gcc -shared -fPIC` hooks into temp, or deploys GSocket (`gs-netcat`).
   - `Heur.Linux.SystemdUserImplant` — `ExecStart=` running from `/tmp`, `/dev/shm`, `memfd:` or a hidden file.
   - Plus reverse shells, Stratum miners, pipe-to-shell droppers, and `LD_PRELOAD` hijacks; Omarchy hooks, `autostart.*`, shell profiles and `~/.config/systemd/user` are treated as persistence locations.
3. **ELF Entropy & Masquerade Inspector** — real Shannon entropy (`H = −Σ p·log₂p`) over the first 64 KB: flags UPX-packed or encrypted ELF files (`≥ 7.25` bits/byte or `UPX!`) in Downloads/Desktop/temp, ELF binaries disguised as `.pdf`/`.jpg`/`.txt`/… anywhere in scope (`Heur.Linux.ElfMasquerade`), and hidden temp executables.
4. **Fileless `memfd` & `/proc/<pid>/maps` Guard** — `/proc/<pid>/exe → /memfd:…` (fileless execution; container runtimes like `runc` are exempt), deleted temp binaries, process `LD_PRELOAD` from temp/hidden paths, and executable shared objects mapped from `/tmp` or `/dev/shm`.
5. **Rootkit & SUID Integrity Auditor** — non-empty `/etc/ld.so.preload` (`Rootkit.Linux.LdSoPreload`, review-only — never modified), SUID/SGID binaries in Downloads/Desktop/`~/.local/bin`/`/tmp` with one-click bit stripping inside `$HOME`, plus `~/.ssh` (`0700`/`0600`), `~/.gnupg` (`0700`) and world-writable hook auditing with one-click repair.
6. **Live `/proc/net/tcp{,6}` C2 Socket Guard** — parsed natively (no `ss`/`netstat`): established connections to Metasploit/RAT/Stratum/IRC-botnet ports (`4444`, `1337`, `31337`, `3333`, `5555`, `14444`, `6667`, `6697`) and non-loopback listeners on `4444`/`1337`/`31337`.

Supporting features:
- **Quarantine Vault**: Isolates detected files inside `~/.local/share/omacleaner/quarantine/` (`0700`) using XOR armoring (`OMACLEANER_QVAULT_V1`) and read-only `0400` permissions, with safe `0600` restoration, permanent deletion, and SHA-256 trust allowlisting. OS directories (`/usr`, `/etc`, `/boot`, …) can never be quarantined.
- **Optional ClamAV Bridge**: Automatically integrates `clamscan` detections and `freshclam` signature updates when ClamAV is installed (shown as a 7th layer).

> **Honest scope**: OmaCleaner's shield is a heuristic, user-space detector. It does not replace kernel-level EDR, cannot see kernel/eBPF rootkits that hide from `/proc`, and its built-in hash list is intentionally small — use `--add-signature` or ClamAV for broader known-malware coverage. Findings are advisory: nothing is deleted without your click, and process/socket findings are report-only.

### 6. Live Omarchy Theme Integration
- Automatically parses `~/.local/state/omarchy/current/theme/colors.toml` (Omarchy 4) or `~/.config/omarchy/current/theme/colors.toml` (Omarchy 3), plus built-in presets (`Tokyo Night`, `Matte Black`, `Catppuccin Mocha`, `Kanagawa`, `Nord`).

---

## Safety Guarantees

- **Strict Path Allowlist & Symlink No-Follow**: `SafetyGuard` validates every deletion path, blocks `..` traversal, refuses to follow symlinks into directories (`symlink_metadata`), and explicitly protects `Documents`, `Pictures`, `Videos`, `Music`, `Downloads`, `Projects`, `Windows`, `.ssh`, `.gnupg`, `.config`, `.local/state`, `/boot`, `/etc`, `/usr`, and `/.snapshots`.
- **Zero `sudo rm -rf`**: Never shells out to `rm -rf`. Privileged operations strictly invoke allowlisted system utilities (`paccache`, `journalctl`, `pacman`) with structured argument arrays via `pkexec`.
- **Dry-Run & Itemized Previews**: Every cleanup category supports dry-run simulation and item-by-item path/package inspection before execution.
- **Full Audit Trail**: Logs all operations to `~/.local/share/omacleaner/logs/omacleaner.log` and `~/.local/share/omacleaner/history.json`.

---

## Installation

### Option A: Omarchy Shell Plugin (`omarchy plugin add`) — Recommended
Install directly into Omarchy 4 (*Quattro*) as a native top-bar widget and dropdown panel:
```bash
omarchy plugin add https://github.com/SonataOfSin/omacleaner.git --enable
```
Because `omarchy plugin add` never runs build scripts automatically, build and register the native GTK4 GUI (`omacleaner`), CLI (`omacleaner-cli`), and `Super + Space` launcher entry once by either clicking **Build App** in the top-bar dropdown or running:
```bash
~/.config/omarchy/plugins/io.github.sonataofsin.omacleaner/install.sh
```
Then launch the full desktop GUI anytime with `omacleaner`, from `Super + Space` → **OmaCleaner**, or via **Open App** in the top-bar widget.
- Reposition the bar widget anytime:
  ```bash
  omarchy bar move io.github.sonataofsin.omacleaner --section right
  ```
- Update or remove via Omarchy's plugin manager:
  ```bash
  omarchy plugin update io.github.sonataofsin.omacleaner
  omarchy plugin remove io.github.sonataofsin.omacleaner
  ```

> **Note on Privilege Boundaries**: `omarchy plugin add` never executes install hooks or requests `sudo`. The Quickshell bar widget runs as your normal user and only performs read-only scans or safe user-level Quick Clean via `omacleaner-cli`. System-level cleanups (Pacman cache, systemd journal, orphaned packages) are only available through the standalone desktop app or CLI with explicit Polkit (`pkexec`) confirmation.

### Option B: Native Arch / Omarchy Package (`makepkg`)
```bash
# Install build & runtime dependencies on Arch / Omarchy
sudo env OMARCHY_ALLOW_DIRECT_PACMAN=1 pacman -S --needed base-devel cargo gtk4 libadwaita polkit pacman-contrib

# Build and install package
cd packaging
makepkg -si
```

### Option C: Build from Source (`Makefile` / `Cargo`)
```bash
cargo build --release --locked --workspace
sudo make install
```

---

## Usage

### Desktop Application (GUI)
Launch **OmaCleaner** from Walker (`Super + Space` → `OmaCleaner`) or run:
```bash
omacleaner
```

### Command-Line & Headless Tool (`omacleaner-cli`)
```bash
# Inspect detected Omarchy environment, theme, and system utilities
omacleaner-cli status

# Scan all 10 categories and display recoverable space
omacleaner-cli scan

# Simulate cleanup without deleting any files (Dry-Run)
omacleaner-cli clean --deep --dry-run

# Run safe Quick Clean (low-risk user caches, thumbnails, stale temp files)
omacleaner-cli clean --quick

# Run read-only storage & large-file analysis
omacleaner-cli analyze

# View intelligent space-recovery recommendations
omacleaner-cli recommendations

# Inspect startup entries and active background services
omacleaner-cli startup

# Run Antivirus & Security Shield quick scan
omacleaner-cli av --quick

# Run Full Home scan and isolate detected threats into Quarantine Vault
omacleaner-cli av --full --quarantine-all

# Scan a custom folder and repair insecure SSH/GPG/hook permissions
omacleaner-cli av --path ~/Downloads --fix-permissions

# List, restore, or update signatures in the Quarantine Vault
omacleaner-cli av --list-quarantine
omacleaner-cli av --update-defs

# Add your own threat hash (SHA-256) to the signature database
omacleaner-cli av --add-signature <64-hex-sha256>:Trojan.My.Sample

# Enable weekly automatic low-risk maintenance via systemd --user timer
omacleaner-cli schedule --enable true --frequency weekly

# View audit history (supports --json on all subcommands)
omacleaner-cli history
```

---

## Running Tests
```bash
cargo test --locked --workspace
```
