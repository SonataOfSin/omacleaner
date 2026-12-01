#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"

echo "=== OmaCleaner Installer ==="
echo "Source directory: $SCRIPT_DIR"

# 1. Check build & runtime dependencies on Arch / Omarchy
missing_pkgs=()
command -v cargo >/dev/null 2>&1 || missing_pkgs+=(rust)
command -v pkg-config >/dev/null 2>&1 || missing_pkgs+=(pkgconf)
pkg-config --exists gtk4 2>/dev/null || missing_pkgs+=(gtk4)
pkg-config --exists libadwaita-1 2>/dev/null || missing_pkgs+=(libadwaita)

if [ "${#missing_pkgs[@]}" -gt 0 ]; then
    echo "Missing build dependencies: ${missing_pkgs[*]}"
    if command -v pacman >/dev/null 2>&1; then
        echo "Installing dependencies via pacman..."
        sudo env OMARCHY_ALLOW_DIRECT_PACMAN=1 pacman -S --needed --noconfirm "${missing_pkgs[@]}"
    else
        echo "Please install: ${missing_pkgs[*]} and re-run ./install.sh"
        exit 1
    fi
fi

# 2. Build release binaries
echo "Building OmaCleaner (GUI + CLI) in release mode..."
cd "$SCRIPT_DIR"
cargo build --release --workspace

# 3. Install user binaries, desktop entry, and icon (no sudo required)
mkdir -p "$BIN_DIR" "$APP_DIR" "$ICON_DIR"
install -Dm755 "$SCRIPT_DIR/target/release/omacleaner" "$BIN_DIR/omacleaner"
install -Dm755 "$SCRIPT_DIR/target/release/omacleaner-cli" "$BIN_DIR/omacleaner-cli"
install -Dm644 "$SCRIPT_DIR/packaging/org.omarchy.OmaCleaner.svg" "$ICON_DIR/org.omarchy.OmaCleaner.svg"

sed "s|^Exec=omacleaner$|Exec=$BIN_DIR/omacleaner|" \
    "$SCRIPT_DIR/packaging/org.omarchy.OmaCleaner.desktop" \
    > "$APP_DIR/org.omarchy.OmaCleaner.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APP_DIR" 2>/dev/null || true
fi

# 4. Ensure ~/.local/bin is in PATH for future shells
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
    for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
        if [ -f "$rc" ] && ! grep -q '\.local/bin' "$rc"; then
            printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$rc"
            echo "Added ~/.local/bin to $rc"
        fi
    done
fi

echo ""
echo "Installed successfully!"
echo "  GUI : $BIN_DIR/omacleaner"
echo "  CLI : $BIN_DIR/omacleaner-cli"
echo "  App : $APP_DIR/org.omarchy.OmaCleaner.desktop (available in Super + Space launcher)"
echo ""
echo "Run 'omacleaner' now (or open it from the Omarchy top bar widget / Super + Space)."
