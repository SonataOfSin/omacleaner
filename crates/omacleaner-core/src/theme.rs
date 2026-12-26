use crate::env_detect::read_active_omarchy_theme_name;
use crate::paths::SystemPaths;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;

/// Represents an Omarchy-compatible color palette used to style the GTK4/libadwaita UI
/// and custom Cairo visualizations dynamically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemePalette {
    pub name: String,
    pub is_live_omarchy: bool,
    pub background: String,
    pub surface: String,
    pub surface_elevated: String,
    pub border: String,
    pub foreground: String,
    pub muted_foreground: String,
    pub accent: String,
    pub success: String,
    pub warning: String,
    pub danger: String,
    pub info: String,
}

impl ThemePalette {
    /// Loads the active Omarchy theme from `~/.local/state/omarchy/current/theme/colors.toml` (v4)
    /// or `~/.config/omarchy/current/theme/colors.toml` (v3), falling back to a named preset or
    /// the signature Omarchy Tokyo Night dark palette.
    pub fn resolve(paths: &SystemPaths, override_preset: Option<&str>) -> Self {
        if let Some(preset) = override_preset {
            if preset != "auto" {
                if let Some(p) = Self::preset(preset) {
                    return p;
                }
            }
        }

        let candidates = [
            paths.state_dir.join("omarchy/current/theme/colors.toml"),
            paths.config_dir.join("omarchy/current/theme/colors.toml"),
        ];

        for path in &candidates {
            if let Ok(raw) = fs::read_to_string(path) {
                if let Some(mut palette) = Self::from_omarchy_toml(&raw) {
                    if let Some(name) = read_active_omarchy_theme_name(paths) {
                        palette.name = format!("Omarchy Live ({name})");
                    }
                    palette.is_live_omarchy = true;
                    return palette;
                }
            }
        }

        Self::tokyo_night()
    }

    /// Parses Omarchy's `colors.toml` format (`background`, `foreground`, `accent`, `color0..15`).
    pub fn from_omarchy_toml(raw: &str) -> Option<Self> {
        let parsed: toml::Value = toml::from_str(raw).ok()?;
        let table = parsed.as_table()?;
        let mut map = HashMap::new();
        for (k, v) in table {
            if let Some(s) = v.as_str() {
                map.insert(k.to_ascii_lowercase(), normalize_hex(s));
            }
        }

        let background = map
            .get("background")
            .cloned()
            .unwrap_or_else(|| "#16171d".to_string());
        let foreground = map
            .get("foreground")
            .cloned()
            .unwrap_or_else(|| "#e6e9ef".to_string());
        let accent = map
            .get("accent")
            .or_else(|| map.get("color4"))
            .cloned()
            .unwrap_or_else(|| "#7aa2f7".to_string());

        let surface = lighten_hex(&background, 10);
        let surface_elevated = lighten_hex(&background, 18);
        let border = lighten_hex(&background, 28);
        let muted_foreground = map
            .get("color8")
            .cloned()
            .unwrap_or_else(|| "#8b93a6".to_string());
        let danger = map
            .get("color1")
            .cloned()
            .unwrap_or_else(|| "#f7768e".to_string());
        let success = map
            .get("color2")
            .cloned()
            .unwrap_or_else(|| "#9ece6a".to_string());
        let warning = map
            .get("color3")
            .cloned()
            .unwrap_or_else(|| "#e0af68".to_string());
        let info = map
            .get("color6")
            .cloned()
            .unwrap_or_else(|| "#7dcfff".to_string());

        Some(Self {
            name: "Omarchy Live".to_string(),
            is_live_omarchy: true,
            background,
            surface,
            surface_elevated,
            border,
            foreground,
            muted_foreground,
            accent,
            success,
            warning,
            danger,
            info,
        })
    }

    pub fn builtin_presets() -> Vec<Self> {
        vec![
            Self::tokyo_night(),
            Self::matte_black(),
            Self::catppuccin_mocha(),
            Self::kanagawa(),
            Self::nord(),
            Self::rose_pine(),
            Self::gruvbox_dark(),
            Self::everforest(),
        ]
    }

    pub fn preset(id: &str) -> Option<Self> {
        match id.to_ascii_lowercase().as_str() {
            "tokyo-night" | "tokyo_night" | "tokyo night" => Some(Self::tokyo_night()),
            "matte-black" | "matte_black" | "matte black" => Some(Self::matte_black()),
            "catppuccin" | "catppuccin-mocha" | "catppuccin mocha" => {
                Some(Self::catppuccin_mocha())
            }
            "kanagawa" => Some(Self::kanagawa()),
            "nord" => Some(Self::nord()),
            "rose-pine" | "rose_pine" | "rose pine" => Some(Self::rose_pine()),
            "gruvbox" | "gruvbox-dark" | "gruvbox_dark" | "gruvbox dark" => {
                Some(Self::gruvbox_dark())
            }
            "everforest" => Some(Self::everforest()),
            _ => None,
        }
    }

    pub fn tokyo_night() -> Self {
        Self {
            name: "Tokyo Night".to_string(),
            is_live_omarchy: false,
            background: "#13141c".to_string(),
            surface: "#1b1d28".to_string(),
            surface_elevated: "#232635".to_string(),
            border: "#2e3347".to_string(),
            foreground: "#e4e8f5".to_string(),
            muted_foreground: "#8992b0".to_string(),
            accent: "#7aa2f7".to_string(),
            success: "#9ece6a".to_string(),
            warning: "#e0af68".to_string(),
            danger: "#f7768e".to_string(),
            info: "#7dcfff".to_string(),
        }
    }

    pub fn matte_black() -> Self {
        Self {
            name: "Matte Black".to_string(),
            is_live_omarchy: false,
            background: "#0f0f11".to_string(),
            surface: "#17171b".to_string(),
            surface_elevated: "#202026".to_string(),
            border: "#2c2c35".to_string(),
            foreground: "#ededf0".to_string(),
            muted_foreground: "#8e8e99".to_string(),
            accent: "#e5a93b".to_string(),
            success: "#7ec88b".to_string(),
            warning: "#e5a93b".to_string(),
            danger: "#e06c75".to_string(),
            info: "#6ab0f3".to_string(),
        }
    }

    pub fn catppuccin_mocha() -> Self {
        Self {
            name: "Catppuccin Mocha".to_string(),
            is_live_omarchy: false,
            background: "#181825".to_string(),
            surface: "#1e1e2e".to_string(),
            surface_elevated: "#292a3d".to_string(),
            border: "#363850".to_string(),
            foreground: "#cdd6f4".to_string(),
            muted_foreground: "#9399b2".to_string(),
            accent: "#cba6f7".to_string(),
            success: "#a6e3a1".to_string(),
            warning: "#f9e2af".to_string(),
            danger: "#f38ba8".to_string(),
            info: "#89dceb".to_string(),
        }
    }

    pub fn kanagawa() -> Self {
        Self {
            name: "Kanagawa".to_string(),
            is_live_omarchy: false,
            background: "#16161d".to_string(),
            surface: "#1f1f28".to_string(),
            surface_elevated: "#2a2a37".to_string(),
            border: "#363646".to_string(),
            foreground: "#dcd7ba".to_string(),
            muted_foreground: "#938aa9".to_string(),
            accent: "#7e9cd8".to_string(),
            success: "#98bb6c".to_string(),
            warning: "#e6c384".to_string(),
            danger: "#e46876".to_string(),
            info: "#7fb4ca".to_string(),
        }
    }

    pub fn nord() -> Self {
        Self {
            name: "Nord".to_string(),
            is_live_omarchy: false,
            background: "#242933".to_string(),
            surface: "#2e3440".to_string(),
            surface_elevated: "#3b4252".to_string(),
            border: "#4c566a".to_string(),
            foreground: "#eceff4".to_string(),
            muted_foreground: "#9aa5b8".to_string(),
            accent: "#88c0d0".to_string(),
            success: "#a3be8c".to_string(),
            warning: "#ebcb8b".to_string(),
            danger: "#bf616a".to_string(),
            info: "#81a1c1".to_string(),
        }
    }

    pub fn rose_pine() -> Self {
        Self {
            name: "Rose Pine".to_string(),
            is_live_omarchy: false,
            background: "#191724".to_string(),
            surface: "#1f1d2e".to_string(),
            surface_elevated: "#26233a".to_string(),
            border: "#403d52".to_string(),
            foreground: "#e0def4".to_string(),
            muted_foreground: "#908caa".to_string(),
            accent: "#c4a7e7".to_string(),
            success: "#9ccfd8".to_string(),
            warning: "#f6c177".to_string(),
            danger: "#eb6f92".to_string(),
            info: "#31748f".to_string(),
        }
    }

    pub fn gruvbox_dark() -> Self {
        Self {
            name: "Gruvbox Dark".to_string(),
            is_live_omarchy: false,
            background: "#1d2021".to_string(),
            surface: "#282828".to_string(),
            surface_elevated: "#32302f".to_string(),
            border: "#504945".to_string(),
            foreground: "#ebdbb2".to_string(),
            muted_foreground: "#a89984".to_string(),
            accent: "#fabd2f".to_string(),
            success: "#b8bb26".to_string(),
            warning: "#fe8019".to_string(),
            danger: "#fb4934".to_string(),
            info: "#83a598".to_string(),
        }
    }

    pub fn everforest() -> Self {
        Self {
            name: "Everforest".to_string(),
            is_live_omarchy: false,
            background: "#1e2326".to_string(),
            surface: "#272e33".to_string(),
            surface_elevated: "#2e383c".to_string(),
            border: "#414b50".to_string(),
            foreground: "#d3c6aa".to_string(),
            muted_foreground: "#859289".to_string(),
            accent: "#a7c080".to_string(),
            success: "#83c092".to_string(),
            warning: "#dbbc7f".to_string(),
            danger: "#e67e80".to_string(),
            info: "#7fbbb3".to_string(),
        }
    }

    pub fn parse_rgb(hex: &str) -> (f64, f64, f64) {
        let clean = hex.trim().trim_start_matches('#');
        if clean.len() >= 6 {
            let r = u8::from_str_radix(&clean[0..2], 16).unwrap_or(122) as f64 / 255.0;
            let g = u8::from_str_radix(&clean[2..4], 16).unwrap_or(162) as f64 / 255.0;
            let b = u8::from_str_radix(&clean[4..6], 16).unwrap_or(247) as f64 / 255.0;
            (r, g, b)
        } else {
            (0.48, 0.64, 0.97)
        }
    }
}

fn normalize_hex(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.starts_with('#') && trimmed.len() >= 7 {
        trimmed[..7].to_string()
    } else if trimmed.len() == 6 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        format!("#{trimmed}")
    } else {
        "#7aa2f7".to_string()
    }
}

fn lighten_hex(hex: &str, delta: u8) -> String {
    let clean = hex.trim_start_matches('#');
    if clean.len() < 6 {
        return "#1f222e".to_string();
    }
    let r = u8::from_str_radix(&clean[0..2], 16)
        .unwrap_or(22)
        .saturating_add(delta);
    let g = u8::from_str_radix(&clean[2..4], 16)
        .unwrap_or(23)
        .saturating_add(delta);
    let b = u8::from_str_radix(&clean[4..6], 16)
        .unwrap_or(29)
        .saturating_add(delta);
    format!("#{r:02x}{g:02x}{b:02x}")
}
