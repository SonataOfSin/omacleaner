use omacleaner_core::ThemePalette;

/// Generates GTK4 / libadwaita CSS tailored to the active Omarchy `ThemePalette`.
pub fn generate_css(p: &ThemePalette) -> String {
    format!(
        r#"
        @define-color window_bg_color {bg};
        @define-color window_fg_color {fg};
        @define-color view_bg_color {bg};
        @define-color view_fg_color {fg};
        @define-color headerbar_bg_color {surface};
        @define-color headerbar_fg_color {fg};
        @define-color headerbar_border_color {border};
        @define-color card_bg_color {surface};
        @define-color card_fg_color {fg};
        @define-color popover_bg_color {elevated};
        @define-color popover_fg_color {fg};
        @define-color dialog_bg_color {surface};
        @define-color dialog_fg_color {fg};
        @define-color accent_bg_color {accent};
        @define-color accent_color {accent};
        @define-color accent_fg_color {bg};
        @define-color success_color {success};
        @define-color warning_color {warning};
        @define-color error_color {danger};

        window, .oma-root {{
            background-color: {bg};
            color: {fg};
            font-family: "Inter", "Cantarell", sans-serif;
        }}

        headerbar {{
            background-color: {surface};
            border-bottom: 1px solid {border};
            min-height: 46px;
        }}

        .oma-sidebar {{
            background-color: {surface};
            border-right: 1px solid {border};
            padding: 14px 10px;
        }}

        .oma-brand-title {{
            font-size: 16px;
            font-weight: 800;
            letter-spacing: 0.4px;
            color: {fg};
        }}

        .oma-brand-sub {{
            font-size: 11px;
            font-weight: 600;
            letter-spacing: 0.8px;
            color: {accent};
        }}

        .oma-nav-list {{
            background: transparent;
        }}

        .oma-nav-list row {{
            border-radius: 8px;
            margin: 2px 0;
            padding: 9px 12px;
            color: {muted};
            transition: background-color 140ms ease, color 140ms ease;
        }}

        .oma-nav-list row:hover {{
            background-color: {elevated};
            color: {fg};
        }}

        .oma-nav-list row:selected {{
            background-color: alpha({accent}, 0.16);
            color: {fg};
            border-left: 3px solid {accent};
            font-weight: 600;
        }}

        .oma-card {{
            background-color: {surface};
            border: 1px solid {border};
            border-radius: 12px;
            padding: 18px 20px;
        }}

        .oma-card-elevated {{
            background-color: {elevated};
            border: 1px solid {border};
            border-radius: 10px;
            padding: 14px 16px;
        }}

        .oma-hero-card {{
            background-image: linear-gradient(135deg, {surface} 0%, alpha({elevated}, 0.92) 100%);
            border: 1px solid {border};
            border-radius: 14px;
            padding: 22px 24px;
        }}

        .oma-section-title {{
            font-size: 18px;
            font-weight: 700;
            color: {fg};
        }}

        .oma-card-title {{
            font-size: 14px;
            font-weight: 700;
            letter-spacing: 0.2px;
            color: {fg};
        }}

        .oma-eyebrow {{
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 1.1px;
            color: {muted};
        }}

        .oma-metric-xl {{
            font-size: 28px;
            font-weight: 800;
            font-family: "JetBrains Mono", monospace;
            color: {fg};
        }}

        .oma-metric-lg {{
            font-size: 19px;
            font-weight: 700;
            font-family: "JetBrains Mono", monospace;
            color: {fg};
        }}

        .oma-mono {{
            font-family: "JetBrains Mono", monospace;
            font-size: 12px;
        }}

        .oma-muted {{
            color: {muted};
            font-size: 12.5px;
        }}

        .oma-pill-accent {{
            background-color: alpha({accent}, 0.16);
            color: {accent};
            border: 1px solid alpha({accent}, 0.35);
            border-radius: 999px;
            padding: 3px 10px;
            font-size: 11px;
            font-weight: 700;
        }}

        .oma-pill-safe {{
            background-color: alpha({success}, 0.16);
            color: {success};
            border: 1px solid alpha({success}, 0.35);
            border-radius: 999px;
            padding: 3px 10px;
            font-size: 11px;
            font-weight: 700;
        }}

        .oma-pill-warn {{
            background-color: alpha({warning}, 0.16);
            color: {warning};
            border: 1px solid alpha({warning}, 0.38);
            border-radius: 999px;
            padding: 3px 10px;
            font-size: 11px;
            font-weight: 700;
        }}

        .oma-pill-danger {{
            background-color: alpha({danger}, 0.16);
            color: {danger};
            border: 1px solid alpha({danger}, 0.38);
            border-radius: 999px;
            padding: 3px 10px;
            font-size: 11px;
            font-weight: 700;
        }}

        .oma-pill-muted {{
            background-color: {elevated};
            color: {muted};
            border: 1px solid {border};
            border-radius: 999px;
            padding: 3px 10px;
            font-size: 11px;
            font-weight: 600;
        }}

        button.oma-btn-primary {{
            background-color: {accent};
            color: {bg};
            font-weight: 700;
            border-radius: 9px;
            padding: 8px 18px;
            border: none;
        }}

        button.oma-btn-primary:hover {{
            background-color: alpha({accent}, 0.88);
        }}

        button.oma-btn-success {{
            background-color: {success};
            color: {bg};
            font-weight: 700;
            border-radius: 9px;
            padding: 8px 18px;
            border: none;
        }}

        button.oma-btn-deep {{
            background-color: {elevated};
            color: {fg};
            font-weight: 700;
            border-radius: 9px;
            padding: 8px 16px;
            border: 1px solid {border};
        }}

        button.oma-btn-deep:hover {{
            border-color: {accent};
            background-color: alpha({accent}, 0.14);
        }}

        .oma-progress-banner {{
            background-color: {elevated};
            border-bottom: 1px solid {border};
            padding: 8px 20px;
        }}

        progressbar trough {{
            background-color: {bg};
            border-radius: 999px;
            min-height: 7px;
        }}

        progressbar progress {{
            background-color: {accent};
            border-radius: 999px;
            min-height: 7px;
        }}

        .oma-row-item {{
            background-color: {surface};
            border: 1px solid {border};
            border-radius: 10px;
            padding: 12px 15px;
        }}

        .oma-row-item:hover {{
            border-color: alpha({accent}, 0.45);
        }}
        "#,
        bg = p.background,
        surface = p.surface,
        elevated = p.surface_elevated,
        border = p.border,
        fg = p.foreground,
        muted = p.muted_foreground,
        accent = p.accent,
        success = p.success,
        warning = p.warning,
        danger = p.danger,
    )
}
