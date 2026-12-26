use crate::style::generate_css;
use crate::widgets::{SecurityScoreRing, SegmentedStorageBar, SpaceRecoveryGauge};
use gtk4::gdk;
use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use omacleaner_core::{
    format_bytes, AntivirusEngine, AppConfig, AvScanProgress, AvScanReport, AvScanScope,
    BackgroundServiceInfo, CategoryId, CategoryScanResult, CleanExecutionReport, CleanProgress,
    CleanupEngine, CleanupHistoryEntry, CustomSignature, DiskAnalysisReport, DiskAnalyzer,
    DoctorCheckStatus, EnvironmentInfo, FullScanReport, HistoryStore, MaintenanceScheduler,
    MaintenanceStatus, QuarantineRecord, RecommendationEngine, RecommendedAction, RiskLevel,
    ScanProgress, ScheduleFrequency, StartupEntry, StartupOptimizer, SystemDoctor,
    SystemHealthReport, SystemPaths, ThemePalette, ThreatCategory, ThreatFinding, ThreatSeverity,
};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc;
use std::thread;

enum WorkerMessage {
    ScanStep {
        index: usize,
        total: usize,
        title: String,
    },
    ScanAndDiskFinished {
        scan: FullScanReport,
        disk: DiskAnalysisReport,
    },
    DiskOnlyFinished(DiskAnalysisReport),
    AvScanStep {
        index: usize,
        total: usize,
        area: String,
    },
    AvScanFinished(AvScanReport),
    CleanStep {
        index: usize,
        total: usize,
        title: String,
        dry_run: bool,
    },
    CleanFinished {
        report: CleanExecutionReport,
        rescan: FullScanReport,
        disk: DiskAnalysisReport,
    },
    StartupLoaded {
        startup: Vec<StartupEntry>,
        services: Vec<BackgroundServiceInfo>,
    },
    DoctorFinished(SystemHealthReport),
}

pub struct OmaCleanerApp {
    pub window: adw::ApplicationWindow,
    nav_list: gtk4::ListBox,
}

impl OmaCleanerApp {
    pub fn build(app: &adw::Application, css_provider: gtk4::CssProvider) -> Rc<Self> {
        let paths = SystemPaths::detect();
        let config = Rc::new(RefCell::new(AppConfig::load(&paths)));
        let env_info = EnvironmentInfo::detect(&paths);
        let initial_palette = {
            let cfg = config.borrow();
            ThemePalette::resolve(&paths, Some(&cfg.theme_preference))
        };
        css_provider.load_from_string(&generate_css(&initial_palette));

        let last_scan: Rc<RefCell<Option<FullScanReport>>> = Rc::new(RefCell::new(None));
        let last_disk: Rc<RefCell<Option<DiskAnalysisReport>>> = Rc::new(RefCell::new(None));
        let last_av: Rc<RefCell<Option<AvScanReport>>> = Rc::new(RefCell::new(None));
        let is_busy = Rc::new(RefCell::new(false));
        let is_av_busy = Rc::new(RefCell::new(false));

        let (tx, rx) = mpsc::channel::<WorkerMessage>();

        // Root ToastOverlay
        let toast_overlay = adw::ToastOverlay::new();

        // HeaderBar
        let header = adw::HeaderBar::new();
        let header_title_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        let distro_pill = gtk4::Label::new(Some(
            env_info
                .omarchy_version
                .as_ref()
                .map(|v| format!("Omarchy {v}"))
                .unwrap_or_else(|| env_info.distro_name.clone())
                .as_str(),
        ));
        distro_pill.add_css_class("oma-pill-accent");
        let theme_pill = gtk4::Label::new(Some(&format!("Theme: {}", initial_palette.name)));
        theme_pill.add_css_class("oma-pill-muted");
        header_title_box.append(&distro_pill);
        header_title_box.append(&theme_pill);
        header.set_title_widget(Some(&header_title_box));

        // Theme selector dropdown in HeaderBar (live Omarchy + 8 built-in presets)
        let theme_names = [
            "Auto (Omarchy Live)",
            "Tokyo Night",
            "Matte Black",
            "Catppuccin Mocha",
            "Kanagawa",
            "Nord",
            "Rose Pine",
            "Gruvbox Dark",
            "Everforest",
        ];
        let theme_ids = [
            "auto",
            "tokyo-night",
            "matte-black",
            "catppuccin-mocha",
            "kanagawa",
            "nord",
            "rose-pine",
            "gruvbox-dark",
            "everforest",
        ];
        let theme_dropdown = gtk4::DropDown::from_strings(&theme_names);
        theme_dropdown.set_tooltip_text(Some("Switch color palette or follow live Omarchy theme"));
        {
            let pref = config.borrow().theme_preference.clone();
            let idx = theme_ids.iter().position(|&id| id == pref).unwrap_or(0);
            theme_dropdown.set_selected(idx as u32);
        }
        header.pack_end(&theme_dropdown);

        let header_scan_btn = gtk4::Button::with_label("Scan System");
        header_scan_btn.set_icon_name("view-refresh-symbolic");
        header_scan_btn.set_tooltip_text(Some("Rescan system caches and storage (Ctrl+R)"));
        header.pack_start(&header_scan_btn);

        let header_doctor_btn = gtk4::Button::with_label("System Doctor");
        header_doctor_btn.set_tooltip_text(Some(
            "Run 8-point Omarchy System Health & Security diagnostics and export report (Ctrl+D)",
        ));
        header.pack_start(&header_doctor_btn);

        // Top Progress Banner (Revealer — non-blocking real-time scan/clean status)
        let progress_revealer = gtk4::Revealer::builder()
            .transition_type(gtk4::RevealerTransitionType::SlideDown)
            .reveal_child(false)
            .build();
        let progress_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        progress_box.add_css_class("oma-progress-banner");
        let progress_label = gtk4::Label::new(Some("Initializing system scan..."));
        progress_label.set_halign(gtk4::Align::Start);
        progress_label.add_css_class("oma-mono");
        let progress_bar = gtk4::ProgressBar::new();
        progress_box.append(&progress_label);
        progress_box.append(&progress_bar);
        progress_revealer.set_child(Some(&progress_box));

        // Left Sidebar + Main Stack
        let split_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
        split_box.set_vexpand(true);
        split_box.set_hexpand(true);

        let sidebar = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
        sidebar.set_width_request(232);
        sidebar.add_css_class("oma-sidebar");

        let brand_box = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        brand_box.set_margin_start(8);
        brand_box.set_margin_top(4);
        brand_box.set_margin_bottom(8);
        let brand_title = gtk4::Label::new(Some("OMACLEANER"));
        brand_title.set_halign(gtk4::Align::Start);
        brand_title.add_css_class("oma-brand-title");
        let brand_sub = gtk4::Label::new(Some("CLEANER & SECURITY"));
        brand_sub.set_halign(gtk4::Align::Start);
        brand_sub.add_css_class("oma-brand-sub");
        brand_box.append(&brand_title);
        brand_box.append(&brand_sub);
        sidebar.append(&brand_box);

        let nav_list = gtk4::ListBox::new();
        nav_list.set_selection_mode(gtk4::SelectionMode::Single);
        nav_list.add_css_class("oma-nav-list");
        nav_list.set_vexpand(true);

        let nav_items = [
            ("dashboard", "utilities-system-monitor-symbolic", "Dashboard"),
            ("cleanup", "user-trash-symbolic", "Smart Cleanup"),
            ("antivirus", "security-high-symbolic", "Antivirus & Security"),
            ("analyzer", "drive-harddisk-symbolic", "Disk Analyzer"),
            ("maintenance", "preferences-system-time-symbolic", "Auto Maintenance"),
            ("startup", "system-run-symbolic", "Startup & Services"),
            ("history", "document-open-recent-symbolic", "Cleanup History"),
        ];

        for (_id, icon, label) in &nav_items {
            let row_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
            let img = gtk4::Image::from_icon_name(icon);
            let lbl = gtk4::Label::new(Some(label));
            lbl.set_halign(gtk4::Align::Start);
            row_box.append(&img);
            row_box.append(&lbl);
            let row = gtk4::ListBoxRow::new();
            row.set_child(Some(&row_box));
            nav_list.append(&row);
        }
        sidebar.append(&nav_list);

        // Safety footer badge in sidebar
        let safety_footer = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        safety_footer.add_css_class("oma-card-elevated");
        let shield_lbl = gtk4::Label::new(Some("Safety Shield Active"));
        shield_lbl.set_halign(gtk4::Align::Start);
        shield_lbl.add_css_class("oma-card-title");
        let shield_sub = gtk4::Label::new(Some(
            "Personal files, logins & core packages strictly protected.",
        ));
        shield_sub.set_wrap(true);
        shield_sub.set_xalign(0.0);
        shield_sub.add_css_class("oma-muted");
        safety_footer.append(&shield_lbl);
        safety_footer.append(&shield_sub);
        sidebar.append(&safety_footer);

        let nav_stack = gtk4::Stack::builder()
            .transition_type(gtk4::StackTransitionType::Crossfade)
            .transition_duration(180)
            .hhomogeneous(false)
            .vhomogeneous(false)
            .hexpand(true)
            .vexpand(true)
            .build();

        // =========================================================================
        // 1. DASHBOARD VIEW
        // =========================================================================
        let dash_scroll = scrolled_page();
        let dash_root = page_container();

        let hero_card = gtk4::Box::new(gtk4::Orientation::Horizontal, 26);
        hero_card.add_css_class("oma-hero-card");

        let recovery_gauge = SpaceRecoveryGauge::new(initial_palette.clone());
        hero_card.append(&recovery_gauge.area);

        let hero_right = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
        hero_right.set_hexpand(true);
        hero_right.set_valign(gtk4::Align::Center);

        let hero_eyebrow = gtk4::Label::new(Some("SYSTEM STORAGE & RECOVERY OVERVIEW"));
        hero_eyebrow.set_halign(gtk4::Align::Start);
        hero_eyebrow.add_css_class("oma-eyebrow");

        let hero_storage_headline = gtk4::Label::new(Some("Scanning system storage..."));
        hero_storage_headline.set_halign(gtk4::Align::Start);
        hero_storage_headline.add_css_class("oma-metric-lg");

        let hero_storage_sub =
            gtk4::Label::new(Some("Calculating safe cache, log, and package recovery..."));
        hero_storage_sub.set_halign(gtk4::Align::Start);
        hero_storage_sub.add_css_class("oma-muted");

        let dash_storage_bar = SegmentedStorageBar::new(initial_palette.clone());

        let hero_actions = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        hero_actions.set_margin_top(4);

        let dash_scan_btn = gtk4::Button::with_label("Scan");
        dash_scan_btn.add_css_class("oma-btn-deep");

        let quick_clean_btn = gtk4::Button::with_label("Quick Clean");
        quick_clean_btn.add_css_class("oma-btn-primary");
        quick_clean_btn.set_tooltip_text(Some(
            "Safely clean low-risk user caches, thumbnails, and stale temp files",
        ));

        let deep_clean_btn = gtk4::Button::with_label("Deep Clean...");
        deep_clean_btn.add_css_class("oma-btn-deep");
        deep_clean_btn.set_tooltip_text(Some(
            "Preview and clean all categories including Pacman cache, journal logs, orphans & Trash",
        ));

        hero_actions.append(&dash_scan_btn);
        hero_actions.append(&quick_clean_btn);
        hero_actions.append(&deep_clean_btn);

        hero_right.append(&hero_eyebrow);
        hero_right.append(&hero_storage_headline);
        hero_right.append(&dash_storage_bar.area);
        hero_right.append(&hero_storage_sub);
        hero_right.append(&hero_actions);
        hero_card.append(&hero_right);
        dash_root.append(&hero_card);

        // Dashboard lower 2-column grid
        let dash_columns = gtk4::Box::new(gtk4::Orientation::Horizontal, 18);
        dash_columns.set_homogeneous(true);

        // Left column: Recommendations + Storage Analyzer Snapshot
        let dash_col_left = gtk4::Box::new(gtk4::Orientation::Vertical, 18);

        let rec_card = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
        rec_card.add_css_class("oma-card");
        let rec_title = gtk4::Label::new(Some("Cleanup Recommendations"));
        rec_title.set_halign(gtk4::Align::Start);
        rec_title.add_css_class("oma-card-title");
        let rec_list_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        rec_card.append(&rec_title);
        rec_card.append(&rec_list_box);
        dash_col_left.append(&rec_card);

        let dash_analyzer_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        dash_analyzer_card.add_css_class("oma-card");
        let da_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let da_title = gtk4::Label::new(Some("Storage Breakdown"));
        da_title.set_halign(gtk4::Align::Start);
        da_title.set_hexpand(true);
        da_title.add_css_class("oma-card-title");
        let open_analyzer_btn = gtk4::Button::with_label("Full Analyzer →");
        open_analyzer_btn.add_css_class("flat");
        da_hdr.append(&da_title);
        da_hdr.append(&open_analyzer_btn);
        let dash_slices_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        dash_analyzer_card.append(&da_hdr);
        dash_analyzer_card.append(&dash_slices_box);
        dash_col_left.append(&dash_analyzer_card);

        // Right column: Auto Maintenance Status + Recent Cleanup History
        let dash_col_right = gtk4::Box::new(gtk4::Orientation::Vertical, 18);

        let dash_av_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        dash_av_card.add_css_class("oma-card");
        let dav_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let dav_title = gtk4::Label::new(Some("Antivirus & Security Shield"));
        dav_title.set_halign(gtk4::Align::Start);
        dav_title.set_hexpand(true);
        dav_title.add_css_class("oma-card-title");
        let dash_av_badge = gtk4::Label::new(Some("Scanning..."));
        dash_av_badge.add_css_class("oma-pill-muted");
        let open_av_btn = gtk4::Button::with_label("Open Shield →");
        open_av_btn.add_css_class("flat");
        dav_hdr.append(&dav_title);
        dav_hdr.append(&dash_av_badge);
        dav_hdr.append(&open_av_btn);
        let dash_av_desc = gtk4::Label::new(Some(
            "Running SHA-256 signature, heuristic payload & process inspection...",
        ));
        dash_av_desc.set_wrap(true);
        dash_av_desc.set_xalign(0.0);
        dash_av_desc.add_css_class("oma-muted");
        dash_av_card.append(&dav_hdr);
        dash_av_card.append(&dash_av_desc);
        dash_col_right.append(&dash_av_card);

        let dash_maint_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        dash_maint_card.add_css_class("oma-card");
        let dm_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let dm_title = gtk4::Label::new(Some("Automatic Maintenance"));
        dm_title.set_halign(gtk4::Align::Start);
        dm_title.set_hexpand(true);
        dm_title.add_css_class("oma-card-title");
        let dash_maint_badge = gtk4::Label::new(Some("Disabled"));
        dash_maint_badge.add_css_class("oma-pill-muted");
        let open_maint_btn = gtk4::Button::with_label("Configure →");
        open_maint_btn.add_css_class("flat");
        dm_hdr.append(&dm_title);
        dm_hdr.append(&dash_maint_badge);
        dm_hdr.append(&open_maint_btn);
        let dash_maint_desc = gtk4::Label::new(Some("Checking systemd --user schedule..."));
        dash_maint_desc.set_wrap(true);
        dash_maint_desc.set_xalign(0.0);
        dash_maint_desc.add_css_class("oma-muted");
        dash_maint_card.append(&dm_hdr);
        dash_maint_card.append(&dash_maint_desc);
        dash_col_right.append(&dash_maint_card);

        let dash_hist_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        dash_hist_card.add_css_class("oma-card");
        let dh_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let dh_title = gtk4::Label::new(Some("Recent Cleanup History"));
        dh_title.set_halign(gtk4::Align::Start);
        dh_title.set_hexpand(true);
        dh_title.add_css_class("oma-card-title");
        let open_hist_btn = gtk4::Button::with_label("All Logs →");
        open_hist_btn.add_css_class("flat");
        dh_hdr.append(&dh_title);
        dh_hdr.append(&open_hist_btn);
        let dash_hist_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        dash_hist_card.append(&dh_hdr);
        dash_hist_card.append(&dash_hist_box);
        dash_col_right.append(&dash_hist_card);

        dash_columns.append(&dash_col_left);
        dash_columns.append(&dash_col_right);
        dash_root.append(&dash_columns);
        dash_scroll.set_child(Some(&dash_root));
        nav_stack.add_named(&dash_scroll, Some("dashboard"));

        // =========================================================================
        // 2. SMART CLEANUP VIEW
        // =========================================================================
        let cleanup_scroll = scrolled_page();
        let cleanup_root = page_container();

        let cleanup_header_card = gtk4::Box::new(gtk4::Orientation::Horizontal, 14);
        cleanup_header_card.add_css_class("oma-card");
        let ch_text_box = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        ch_text_box.set_hexpand(true);
        let ch_title = gtk4::Label::new(Some("Smart System Cleanup"));
        ch_title.set_halign(gtk4::Align::Start);
        ch_title.add_css_class("oma-section-title");
        let cleanup_selected_lbl =
            gtk4::Label::new(Some("Select categories below to inspect or clean."));
        cleanup_selected_lbl.set_halign(gtk4::Align::Start);
        cleanup_selected_lbl.add_css_class("oma-muted");
        ch_text_box.append(&ch_title);
        ch_text_box.append(&cleanup_selected_lbl);

        let clear_exclusions_btn = gtk4::Button::with_label("Clear Exclusions");
        clear_exclusions_btn.add_css_class("oma-btn-deep");
        clear_exclusions_btn.set_visible(!config.borrow().excluded_items.is_empty());
        let select_safe_btn = gtk4::Button::with_label("Safe Defaults");
        select_safe_btn.add_css_class("oma-btn-deep");
        let dry_run_selected_btn = gtk4::Button::with_label("Dry-Run Selected");
        dry_run_selected_btn.add_css_class("oma-btn-deep");
        let clean_selected_btn = gtk4::Button::with_label("Preview & Clean...");
        clean_selected_btn.add_css_class("oma-btn-primary");

        cleanup_header_card.append(&ch_text_box);
        cleanup_header_card.append(&clear_exclusions_btn);
        cleanup_header_card.append(&select_safe_btn);
        cleanup_header_card.append(&dry_run_selected_btn);
        cleanup_header_card.append(&clean_selected_btn);
        cleanup_root.append(&cleanup_header_card);

        let cleanup_categories_box = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        cleanup_root.append(&cleanup_categories_box);
        cleanup_scroll.set_child(Some(&cleanup_root));
        nav_stack.add_named(&cleanup_scroll, Some("cleanup"));

        // =========================================================================
        // 3. ANTIVIRUS & SECURITY SHIELD VIEW
        // =========================================================================
        let av_scroll = scrolled_page();
        let av_root = page_container();

        let av_hero_card = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
        av_hero_card.add_css_class("oma-hero-card");

        let av_top_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 20);
        let av_score_ring = SecurityScoreRing::new(initial_palette.clone());
        av_top_row.append(&av_score_ring.area);

        let av_title_col = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        av_title_col.set_hexpand(true);
        av_title_col.set_valign(gtk4::Align::Center);
        let av_eyebrow = gtk4::Label::new(Some(
            "OMARCHY 8-LAYER MALWARE, HEURISTIC, SOCKET-PID & INTEGRITY SHIELD",
        ));
        av_eyebrow.set_halign(gtk4::Align::Start);
        av_eyebrow.add_css_class("oma-eyebrow");
        let av_title = gtk4::Label::new(Some("Antivirus & Security Shield"));
        av_title.set_halign(gtk4::Align::Start);
        av_title.add_css_class("oma-section-title");
        let av_status_lbl = gtk4::Label::new(Some(
            "Running initial Quick Security Scan (Downloads, /tmp, Omarchy hooks, /proc, /proc/net, cron & SSH/GPG)...",
        ));
        av_status_lbl.set_wrap(true);
        av_status_lbl.set_xalign(0.0);
        av_status_lbl.add_css_class("oma-muted");
        av_title_col.append(&av_eyebrow);
        av_title_col.append(&av_title);
        av_title_col.append(&av_status_lbl);

        let av_badges_col = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        av_badges_col.set_valign(gtk4::Align::Center);
        let av_score_pill = gtk4::Label::new(Some("Scanning..."));
        av_score_pill.set_halign(gtk4::Align::End);
        av_score_pill.add_css_class("oma-pill-muted");
        let av_engine_pill = gtk4::Label::new(Some(if env_info.has_clamscan {
            "9 protection layers (incl. ClamAV)"
        } else {
            "8 protection layers active"
        }));
        av_engine_pill.set_halign(gtk4::Align::End);
        av_engine_pill.add_css_class("oma-pill-accent");
        av_badges_col.append(&av_score_pill);
        av_badges_col.append(&av_engine_pill);

        av_top_row.append(&av_title_col);
        av_top_row.append(&av_badges_col);
        av_hero_card.append(&av_top_row);

        let av_actions_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let av_quick_btn = gtk4::Button::with_label("Quick Scan");
        av_quick_btn.add_css_class("oma-btn-primary");
        let av_full_btn = gtk4::Button::with_label("Full Home Scan");
        av_full_btn.add_css_class("oma-btn-deep");
        let av_custom_btn = gtk4::Button::with_label("Scan Folder...");
        av_custom_btn.add_css_class("oma-btn-deep");
        let av_quarantine_all_btn = gtk4::Button::with_label("Quarantine Threats");
        av_quarantine_all_btn.add_css_class("oma-btn-deep");
        av_quarantine_all_btn.set_sensitive(false);
        let av_fix_perms_btn = gtk4::Button::with_label("Repair Permissions");
        av_fix_perms_btn.add_css_class("oma-btn-deep");
        av_fix_perms_btn.set_sensitive(false);
        let av_custom_sigs_btn = gtk4::Button::with_label("Custom Signatures...");
        av_custom_sigs_btn.add_css_class("oma-btn-deep");
        let av_update_defs_btn = gtk4::Button::with_label("Update Defs");
        av_update_defs_btn.add_css_class("oma-btn-deep");

        av_actions_row.append(&av_quick_btn);
        av_actions_row.append(&av_full_btn);
        av_actions_row.append(&av_custom_btn);
        av_actions_row.append(&av_quarantine_all_btn);
        av_actions_row.append(&av_fix_perms_btn);
        av_actions_row.append(&av_custom_sigs_btn);
        av_actions_row.append(&av_update_defs_btn);
        av_hero_card.append(&av_actions_row);
        av_root.append(&av_hero_card);

        // Cryptographic File Integrity Baseline Card
        let av_baseline_card = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        av_baseline_card.add_css_class("oma-card");
        let avb_col = gtk4::Box::new(gtk4::Orientation::Vertical, 3);
        avb_col.set_hexpand(true);
        let avb_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let avb_title = gtk4::Label::new(Some("Cryptographic File Integrity Baseline"));
        avb_title.add_css_class("oma-card-title");
        let av_baseline_badge = gtk4::Label::new(Some("Unsealed"));
        av_baseline_badge.add_css_class("oma-pill-muted");
        avb_hdr.append(&avb_title);
        avb_hdr.append(&av_baseline_badge);
        let av_baseline_desc = gtk4::Label::new(Some(
            "Snapshot SHA-256 hashes of ~/.ssh/authorized_keys, shell profiles, Omarchy hooks & /etc/ld.so.preload to detect silent tampering.",
        ));
        av_baseline_desc.set_wrap(true);
        av_baseline_desc.set_xalign(0.0);
        av_baseline_desc.add_css_class("oma-muted");
        avb_col.append(&avb_hdr);
        avb_col.append(&av_baseline_desc);
        let av_verify_base_btn = gtk4::Button::with_label("Verify Now");
        av_verify_base_btn.set_valign(gtk4::Align::Center);
        av_verify_base_btn.add_css_class("oma-btn-deep");
        let av_seal_base_btn = gtk4::Button::with_label("Seal Trusted Baseline");
        av_seal_base_btn.set_valign(gtk4::Align::Center);
        av_seal_base_btn.add_css_class("oma-btn-deep");
        av_baseline_card.append(&avb_col);
        av_baseline_card.append(&av_verify_base_btn);
        av_baseline_card.append(&av_seal_base_btn);
        av_root.append(&av_baseline_card);

        let av_findings_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        av_findings_card.add_css_class("oma-card");
        let avf_title = gtk4::Label::new(Some("Detected Threats & Security Audit Findings"));
        avf_title.set_halign(gtk4::Align::Start);
        avf_title.add_css_class("oma-card-title");
        let av_findings_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        av_findings_card.append(&avf_title);
        av_findings_card.append(&av_findings_box);
        av_root.append(&av_findings_card);

        let av_vault_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        av_vault_card.add_css_class("oma-card");
        let avv_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let avv_title = gtk4::Label::new(Some("Quarantine Vault (~/.local/share/omacleaner/quarantine)"));
        avv_title.set_halign(gtk4::Align::Start);
        avv_title.set_hexpand(true);
        avv_title.add_css_class("oma-card-title");
        let av_vault_badge = gtk4::Label::new(Some("0 isolated"));
        av_vault_badge.add_css_class("oma-pill-muted");
        avv_hdr.append(&avv_title);
        avv_hdr.append(&av_vault_badge);
        let av_quarantine_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        av_vault_card.append(&avv_hdr);
        av_vault_card.append(&av_quarantine_box);
        av_root.append(&av_vault_card);

        av_scroll.set_child(Some(&av_root));
        nav_stack.add_named(&av_scroll, Some("antivirus"));

        // =========================================================================
        // 4. DISK ANALYZER VIEW
        // =========================================================================
        let analyzer_scroll = scrolled_page();
        let analyzer_root = page_container();

        let analyzer_top_card = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
        analyzer_top_card.add_css_class("oma-card");

        let at_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        let at_title_box = gtk4::Box::new(gtk4::Orientation::Vertical, 3);
        at_title_box.set_hexpand(true);
        let at_title = gtk4::Label::new(Some("Visual Storage Analyzer"));
        at_title.set_halign(gtk4::Align::Start);
        at_title.add_css_class("oma-section-title");
        let analyzer_summary_lbl = gtk4::Label::new(Some(
            "Read-only storage breakdown — personal files are never automatically deleted.",
        ));
        analyzer_summary_lbl.set_halign(gtk4::Align::Start);
        analyzer_summary_lbl.set_wrap(true);
        analyzer_summary_lbl.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
        analyzer_summary_lbl.set_xalign(0.0);
        analyzer_summary_lbl.add_css_class("oma-muted");
        at_title_box.append(&at_title);
        at_title_box.append(&analyzer_summary_lbl);

        let threshold_labels = ["Large >= 50 MB", "Large >= 100 MB", "Large >= 250 MB", "Large >= 500 MB"];
        let threshold_values: [u64; 4] = [50, 100, 250, 500];
        let threshold_dropdown = gtk4::DropDown::from_strings(&threshold_labels);
        threshold_dropdown.set_selected(1);
        let rescan_disk_btn = gtk4::Button::with_label("Rescan Disk");
        rescan_disk_btn.add_css_class("oma-btn-deep");

        at_hdr.append(&at_title_box);
        at_hdr.append(&threshold_dropdown);
        at_hdr.append(&rescan_disk_btn);

        let analyzer_bar = SegmentedStorageBar::new(initial_palette.clone());
        let analyzer_legend_box = gtk4::FlowBox::builder()
            .selection_mode(gtk4::SelectionMode::None)
            .max_children_per_line(4)
            .column_spacing(12)
            .row_spacing(8)
            .build();

        analyzer_top_card.append(&at_hdr);
        analyzer_top_card.append(&analyzer_bar.area);
        analyzer_top_card.append(&analyzer_legend_box);
        analyzer_root.append(&analyzer_top_card);

        let analyzer_cols = gtk4::Box::new(gtk4::Orientation::Horizontal, 18);
        analyzer_cols.set_homogeneous(true);

        let dirs_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        dirs_card.add_css_class("oma-card");
        let dirs_title = gtk4::Label::new(Some("Largest Directories"));
        dirs_title.set_halign(gtk4::Align::Start);
        dirs_title.add_css_class("oma-card-title");
        let largest_dirs_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        dirs_card.append(&dirs_title);
        dirs_card.append(&largest_dirs_box);

        let files_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        files_card.add_css_class("oma-card");
        let files_title = gtk4::Label::new(Some("Unusually Large Files (Read-Only Inspection)"));
        files_title.set_halign(gtk4::Align::Start);
        files_title.add_css_class("oma-card-title");
        let largest_files_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        files_card.append(&files_title);
        files_card.append(&largest_files_box);

        analyzer_cols.append(&dirs_card);
        analyzer_cols.append(&files_card);
        analyzer_root.append(&analyzer_cols);

        // Stale Project Build Artifacts Card
        let stale_builds_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        stale_builds_card.add_css_class("oma-card");
        let sb_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let sb_title = gtk4::Label::new(Some(
            "Stale Project Build Artifacts (Inactive target/, node_modules/, .next/, build/)",
        ));
        sb_title.set_halign(gtk4::Align::Start);
        sb_title.set_hexpand(true);
        sb_title.add_css_class("oma-card-title");
        let stale_builds_badge = gtk4::Label::new(Some("0 B"));
        stale_builds_badge.add_css_class("oma-pill-muted");
        sb_hdr.append(&sb_title);
        sb_hdr.append(&stale_builds_badge);
        let stale_builds_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        stale_builds_card.append(&sb_hdr);
        stale_builds_card.append(&stale_builds_box);
        analyzer_root.append(&stale_builds_card);

        // Cryptographic Duplicate File Groups Card
        let duplicates_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        duplicates_card.add_css_class("oma-card");
        let dup_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let dup_title = gtk4::Label::new(Some(
            "Exact Duplicate File Groups (SHA-256 Verified — Reversible Move to Trash)",
        ));
        dup_title.set_halign(gtk4::Align::Start);
        dup_title.set_hexpand(true);
        dup_title.add_css_class("oma-card-title");
        let duplicates_badge = gtk4::Label::new(Some("0 B wasted"));
        duplicates_badge.add_css_class("oma-pill-muted");
        dup_hdr.append(&dup_title);
        dup_hdr.append(&duplicates_badge);
        let duplicates_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        duplicates_card.append(&dup_hdr);
        duplicates_card.append(&duplicates_box);
        analyzer_root.append(&duplicates_card);

        analyzer_scroll.set_child(Some(&analyzer_root));
        nav_stack.add_named(&analyzer_scroll, Some("analyzer"));

        // =========================================================================
        // 5. AUTOMATIC MAINTENANCE VIEW
        // =========================================================================
        let maint_scroll = scrolled_page();
        let maint_root = page_container();

        let maint_top_card = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
        maint_top_card.add_css_class("oma-card");

        let mt_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        let mt_txt = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        mt_txt.set_hexpand(true);
        let mt_title = gtk4::Label::new(Some("Scheduled Automatic Maintenance"));
        mt_title.set_halign(gtk4::Align::Start);
        mt_title.add_css_class("oma-section-title");
        let mt_sub = gtk4::Label::new(Some(
            "Powered by a native systemd --user timer — zero background daemon overhead when idle.",
        ));
        mt_sub.set_halign(gtk4::Align::Start);
        mt_sub.add_css_class("oma-muted");
        mt_txt.append(&mt_title);
        mt_txt.append(&mt_sub);

        let auto_enable_switch = gtk4::Switch::builder()
            .valign(gtk4::Align::Center)
            .active(config.borrow().auto_maintenance_enabled)
            .build();
        mt_hdr.append(&mt_txt);
        mt_hdr.append(&auto_enable_switch);
        maint_top_card.append(&mt_hdr);

        // Schedule & Retention Limits Grid
        let limits_grid = gtk4::Grid::builder()
            .column_spacing(20)
            .row_spacing(12)
            .build();

        let freq_lbl = gtk4::Label::new(Some("Cleaning Schedule:"));
        freq_lbl.set_halign(gtk4::Align::Start);
        let freq_dropdown = gtk4::DropDown::from_strings(&["Daily", "Weekly", "Monthly"]);
        {
            let f_idx = match config.borrow().schedule_frequency {
                ScheduleFrequency::Daily => 0,
                ScheduleFrequency::Weekly => 1,
                ScheduleFrequency::Monthly => 2,
            };
            freq_dropdown.set_selected(f_idx);
        }

        let keep_lbl = gtk4::Label::new(Some("Pacman Cache Versions to Retain:"));
        keep_lbl.set_halign(gtk4::Align::Start);
        let keep_spin = gtk4::SpinButton::with_range(1.0, 5.0, 1.0);
        keep_spin.set_value(config.borrow().pacman_keep_versions as f64);

        let j_lbl = gtk4::Label::new(Some("Systemd Journal Size Cap (MB):"));
        j_lbl.set_halign(gtk4::Align::Start);
        let j_spin = gtk4::SpinButton::with_range(100.0, 4096.0, 50.0);
        j_spin.set_value(config.borrow().journal_max_size_mb as f64);

        let tmp_lbl = gtk4::Label::new(Some("Temp File Minimum Age (Hours):"));
        tmp_lbl.set_halign(gtk4::Align::Start);
        let tmp_spin = gtk4::SpinButton::with_range(6.0, 336.0, 6.0);
        tmp_spin.set_value(config.borrow().temp_file_min_age_hours as f64);

        let cd_lbl = gtk4::Label::new(Some("Crash Coredump Retention (Days):"));
        cd_lbl.set_halign(gtk4::Align::Start);
        let cd_spin = gtk4::SpinButton::with_range(0.0, 90.0, 1.0);
        cd_spin.set_value(config.borrow().coredump_min_age_days as f64);

        let av_maint_lbl = gtk4::Label::new(Some("Run Quick Security Shield on Schedule:"));
        av_maint_lbl.set_halign(gtk4::Align::Start);
        let av_maint_switch = gtk4::Switch::builder()
            .halign(gtk4::Align::Start)
            .valign(gtk4::Align::Center)
            .active(config.borrow().av_auto_scan_on_maintenance)
            .build();

        limits_grid.attach(&freq_lbl, 0, 0, 1, 1);
        limits_grid.attach(&freq_dropdown, 1, 0, 1, 1);
        limits_grid.attach(&keep_lbl, 2, 0, 1, 1);
        limits_grid.attach(&keep_spin, 3, 0, 1, 1);
        limits_grid.attach(&j_lbl, 0, 1, 1, 1);
        limits_grid.attach(&j_spin, 1, 1, 1, 1);
        limits_grid.attach(&tmp_lbl, 2, 1, 1, 1);
        limits_grid.attach(&tmp_spin, 3, 1, 1, 1);
        limits_grid.attach(&cd_lbl, 0, 2, 1, 1);
        limits_grid.attach(&cd_spin, 1, 2, 1, 1);
        limits_grid.attach(&av_maint_lbl, 2, 2, 1, 1);
        limits_grid.attach(&av_maint_switch, 3, 2, 1, 1);
        maint_top_card.append(&limits_grid);

        let maint_unit_status_lbl = gtk4::Label::new(Some(""));
        maint_unit_status_lbl.set_halign(gtk4::Align::Start);
        maint_unit_status_lbl.set_wrap(true);
        maint_unit_status_lbl.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
        maint_unit_status_lbl.set_xalign(0.0);
        maint_unit_status_lbl.add_css_class("oma-mono");
        maint_unit_status_lbl.add_css_class("oma-muted");
        maint_top_card.append(&maint_unit_status_lbl);

        let maint_btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        let save_schedule_btn = gtk4::Button::with_label("Save & Apply Schedule");
        save_schedule_btn.add_css_class("oma-btn-primary");
        let run_maint_now_btn = gtk4::Button::with_label("Run Safe Maintenance Now");
        run_maint_now_btn.add_css_class("oma-btn-deep");
        maint_btn_row.append(&save_schedule_btn);
        maint_btn_row.append(&run_maint_now_btn);
        maint_top_card.append(&maint_btn_row);
        maint_root.append(&maint_top_card);

        // Per-category Auto-Clean toggles
        let maint_cats_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        maint_cats_card.add_css_class("oma-card");
        let mc_title = gtk4::Label::new(Some("Categories Enabled for Unattended Cleaning"));
        mc_title.set_halign(gtk4::Align::Start);
        mc_title.add_css_class("oma-card-title");
        let mc_note = gtk4::Label::new(Some(
            "High-impact operations (Orphaned Packages & Trash) are permanently locked out of unattended runs for safety.",
        ));
        mc_note.set_halign(gtk4::Align::Start);
        mc_note.add_css_class("oma-muted");
        maint_cats_card.append(&mc_title);
        maint_cats_card.append(&mc_note);

        let mut auto_cat_switches: Vec<(CategoryId, gtk4::Switch)> = Vec::new();
        for &cat in CategoryId::ALL {
            let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
            row.add_css_class("oma-row-item");
            let icon = gtk4::Image::from_icon_name(cat.icon_name());
            let txt = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
            txt.set_hexpand(true);
            let t = gtk4::Label::new(Some(cat.title()));
            t.set_halign(gtk4::Align::Start);
            t.add_css_class("oma-card-title");
            let s = gtk4::Label::new(Some(cat.subtitle()));
            s.set_halign(gtk4::Align::Start);
            s.add_css_class("oma-muted");
            txt.append(&t);
            txt.append(&s);

            row.append(&icon);
            row.append(&txt);

            if cat.is_allowed_in_auto_maintenance() {
                let sw = gtk4::Switch::builder()
                    .valign(gtk4::Align::Center)
                    .active(config.borrow().auto_clean_categories.contains(&cat))
                    .build();
                row.append(&sw);
                auto_cat_switches.push((cat, sw));
            } else {
                let locked_pill = gtk4::Label::new(Some("Manual Only (Safety Lock)"));
                locked_pill.add_css_class("oma-pill-warn");
                row.append(&locked_pill);
            }
            maint_cats_card.append(&row);
        }
        maint_root.append(&maint_cats_card);
        maint_scroll.set_child(Some(&maint_root));
        nav_stack.add_named(&maint_scroll, Some("maintenance"));

        // =========================================================================
        // 6. STARTUP & BACKGROUND SERVICES VIEW
        // =========================================================================
        let startup_scroll = scrolled_page();
        let startup_root = page_container();

        let startup_hdr_card = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        startup_hdr_card.add_css_class("oma-card");
        let sh_txt = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        sh_txt.set_hexpand(true);
        let sh_title = gtk4::Label::new(Some("Startup & Background Optimization"));
        sh_title.set_halign(gtk4::Align::Start);
        sh_title.add_css_class("oma-section-title");
        let sh_sub = gtk4::Label::new(Some(
            "Manage Omarchy Hyprland autostart (.lua/.conf) & XDG session launchers. System-critical services are shielded.",
        ));
        sh_sub.set_halign(gtk4::Align::Start);
        sh_sub.add_css_class("oma-muted");
        sh_txt.append(&sh_title);
        sh_txt.append(&sh_sub);
        let refresh_startup_btn = gtk4::Button::with_label("Refresh");
        refresh_startup_btn.add_css_class("oma-btn-deep");
        startup_hdr_card.append(&sh_txt);
        startup_hdr_card.append(&refresh_startup_btn);
        startup_root.append(&startup_hdr_card);

        let startup_apps_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        startup_apps_card.add_css_class("oma-card");
        let sa_title = gtk4::Label::new(Some("Session Startup Applications"));
        sa_title.set_halign(gtk4::Align::Start);
        sa_title.add_css_class("oma-card-title");
        let startup_entries_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        startup_apps_card.append(&sa_title);
        startup_apps_card.append(&startup_entries_box);
        startup_root.append(&startup_apps_card);

        let bg_services_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        bg_services_card.add_css_class("oma-card");
        let bs_title =
            gtk4::Label::new(Some("Active Background Services & Daemons (Sorted by RAM)"));
        bs_title.set_halign(gtk4::Align::Start);
        bs_title.add_css_class("oma-card-title");
        let bg_services_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        bg_services_card.append(&bs_title);
        bg_services_card.append(&bg_services_box);
        startup_root.append(&bg_services_card);

        startup_scroll.set_child(Some(&startup_root));
        nav_stack.add_named(&startup_scroll, Some("startup"));

        // =========================================================================
        // 7. CLEANUP HISTORY & AUDIT LOG VIEW
        // =========================================================================
        let hist_scroll = scrolled_page();
        let hist_root = page_container();

        let hist_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        hist_card.add_css_class("oma-card");
        let hist_hdr_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        let h_title = gtk4::Label::new(Some("Cleanup & Maintenance History"));
        h_title.set_halign(gtk4::Align::Start);
        h_title.set_hexpand(true);
        h_title.add_css_class("oma-section-title");
        let export_report_btn = gtk4::Button::with_label("Export Health Report...");
        export_report_btn.add_css_class("oma-btn-deep");
        let clear_history_btn = gtk4::Button::with_label("Clear History");
        clear_history_btn.add_css_class("oma-btn-deep");
        hist_hdr_row.append(&h_title);
        hist_hdr_row.append(&export_report_btn);
        hist_hdr_row.append(&clear_history_btn);
        let full_history_box = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        hist_card.append(&hist_hdr_row);
        hist_card.append(&full_history_box);
        hist_root.append(&hist_card);

        let audit_card = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        audit_card.add_css_class("oma-card");
        let a_title = gtk4::Label::new(Some("Audit Log (~/.local/share/omacleaner/logs/omacleaner.log)"));
        a_title.set_halign(gtk4::Align::Start);
        a_title.add_css_class("oma-card-title");
        let audit_log_lbl = gtk4::Label::new(Some("No audit events logged yet."));
        audit_log_lbl.set_halign(gtk4::Align::Start);
        audit_log_lbl.set_xalign(0.0);
        audit_log_lbl.set_selectable(true);
        audit_log_lbl.set_wrap(true);
        audit_log_lbl.add_css_class("oma-mono");
        audit_log_lbl.add_css_class("oma-muted");
        audit_card.append(&a_title);
        audit_card.append(&audit_log_lbl);
        hist_root.append(&audit_card);

        hist_scroll.set_child(Some(&hist_root));
        nav_stack.add_named(&hist_scroll, Some("history"));

        // Assemble Window Layout
        split_box.append(&sidebar);
        split_box.append(&nav_stack);

        let main_vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        main_vbox.add_css_class("oma-root");
        main_vbox.append(&header);
        main_vbox.append(&progress_revealer);
        main_vbox.append(&split_box);

        toast_overlay.set_child(Some(&main_vbox));

        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title("OmaCleaner — Omarchy System Cleaner & Optimizer")
            .default_width(1180)
            .default_height(780)
            .content(&toast_overlay)
            .build();

        // Select Dashboard row initially
        if let Some(first_row) = nav_list.row_at_index(0) {
            nav_list.select_row(Some(&first_row));
        }

        // Sidebar Navigation Wiring
        {
            let stack_ref = nav_stack.clone();
            nav_list.connect_row_selected(move |_, row| {
                if let Some(r) = row {
                    let page = match r.index() {
                        0 => "dashboard",
                        1 => "cleanup",
                        2 => "antivirus",
                        3 => "analyzer",
                        4 => "maintenance",
                        5 => "startup",
                        6 => "history",
                        _ => "dashboard",
                    };
                    stack_ref.set_visible_child_name(page);
                }
            });
        }

        // Helper navigation buttons on Dashboard
        {
            let nl = nav_list.clone();
            open_av_btn.connect_clicked(move |_| {
                if let Some(r) = nl.row_at_index(2) {
                    nl.select_row(Some(&r));
                }
            });
        }
        {
            let nl = nav_list.clone();
            open_analyzer_btn.connect_clicked(move |_| {
                if let Some(r) = nl.row_at_index(3) {
                    nl.select_row(Some(&r));
                }
            });
        }
        {
            let nl = nav_list.clone();
            open_maint_btn.connect_clicked(move |_| {
                if let Some(r) = nl.row_at_index(4) {
                    nl.select_row(Some(&r));
                }
            });
        }
        {
            let nl = nav_list.clone();
            open_hist_btn.connect_clicked(move |_| {
                if let Some(r) = nl.row_at_index(6) {
                    nl.select_row(Some(&r));
                }
            });
        }

        // Theme Switcher Wiring
        {
            let paths_c = paths.clone();
            let cfg_c = config.clone();
            let css_c = css_provider.clone();
            let gauge_c = recovery_gauge.clone();
            let bar1_c = dash_storage_bar.clone();
            let bar2_c = analyzer_bar.clone();
            let pill_c = theme_pill.clone();
            let ring_c = av_score_ring.clone();
            theme_dropdown.connect_selected_notify(move |dd| {
                let idx = dd.selected() as usize;
                let id = theme_ids.get(idx).copied().unwrap_or("auto");
                {
                    let mut cfg = cfg_c.borrow_mut();
                    cfg.theme_preference = id.to_string();
                    let _ = cfg.save(&paths_c);
                }
                let pal = ThemePalette::resolve(&paths_c, Some(id));
                css_c.load_from_string(&generate_css(&pal));
                gauge_c.set_palette(pal.clone());
                bar1_c.set_palette(pal.clone());
                bar2_c.set_palette(pal.clone());
                ring_c.set_palette(pal.clone());
                pill_c.set_text(&format!("Theme: {}", pal.name));
            });
        }

        // Reusable UI Refresh Helpers
        let refresh_maintenance_ui: Rc<dyn Fn()> = {
            let paths_c = paths.clone();
            let cfg_c = config.clone();
            let badge_c = dash_maint_badge.clone();
            let desc_c = dash_maint_desc.clone();
            let unit_lbl = maint_unit_status_lbl.clone();
            Rc::new(move || {
                let sched = MaintenanceScheduler::new(paths_c.clone());
                let st: MaintenanceStatus = sched.status(&cfg_c.borrow());
                badge_c.set_text(if st.enabled {
                    st.frequency.label()
                } else {
                    "Disabled"
                });
                badge_c.remove_css_class("oma-pill-safe");
                badge_c.remove_css_class("oma-pill-muted");
                badge_c.add_css_class(if st.enabled {
                    "oma-pill-safe"
                } else {
                    "oma-pill-muted"
                });
                desc_c.set_text(&st.status_detail);
                unit_lbl.set_text(&format!(
                    "Timer Unit: {}  |  Status: {}",
                    st.timer_unit_path.display(),
                    st.status_detail
                ));
            })
        };

        let refresh_history_ui: Rc<dyn Fn()> = {
            let paths_c = paths.clone();
            let dash_box = dash_hist_box.clone();
            let full_box = full_history_box.clone();
            let log_lbl = audit_log_lbl.clone();
            Rc::new(move || {
                clear_box(&dash_box);
                clear_box(&full_box);
                let store = HistoryStore::new(paths_c.clone());
                let entries: Vec<CleanupHistoryEntry> = store.load_entries();

                if entries.is_empty() {
                    let empty1 = gtk4::Label::new(Some("No cleanup operations recorded yet."));
                    empty1.set_halign(gtk4::Align::Start);
                    empty1.add_css_class("oma-muted");
                    dash_box.append(&empty1);

                    let empty2 = gtk4::Label::new(Some(
                        "Run Quick Clean, Deep Clean, or a Dry-Run preview to populate audit history.",
                    ));
                    empty2.set_halign(gtk4::Align::Start);
                    empty2.add_css_class("oma-muted");
                    full_box.append(&empty2);
                } else {
                    for e in entries.iter().take(4) {
                        let r = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
                        let t = gtk4::Label::new(Some(&format!(
                            "{} • {}",
                            e.timestamp.format("%b %d %H:%M"),
                            e.trigger
                        )));
                        t.set_halign(gtk4::Align::Start);
                        t.set_hexpand(true);
                        t.add_css_class("oma-muted");
                        let b = gtk4::Label::new(Some(&format_bytes(e.total_bytes_freed)));
                        b.add_css_class(if e.dry_run {
                            "oma-pill-muted"
                        } else {
                            "oma-pill-safe"
                        });
                        r.append(&t);
                        r.append(&b);
                        dash_box.append(&r);
                    }

                    for e in entries.iter().take(40) {
                        let card = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
                        card.add_css_class("oma-row-item");
                        let top = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
                        let title = gtk4::Label::new(Some(&format!(
                            "{} — {}",
                            e.trigger,
                            e.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
                        )));
                        title.set_halign(gtk4::Align::Start);
                        title.set_hexpand(true);
                        title.add_css_class("oma-card-title");
                        let pill = gtk4::Label::new(Some(&format!(
                            "{} ({} items)",
                            format_bytes(e.total_bytes_freed),
                            e.total_items_cleaned
                        )));
                        pill.add_css_class(if e.dry_run {
                            "oma-pill-muted"
                        } else {
                            "oma-pill-safe"
                        });
                        top.append(&title);
                        top.append(&pill);
                        card.append(&top);

                        let details: Vec<String> = e
                            .categories
                            .iter()
                            .filter(|c| c.bytes_freed > 0 || c.status.starts_with("Failed"))
                            .map(|c| {
                                format!(
                                    "{}: {} ({})",
                                    c.category.title(),
                                    format_bytes(c.bytes_freed),
                                    c.status
                                )
                            })
                            .collect();
                        if !details.is_empty() {
                            let sub = gtk4::Label::new(Some(&details.join("  •  ")));
                            sub.set_wrap(true);
                            sub.set_xalign(0.0);
                            sub.add_css_class("oma-muted");
                            card.append(&sub);
                        }
                        full_box.append(&card);
                    }
                }

                let recent_logs = store.read_recent_logs(35);
                if !recent_logs.is_empty() {
                    log_lbl.set_text(&recent_logs.join("\n"));
                }
            })
        };

        // Trigger Background Clean Worker
        let start_clean_worker: Rc<dyn Fn(BTreeSet<CategoryId>, bool, bool, String)> = {
            let busy_c = is_busy.clone();
            let paths_c = paths.clone();
            let cfg_c = config.clone();
            let tx_c = tx.clone();
            let rev_c = progress_revealer.clone();
            let pbar_c = progress_bar.clone();
            let plbl_c = progress_label.clone();
            Rc::new(move |cats, dry_run, confirmed, trigger| {
                if *busy_c.borrow() || cats.is_empty() {
                    return;
                }
                *busy_c.borrow_mut() = true;
                rev_c.set_reveal_child(true);
                pbar_c.set_fraction(0.05);
                plbl_c.set_text(&format!("Starting {trigger}..."));

                let p_thread = paths_c.clone();
                let c_thread = cfg_c.borrow().clone();
                let tx_thread = tx_c.clone();

                thread::spawn(move || {
                    let engine = CleanupEngine::new(p_thread.clone());
                    let tx_prog = tx_thread.clone();
                    let report = engine.clean_selected(
                        &cats,
                        &c_thread,
                        dry_run,
                        confirmed,
                        &trigger,
                        move |ev| {
                            if let CleanProgress::Cleaning {
                                index,
                                total,
                                category,
                            } = ev
                            {
                                let _ = tx_prog.send(WorkerMessage::CleanStep {
                                    index,
                                    total,
                                    title: category.title().to_string(),
                                    dry_run,
                                });
                            }
                        },
                    );
                    let rescan = engine.scan_all(&c_thread, |_| {});
                    let disk = DiskAnalyzer::new(p_thread).analyze_detailed(
                        c_thread.large_file_threshold_mb,
                        c_thread.stale_build_min_age_days,
                        c_thread.duplicate_min_size_mb,
                    );
                    let _ = tx_thread.send(WorkerMessage::CleanFinished {
                        report,
                        rescan,
                        disk,
                    });
                });
            })
        };

        // Pre-Flight Preview & Safety Confirmation Modal
        let open_clean_preview_modal: Rc<dyn Fn(BTreeSet<CategoryId>, String)> = {
            let win_c = window.clone();
            let scan_state = last_scan.clone();
            let run_clean = start_clean_worker.clone();
            Rc::new(move |cats: BTreeSet<CategoryId>, mode_title: String| {
                let Some(scan) = scan_state.borrow().clone() else {
                    return;
                };

                let chosen: Vec<&CategoryScanResult> = scan
                    .categories
                    .iter()
                    .filter(|c| cats.contains(&c.category) && c.available && c.reclaimable_bytes > 0)
                    .collect();

                let total_bytes: u64 = chosen.iter().map(|c| c.reclaimable_bytes).sum();
                let needs_confirm = chosen.iter().any(|c| c.requires_confirmation);
                let needs_root = chosen.iter().any(|c| c.requires_root);

                let dlg = gtk4::Window::builder()
                    .transient_for(&win_c)
                    .modal(true)
                    .title(format!("Confirm {mode_title}"))
                    .default_width(660)
                    .default_height(520)
                    .build();

                let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
                vbox.add_css_class("oma-root");
                vbox.set_margin_top(20);
                vbox.set_margin_bottom(20);
                vbox.set_margin_start(22);
                vbox.set_margin_end(22);

                let hdr = gtk4::Label::new(Some(&format!(
                    "{mode_title} — Recover {}",
                    format_bytes(total_bytes)
                )));
                hdr.set_halign(gtk4::Align::Start);
                hdr.add_css_class("oma-section-title");
                vbox.append(&hdr);

                let sub = gtk4::Label::new(Some(
                    "Review the exact items that will be cleaned. Personal documents, browser passwords, and critical packages are untouched.",
                ));
                sub.set_wrap(true);
                sub.set_xalign(0.0);
                sub.add_css_class("oma-muted");
                vbox.append(&sub);

                if needs_root {
                    let root_banner = gtk4::Label::new(Some(
                        "Note: System categories (Pacman Cache / Journal / Orphans) will request Polkit authorization via pkexec.",
                    ));
                    root_banner.set_wrap(true);
                    root_banner.set_xalign(0.0);
                    root_banner.add_css_class("oma-pill-accent");
                    vbox.append(&root_banner);
                }

                let list_scroll = gtk4::ScrolledWindow::builder()
                    .vexpand(true)
                    .hexpand(true)
                    .build();
                let items_vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 8);

                if chosen.is_empty() {
                    let nothing = gtk4::Label::new(Some(
                        "Selected categories are already clean (0 B to recover).",
                    ));
                    nothing.add_css_class("oma-muted");
                    items_vbox.append(&nothing);
                } else {
                    for cat_res in &chosen {
                        let grp = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
                        grp.add_css_class("oma-row-item");
                        let g_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
                        let g_title = gtk4::Label::new(Some(cat_res.category.title()));
                        g_title.set_halign(gtk4::Align::Start);
                        g_title.set_hexpand(true);
                        g_title.add_css_class("oma-card-title");
                        let g_sz = gtk4::Label::new(Some(&format_bytes(cat_res.reclaimable_bytes)));
                        g_sz.add_css_class("oma-pill-safe");
                        g_hdr.append(&g_title);
                        g_hdr.append(&g_sz);
                        grp.append(&g_hdr);

                        for it in cat_res.items.iter().filter(|i| i.safe_to_clean).take(8) {
                            let p_str = it
                                .path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| it.label.clone());
                            let line = gtk4::Label::new(Some(&format!(
                                "• {}  ({})",
                                p_str,
                                format_bytes(it.size_bytes)
                            )));
                            line.set_halign(gtk4::Align::Start);
                            line.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
                            line.add_css_class("oma-mono");
                            line.add_css_class("oma-muted");
                            grp.append(&line);
                        }
                        if cat_res.items.len() > 8 {
                            let more = gtk4::Label::new(Some(&format!(
                                "  + {} more item(s)...",
                                cat_res.items.len() - 8
                            )));
                            more.set_halign(gtk4::Align::Start);
                            more.add_css_class("oma-muted");
                            grp.append(&more);
                        }
                        items_vbox.append(&grp);
                    }
                }
                list_scroll.set_child(Some(&items_vbox));
                vbox.append(&list_scroll);

                let confirm_check = gtk4::CheckButton::with_label(
                    "I confirm permanent removal of selected Trash / Orphaned Package items",
                );
                if needs_confirm {
                    vbox.append(&confirm_check);
                } else {
                    confirm_check.set_active(true);
                }

                let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
                btn_row.set_halign(gtk4::Align::End);
                let cancel_btn = gtk4::Button::with_label("Cancel");
                cancel_btn.add_css_class("oma-btn-deep");
                let dry_btn = gtk4::Button::with_label("Dry-Run Only");
                dry_btn.add_css_class("oma-btn-deep");
                let exec_btn = gtk4::Button::with_label("Confirm & Clean Now");
                exec_btn.add_css_class("oma-btn-primary");
                exec_btn.set_sensitive(!chosen.is_empty() && (!needs_confirm || confirm_check.is_active()));

                if needs_confirm {
                    let exec_ref = exec_btn.clone();
                    let has_items = !chosen.is_empty();
                    confirm_check.connect_toggled(move |cb| {
                        exec_ref.set_sensitive(has_items && cb.is_active());
                    });
                }

                {
                    let d = dlg.clone();
                    cancel_btn.connect_clicked(move |_| d.close());
                }
                {
                    let d = dlg.clone();
                    let rc = run_clean.clone();
                    let cats_d = cats.clone();
                    dry_btn.connect_clicked(move |_| {
                        d.close();
                        rc(cats_d.clone(), true, false, "Dry Run Preview".to_string());
                    });
                }
                {
                    let d = dlg.clone();
                    let rc = run_clean.clone();
                    let cats_e = cats.clone();
                    let m_title = mode_title.clone();
                    let cc = confirm_check.clone();
                    exec_btn.connect_clicked(move |_| {
                        let confirmed = cc.is_active();
                        d.close();
                        rc(cats_e.clone(), false, confirmed, m_title.clone());
                    });
                }

                btn_row.append(&cancel_btn);
                btn_row.append(&dry_btn);
                btn_row.append(&exec_btn);
                vbox.append(&btn_row);

                dlg.set_child(Some(&vbox));
                dlg.present();
            })
        };

        // Trigger Full Scan + Disk Analysis Worker
        let start_full_scan: Rc<dyn Fn()> = {
            let busy_c = is_busy.clone();
            let paths_c = paths.clone();
            let cfg_c = config.clone();
            let tx_c = tx.clone();
            let rev_c = progress_revealer.clone();
            let pbar_c = progress_bar.clone();
            let plbl_c = progress_label.clone();
            Rc::new(move || {
                if *busy_c.borrow() {
                    return;
                }
                *busy_c.borrow_mut() = true;
                rev_c.set_reveal_child(true);
                pbar_c.set_fraction(0.05);
                plbl_c.set_text("Scanning Omarchy caches, packages, logs & storage...");

                let p_thread = paths_c.clone();
                let c_thread = cfg_c.borrow().clone();
                let tx_thread = tx_c.clone();

                thread::spawn(move || {
                    let engine = CleanupEngine::new(p_thread.clone());
                    let tx_prog = tx_thread.clone();
                    let scan = engine.scan_all(&c_thread, move |ev| {
                        if let ScanProgress::Inspecting {
                            index,
                            total,
                            category,
                        } = ev
                        {
                            let _ = tx_prog.send(WorkerMessage::ScanStep {
                                index,
                                total,
                                title: category.title().to_string(),
                            });
                        }
                    });
                    let disk = DiskAnalyzer::new(p_thread).analyze_detailed(
                        c_thread.large_file_threshold_mb,
                        c_thread.stale_build_min_age_days,
                        c_thread.duplicate_min_size_mb,
                    );
                    let _ = tx_thread.send(WorkerMessage::ScanAndDiskFinished { scan, disk });
                });
            })
        };

        // Trigger Startup & Services Worker
        let start_startup_refresh: Rc<dyn Fn()> = {
            let paths_c = paths.clone();
            let tx_c = tx.clone();
            Rc::new(move || {
                let p_thread = paths_c.clone();
                let tx_thread = tx_c.clone();
                thread::spawn(move || {
                    let opt = StartupOptimizer::new(p_thread);
                    let startup = opt.list_startup_entries();
                    let services = opt.list_background_services();
                    let _ = tx_thread.send(WorkerMessage::StartupLoaded { startup, services });
                });
            })
        };

        // Trigger Antivirus & Security Scan Worker
        let start_av_scan: Rc<dyn Fn(AvScanScope)> = {
            let av_busy_c = is_av_busy.clone();
            let paths_c = paths.clone();
            let cfg_c = config.clone();
            let tx_c = tx.clone();
            let lbl_c = av_status_lbl.clone();
            let pill_c = av_score_pill.clone();
            Rc::new(move |scope: AvScanScope| {
                if *av_busy_c.borrow() {
                    return;
                }
                *av_busy_c.borrow_mut() = true;
                lbl_c.set_text(&format!("Running {}...", scope.label()));
                pill_c.set_text("Scanning...");

                let p_thread = paths_c.clone();
                let c_thread = cfg_c.borrow().clone();
                let tx_thread = tx_c.clone();

                thread::spawn(move || {
                    let engine = AntivirusEngine::new(p_thread);
                    let tx_prog = tx_thread.clone();
                    let report = engine.scan(scope, &c_thread, move |ev| {
                        if let AvScanProgress::ScanningArea { index, total, area } = ev {
                            let _ = tx_prog.send(WorkerMessage::AvScanStep { index, total, area });
                        }
                    });
                    let _ = tx_thread.send(WorkerMessage::AvScanFinished(report));
                });
            })
        };

        let refresh_quarantine_ui: Rc<dyn Fn()> = {
            let paths_c = paths.clone();
            let q_box = av_quarantine_box.clone();
            let q_badge = av_vault_badge.clone();
            let toast_c = toast_overlay.clone();
            let rescan_av = start_av_scan.clone();
            Rc::new(move || {
                let av = AntivirusEngine::new(paths_c.clone());
                let records = av.list_quarantine();
                populate_quarantine_vault(
                    &q_box,
                    &q_badge,
                    &records,
                    &paths_c,
                    &toast_c,
                    &rescan_av,
                );
            })
        };

        // Wire Antivirus & Security View Buttons
        {
            let s = start_av_scan.clone();
            av_quick_btn.connect_clicked(move |_| s(AvScanScope::QuickScan));
        }
        {
            let s = start_av_scan.clone();
            av_full_btn.connect_clicked(move |_| s(AvScanScope::FullHomeScan));
        }
        {
            let win_c = window.clone();
            let s = start_av_scan.clone();
            av_custom_btn.connect_clicked(move |_| {
                let dlg = gtk4::FileDialog::builder()
                    .title("Select Folder to Scan for Malware & Suspicious Scripts")
                    .modal(true)
                    .build();
                let s_inner = s.clone();
                dlg.select_folder(Some(&win_c), None::<&gio::Cancellable>, move |res| {
                    if let Ok(file) = res {
                        if let Some(folder) = file.path() {
                            s_inner(AvScanScope::CustomPath(folder));
                        }
                    }
                });
            });
        }
        {
            let paths_c = paths.clone();
            let av_store = last_av.clone();
            let toast_c = toast_overlay.clone();
            let rescan_av = start_av_scan.clone();
            av_quarantine_all_btn.connect_clicked(move |_| {
                let Some(rep) = av_store.borrow().clone() else {
                    return;
                };
                let av = AntivirusEngine::new(paths_c.clone());
                let mut count = 0usize;
                for f in &rep.findings {
                    if f.can_quarantine && av.quarantine_finding(f).is_ok() {
                        count += 1;
                    }
                }
                toast_c.add_toast(adw::Toast::new(&format!(
                    "Isolated {count} threat(s) into Quarantine Vault"
                )));
                rescan_av(AvScanScope::QuickScan);
            });
        }
        {
            let paths_c = paths.clone();
            let av_store = last_av.clone();
            let toast_c = toast_overlay.clone();
            let rescan_av = start_av_scan.clone();
            av_fix_perms_btn.connect_clicked(move |_| {
                let Some(rep) = av_store.borrow().clone() else {
                    return;
                };
                let av = AntivirusEngine::new(paths_c.clone());
                let mut fixed = 0usize;
                for f in &rep.findings {
                    if f.can_fix_permission {
                        if let (Some(p), RecommendedAction::FixPermissions { target_mode }) =
                            (&f.path, &f.recommended_action)
                        {
                            if av.fix_permission(p, *target_mode).is_ok() {
                                fixed += 1;
                            }
                        }
                    }
                }
                toast_c.add_toast(adw::Toast::new(&format!(
                    "Repaired permissions on {fixed} file/directory item(s)"
                )));
                rescan_av(AvScanScope::QuickScan);
            });
        }
        {
            let paths_c = paths.clone();
            let toast_c = toast_overlay.clone();
            av_update_defs_btn.connect_clicked(move |_| {
                let av = AntivirusEngine::new(paths_c.clone());
                match av.update_definitions() {
                    Ok(msg) => toast_c.add_toast(adw::Toast::new(&msg)),
                    Err(e) => toast_c.add_toast(adw::Toast::new(&format!("Update failed: {e}"))),
                }
            });
        }

        // Wire Scan / Quick Clean / Deep Clean / Smart Cleanup Buttons
        {
            let s = start_full_scan.clone();
            header_scan_btn.connect_clicked(move |_| s());
        }
        {
            let s = start_full_scan.clone();
            dash_scan_btn.connect_clicked(move |_| s());
        }
        {
            let modal = open_clean_preview_modal.clone();
            let env_root = env_info.is_root || paths.is_sandboxed;
            quick_clean_btn.connect_clicked(move |_| {
                let mut cats = BTreeSet::new();
                for &c in CategoryId::ALL {
                    if c.is_quick_clean_default() && (!c.requires_root() || env_root) {
                        cats.insert(c);
                    }
                }
                modal(cats, "Quick Clean".to_string());
            });
        }
        {
            let modal = open_clean_preview_modal.clone();
            deep_clean_btn.connect_clicked(move |_| {
                let cats: BTreeSet<CategoryId> = CategoryId::ALL.iter().copied().collect();
                modal(cats, "Deep Clean".to_string());
            });
        }
        {
            let cfg_c = config.clone();
            let paths_c = paths.clone();
            let scan_c = last_scan.clone();
            let rebuild_cleanup_lbl = cleanup_selected_lbl.clone();
            let cats_box = cleanup_categories_box.clone();
            let win_c = window.clone();
            select_safe_btn.connect_clicked(move |_| {
                {
                    let mut cfg = cfg_c.borrow_mut();
                    cfg.selected_categories.clear();
                    for &c in CategoryId::ALL {
                        if c.is_quick_clean_default() {
                            cfg.selected_categories.insert(c);
                        }
                    }
                    let _ = cfg.save(&paths_c);
                }
                if let Some(scan) = scan_c.borrow().as_ref() {
                    populate_cleanup_rows(
                        &cats_box,
                        scan,
                        &cfg_c,
                        &paths_c,
                        &rebuild_cleanup_lbl,
                        &win_c,
                    );
                }
            });
        }
        {
            let cfg_c = config.clone();
            let run_clean = start_clean_worker.clone();
            dry_run_selected_btn.connect_clicked(move |_| {
                let cats = cfg_c.borrow().selected_categories.clone();
                run_clean(cats, true, false, "Dry Run Selected".to_string());
            });
        }
        {
            let cfg_c = config.clone();
            let modal = open_clean_preview_modal.clone();
            clean_selected_btn.connect_clicked(move |_| {
                let cats = cfg_c.borrow().selected_categories.clone();
                modal(cats, "Custom Clean".to_string());
            });
        }

        // Wire Disk Analyzer Rescan & Threshold Selector
        let start_disk_rescan: Rc<dyn Fn()> = {
            let paths_c = paths.clone();
            let cfg_c = config.clone();
            let tx_c = tx.clone();
            let dd_c = threshold_dropdown.clone();
            Rc::new(move || {
                let idx = dd_c.selected() as usize;
                let mb = threshold_values.get(idx).copied().unwrap_or(100);
                let c_t = {
                    let mut cfg = cfg_c.borrow_mut();
                    cfg.large_file_threshold_mb = mb;
                    let _ = cfg.save(&paths_c);
                    cfg.clone()
                };
                let p_t = paths_c.clone();
                let tx_t = tx_c.clone();
                thread::spawn(move || {
                    let report = DiskAnalyzer::new(p_t).analyze_detailed(
                        mb,
                        c_t.stale_build_min_age_days,
                        c_t.duplicate_min_size_mb,
                    );
                    let _ = tx_t.send(WorkerMessage::DiskOnlyFinished(report));
                });
            })
        };
        {
            let td1 = start_disk_rescan.clone();
            rescan_disk_btn.connect_clicked(move |_| td1());
            let td2 = start_disk_rescan.clone();
            threshold_dropdown.connect_selected_notify(move |_| td2());
        }

        // Wire Automatic Maintenance Save & Run Now
        {
            let paths_c = paths.clone();
            let cfg_c = config.clone();
            let sw_en = auto_enable_switch.clone();
            let dd_freq = freq_dropdown.clone();
            let sp_keep = keep_spin.clone();
            let sp_j = j_spin.clone();
            let sp_tmp = tmp_spin.clone();
            let sp_cd = cd_spin.clone();
            let sw_av = av_maint_switch.clone();
            let cat_sw_list = auto_cat_switches.clone();
            let refresh_m = refresh_maintenance_ui.clone();
            let toast_c = toast_overlay.clone();
            let rescan = start_full_scan.clone();

            save_schedule_btn.connect_clicked(move |_| {
                let res = {
                    let mut cfg = cfg_c.borrow_mut();
                    cfg.auto_maintenance_enabled = sw_en.is_active();
                    cfg.schedule_frequency = match dd_freq.selected() {
                        0 => ScheduleFrequency::Daily,
                        2 => ScheduleFrequency::Monthly,
                        _ => ScheduleFrequency::Weekly,
                    };
                    cfg.pacman_keep_versions = sp_keep.value() as usize;
                    cfg.journal_max_size_mb = sp_j.value() as u64;
                    cfg.temp_file_min_age_hours = sp_tmp.value() as u64;
                    cfg.coredump_min_age_days = sp_cd.value() as u64;
                    cfg.av_auto_scan_on_maintenance = sw_av.is_active();
                    cfg.auto_clean_categories.clear();
                    for (cat, sw) in &cat_sw_list {
                        if sw.is_active() {
                            cfg.auto_clean_categories.insert(*cat);
                        }
                    }
                    MaintenanceScheduler::new(paths_c.clone()).apply_schedule(&mut cfg)
                };
                refresh_m();
                match res {
                    Ok(st) => {
                        toast_c.add_toast(adw::Toast::new(&format!(
                            "Saved maintenance schedule ({})",
                            if st.enabled {
                                st.frequency.label()
                            } else {
                                "Disabled"
                            }
                        )));
                        rescan();
                    }
                    Err(e) => {
                        toast_c.add_toast(adw::Toast::new(&format!("Failed saving schedule: {e}")));
                    }
                }
            });
        }
        {
            let cfg_c = config.clone();
            let run_clean = start_clean_worker.clone();
            let env_root = env_info.is_root || paths.is_sandboxed;
            run_maint_now_btn.connect_clicked(move |_| {
                let cats: BTreeSet<CategoryId> = cfg_c
                    .borrow()
                    .auto_clean_categories
                    .iter()
                    .copied()
                    .filter(|c| c.is_allowed_in_auto_maintenance() && (!c.requires_root() || env_root))
                    .collect();
                run_clean(cats, false, false, "Manual Safe Maintenance".to_string());
            });
        }

        // Wire Startup Refresh
        {
            let sr = start_startup_refresh.clone();
            refresh_startup_btn.connect_clicked(move |_| sr());
        }

        // Integrity Baseline Card (Layer 8 tamper detection)
        let refresh_baseline_ui: Rc<dyn Fn()> = {
            let paths_c = paths.clone();
            let badge = av_baseline_badge.clone();
            let desc = av_baseline_desc.clone();
            let verify_btn = av_verify_base_btn.clone();
            let seal_btn = av_seal_base_btn.clone();
            Rc::new(move || {
                let av = AntivirusEngine::new(paths_c.clone());
                for c in [
                    "oma-pill-safe",
                    "oma-pill-warn",
                    "oma-pill-danger",
                    "oma-pill-muted",
                ] {
                    badge.remove_css_class(c);
                }
                match av.verify_integrity_baseline() {
                    None => {
                        badge.set_text("Unsealed");
                        badge.add_css_class("oma-pill-muted");
                        desc.set_text(
                            "No trusted baseline yet. Seal one on a known-good system to detect silent tampering of shell rc files, SSH keys, autostart entries and systemd user units.",
                        );
                        verify_btn.set_sensitive(false);
                        seal_btn.set_label("Seal Trusted Baseline");
                    }
                    Some(rep) if rep.intact => {
                        badge.set_text("Intact");
                        badge.add_css_class("oma-pill-safe");
                        desc.set_text(&format!(
                            "All {} monitored persistence files match the baseline sealed {}.",
                            rep.checked_files,
                            rep.baseline_created_at.format("%Y-%m-%d %H:%M UTC")
                        ));
                        verify_btn.set_sensitive(true);
                        seal_btn.set_label("Re-seal Baseline");
                    }
                    Some(rep) => {
                        let critical = rep.drifts.iter().filter(|d| d.is_critical_surface).count();
                        badge.set_text(&format!("{} Drift(s)", rep.drifts.len()));
                        badge.add_css_class(if critical > 0 {
                            "oma-pill-danger"
                        } else {
                            "oma-pill-warn"
                        });
                        let preview: Vec<String> = rep
                            .drifts
                            .iter()
                            .take(3)
                            .map(|d| format!("{} {}", d.change_kind, d.path.display()))
                            .collect();
                        let more = rep.drifts.len().saturating_sub(preview.len());
                        desc.set_text(&format!(
                            "{} change(s) since {} ({} on critical surfaces): {}{}. Re-seal only if you made these changes yourself.",
                            rep.drifts.len(),
                            rep.baseline_created_at.format("%Y-%m-%d %H:%M UTC"),
                            critical,
                            preview.join("; "),
                            if more > 0 {
                                format!(" (+{more} more)")
                            } else {
                                String::new()
                            }
                        ));
                        verify_btn.set_sensitive(true);
                        seal_btn.set_label("Re-seal Baseline");
                    }
                }
            })
        };
        {
            let paths_c = paths.clone();
            let toast_c = toast_overlay.clone();
            let rb = refresh_baseline_ui.clone();
            let rescan_av = start_av_scan.clone();
            av_seal_base_btn.connect_clicked(move |_| {
                match AntivirusEngine::new(paths_c.clone()).save_integrity_baseline() {
                    Ok(b) => toast_c.add_toast(adw::Toast::new(&format!(
                        "Sealed trusted integrity baseline over {} files",
                        b.files.len()
                    ))),
                    Err(e) => toast_c
                        .add_toast(adw::Toast::new(&format!("Failed sealing baseline: {e}"))),
                }
                rb();
                rescan_av(AvScanScope::QuickScan);
            });
        }
        {
            let paths_c = paths.clone();
            let toast_c = toast_overlay.clone();
            let rb = refresh_baseline_ui.clone();
            av_verify_base_btn.connect_clicked(move |_| {
                rb();
                let msg = match AntivirusEngine::new(paths_c.clone()).verify_integrity_baseline() {
                    None => "No baseline sealed yet".to_string(),
                    Some(r) if r.intact => {
                        format!("Baseline intact — {} files verified", r.checked_files)
                    }
                    Some(r) => format!("Baseline drift detected in {} file(s)", r.drifts.len()),
                };
                toast_c.add_toast(adw::Toast::new(&msg));
            });
        }

        // Custom Signature Manager
        {
            let win_c = window.clone();
            let paths_c = paths.clone();
            let toast_c = toast_overlay.clone();
            let rescan_av = start_av_scan.clone();
            av_custom_sigs_btn.connect_clicked(move |_| {
                show_custom_signatures_modal(&win_c, &paths_c, &toast_c, &rescan_av);
            });
        }

        // Exclusion Rules (Clear button + modal hook)
        let update_exclusions_btn: Rc<dyn Fn()> = {
            let cfg_c = config.clone();
            let btn = clear_exclusions_btn.clone();
            Rc::new(move || {
                let n = cfg_c.borrow().excluded_items.len();
                btn.set_visible(n > 0);
                btn.set_label(&format!("Clear Exclusions ({n})"));
            })
        };
        update_exclusions_btn();
        {
            let upd = update_exclusions_btn.clone();
            let rescan = start_full_scan.clone();
            let hook: Rc<dyn Fn()> = Rc::new(move || {
                upd();
                rescan();
            });
            EXCLUSIONS_CHANGED_HOOK.with(|h| *h.borrow_mut() = Some(hook));
        }
        {
            let cfg_c = config.clone();
            let paths_c = paths.clone();
            let upd = update_exclusions_btn.clone();
            let toast_c = toast_overlay.clone();
            let rescan = start_full_scan.clone();
            clear_exclusions_btn.connect_clicked(move |_| {
                let n = {
                    let mut cfg = cfg_c.borrow_mut();
                    let n = cfg.excluded_items.len();
                    cfg.excluded_items.clear();
                    let _ = cfg.save(&paths_c);
                    n
                };
                upd();
                toast_c.add_toast(adw::Toast::new(&format!("Cleared {n} exclusion rule(s)")));
                rescan();
            });
        }

        // Cleanup History Clearing
        {
            let paths_c = paths.clone();
            let toast_c = toast_overlay.clone();
            let rh = refresh_history_ui.clone();
            clear_history_btn.connect_clicked(move |_| {
                match HistoryStore::new(paths_c.clone()).clear_entries() {
                    Ok(()) => toast_c.add_toast(adw::Toast::new(
                        "Cleared cleanup history (audit log preserved)",
                    )),
                    Err(e) => toast_c
                        .add_toast(adw::Toast::new(&format!("Failed clearing history: {e}"))),
                }
                rh();
            });
        }

        // System Doctor (8-point health diagnostics)
        let doctor_busy = Rc::new(RefCell::new(false));
        let start_doctor: Rc<dyn Fn()> = {
            let busy_c = doctor_busy.clone();
            let paths_c = paths.clone();
            let cfg_c = config.clone();
            let tx_c = tx.clone();
            let toast_c = toast_overlay.clone();
            Rc::new(move || {
                if *busy_c.borrow() {
                    return;
                }
                *busy_c.borrow_mut() = true;
                toast_c.add_toast(adw::Toast::new("Running System Doctor diagnostics..."));
                let p_t = paths_c.clone();
                let c_t = cfg_c.borrow().clone();
                let tx_t = tx_c.clone();
                thread::spawn(move || {
                    let report = SystemDoctor::new(p_t).diagnose(&c_t);
                    let _ = tx_t.send(WorkerMessage::DoctorFinished(report));
                });
            })
        };
        {
            let d = start_doctor.clone();
            header_doctor_btn.connect_clicked(move |_| d());
        }
        {
            let d = start_doctor.clone();
            export_report_btn.connect_clicked(move |_| d());
        }

        // Stale Build Artifacts & Duplicate File Cards
        let disk_extras: Rc<dyn Fn(&DiskAnalysisReport)> = {
            let sb = stale_builds_badge.clone();
            let sbox = stale_builds_box.clone();
            let db = duplicates_badge.clone();
            let dbox = duplicates_box.clone();
            let paths_c = paths.clone();
            let toast_c = toast_overlay.clone();
            let rescan = start_disk_rescan.clone();
            Rc::new(move |disk: &DiskAnalysisReport| {
                populate_build_and_duplicates(
                    disk, &sb, &sbox, &db, &dbox, &paths_c, &toast_c, &rescan,
                );
            })
        };

        // Global Keyboard Shortcuts
        {
            let key_ctl = gtk4::EventControllerKey::new();
            let s_scan = start_full_scan.clone();
            let s_av = start_av_scan.clone();
            let s_doc = start_doctor.clone();
            let nl = nav_list.clone();
            let win_weak = window.downgrade();
            key_ctl.connect_key_pressed(move |_, key, _code, state| {
                if !state.contains(gdk::ModifierType::CONTROL_MASK) {
                    return glib::Propagation::Proceed;
                }
                match key {
                    gdk::Key::r | gdk::Key::R => {
                        s_scan();
                        s_av(AvScanScope::QuickScan);
                        glib::Propagation::Stop
                    }
                    gdk::Key::d | gdk::Key::D => {
                        s_doc();
                        glib::Propagation::Stop
                    }
                    gdk::Key::q | gdk::Key::Q => {
                        if let Some(w) = win_weak.upgrade() {
                            w.close();
                        }
                        glib::Propagation::Stop
                    }
                    k => {
                        if let Some(d) = k.to_unicode().and_then(|c| c.to_digit(10)) {
                            if (1..=7).contains(&d) {
                                if let Some(r) = nl.row_at_index(d as i32 - 1) {
                                    nl.select_row(Some(&r));
                                }
                                return glib::Propagation::Stop;
                            }
                        }
                        glib::Propagation::Proceed
                    }
                }
            });
            window.add_controller(key_ctl);
        }

        // Poll Worker Channel cleanly on GLib MainContext
        {
            let ring_c = av_score_ring.clone();
            let refresh_baseline_cb = refresh_baseline_ui.clone();
            let disk_extras = disk_extras.clone();
            let doctor_busy_c = doctor_busy.clone();
            let busy_c = is_busy.clone();
            let av_busy_c = is_av_busy.clone();
            let rev_c = progress_revealer.clone();
            let pbar_c = progress_bar.clone();
            let plbl_c = progress_label.clone();
            let scan_store = last_scan.clone();
            let disk_store = last_disk.clone();
            let av_store = last_av.clone();
            let cfg_c = config.clone();
            let paths_c = paths.clone();
            let gauge_c = recovery_gauge.clone();
            let hero_hl = hero_storage_headline.clone();
            let hero_sub = hero_storage_sub.clone();
            let bar_dash = dash_storage_bar.clone();
            let rec_box = rec_list_box.clone();
            let slices_dash = dash_slices_box.clone();
            let cleanup_box = cleanup_categories_box.clone();
            let cleanup_lbl = cleanup_selected_lbl.clone();
            let win_c = window.clone();
            let modal_c = open_clean_preview_modal.clone();
            let nl_c = nav_list.clone();

            let dash_av_badge_c = dash_av_badge.clone();
            let dash_av_desc_c = dash_av_desc.clone();
            let av_status_c = av_status_lbl.clone();
            let av_score_c = av_score_pill.clone();
            let av_engine_c = av_engine_pill.clone();
            let av_findings_c = av_findings_box.clone();
            let av_q_all_c = av_quarantine_all_btn.clone();
            let av_fix_p_c = av_fix_perms_btn.clone();
            let rescan_av_cb = start_av_scan.clone();
            let refresh_q_cb = refresh_quarantine_ui.clone();

            let bar_an = analyzer_bar.clone();
            let an_sum = analyzer_summary_lbl.clone();
            let leg_an = analyzer_legend_box.clone();
            let dirs_an = largest_dirs_box.clone();
            let files_an = largest_files_box.clone();

            let startup_box = startup_entries_box.clone();
            let svc_box = bg_services_box.clone();
            let refresh_startup_cb = start_startup_refresh.clone();

            let refresh_hist = refresh_history_ui.clone();
            let refresh_maint = refresh_maintenance_ui.clone();
            let toast_c = toast_overlay.clone();

            glib::timeout_add_local(std::time::Duration::from_millis(35), move || {
                while let Ok(msg) = rx.try_recv() {
                    match msg {
                        WorkerMessage::ScanStep {
                            index,
                            total,
                            title,
                        } => {
                            let frac = (index as f64 / total.max(1) as f64).clamp(0.05, 0.95);
                            pbar_c.set_fraction(frac);
                            plbl_c.set_text(&format!("Scanning ({index}/{total}): {title}..."));
                        }
                        WorkerMessage::ScanAndDiskFinished { scan, disk } => {
                            *busy_c.borrow_mut() = false;
                            pbar_c.set_fraction(1.0);
                            rev_c.set_reveal_child(false);

                            let av_ref = av_store.borrow().clone();
                            update_dashboard_and_cleanup(
                                &scan,
                                &disk,
                                av_ref.as_ref(),
                                &cfg_c,
                                &paths_c,
                                &gauge_c,
                                &hero_hl,
                                &hero_sub,
                                &bar_dash,
                                &rec_box,
                                &slices_dash,
                                &cleanup_box,
                                &cleanup_lbl,
                                &win_c,
                                &modal_c,
                                &nl_c,
                            );
                            populate_disk_analyzer(
                                &disk,
                                &bar_an,
                                &an_sum,
                                &leg_an,
                                &dirs_an,
                                &files_an,
                            );
                            disk_extras(&disk);
                            *scan_store.borrow_mut() = Some(scan);
                            *disk_store.borrow_mut() = Some(disk);
                            refresh_maint();
                            refresh_hist();
                        }
                        WorkerMessage::DiskOnlyFinished(disk) => {
                            populate_disk_analyzer(
                                &disk,
                                &bar_an,
                                &an_sum,
                                &leg_an,
                                &dirs_an,
                                &files_an,
                            );
                            disk_extras(&disk);
                            *disk_store.borrow_mut() = Some(disk);
                        }
                        WorkerMessage::AvScanStep { index, total, area } => {
                            av_status_c.set_text(&format!("Scanning ({index}/{total}): {area}"));
                        }
                        WorkerMessage::AvScanFinished(report) => {
                            *av_busy_c.borrow_mut() = false;
                            populate_antivirus_view(
                                &report,
                                &dash_av_badge_c,
                                &dash_av_desc_c,
                                &av_status_c,
                                &av_score_c,
                                &av_engine_c,
                                &av_findings_c,
                                &av_q_all_c,
                                &av_fix_p_c,
                                &cfg_c,
                                &paths_c,
                                &toast_c,
                                &rescan_av_cb,
                            );
                            refresh_q_cb();
                            let threat_count = report
                                .findings
                                .iter()
                                .filter(|f| {
                                    matches!(
                                        f.severity,
                                        ThreatSeverity::Critical | ThreatSeverity::High
                                    )
                                })
                                .count();
                            ring_c.update_score(
                                report.security_score,
                                report.active_engines.len(),
                                threat_count,
                            );
                            refresh_baseline_cb();
                            *av_store.borrow_mut() = Some(report);

                            if let (Some(scan), Some(disk)) = (
                                scan_store.borrow().as_ref(),
                                disk_store.borrow().as_ref(),
                            ) {
                                let av_ref = av_store.borrow().clone();
                                update_dashboard_and_cleanup(
                                    scan,
                                    disk,
                                    av_ref.as_ref(),
                                    &cfg_c,
                                    &paths_c,
                                    &gauge_c,
                                    &hero_hl,
                                    &hero_sub,
                                    &bar_dash,
                                    &rec_box,
                                    &slices_dash,
                                    &cleanup_box,
                                    &cleanup_lbl,
                                    &win_c,
                                    &modal_c,
                                    &nl_c,
                                );
                            }
                        }
                        WorkerMessage::CleanStep {
                            index,
                            total,
                            title,
                            dry_run,
                        } => {
                            let frac = (index as f64 / total.max(1) as f64).clamp(0.08, 0.95);
                            pbar_c.set_fraction(frac);
                            plbl_c.set_text(&format!(
                                "{} ({index}/{total}): {title}...",
                                if dry_run { "Simulating" } else { "Cleaning" }
                            ));
                        }
                        WorkerMessage::CleanFinished {
                            report,
                            rescan,
                            disk,
                        } => {
                            *busy_c.borrow_mut() = false;
                            rev_c.set_reveal_child(false);

                            let verb = if report.dry_run {
                                "Dry-run verified"
                            } else {
                                "Recovered"
                            };
                            toast_c.add_toast(adw::Toast::new(&format!(
                                "{} {} across {} item(s)",
                                verb,
                                format_bytes(report.total_bytes_freed),
                                report.total_items_cleaned
                            )));

                            let av_ref = av_store.borrow().clone();
                            update_dashboard_and_cleanup(
                                &rescan,
                                &disk,
                                av_ref.as_ref(),
                                &cfg_c,
                                &paths_c,
                                &gauge_c,
                                &hero_hl,
                                &hero_sub,
                                &bar_dash,
                                &rec_box,
                                &slices_dash,
                                &cleanup_box,
                                &cleanup_lbl,
                                &win_c,
                                &modal_c,
                                &nl_c,
                            );
                            populate_disk_analyzer(
                                &disk,
                                &bar_an,
                                &an_sum,
                                &leg_an,
                                &dirs_an,
                                &files_an,
                            );
                            disk_extras(&disk);
                            *scan_store.borrow_mut() = Some(rescan);
                            *disk_store.borrow_mut() = Some(disk);
                            refresh_hist();
                        }
                        WorkerMessage::StartupLoaded { startup, services } => {
                            populate_startup_and_services(
                                &startup_box,
                                &svc_box,
                                &startup,
                                &services,
                                &paths_c,
                                &toast_c,
                                &refresh_startup_cb,
                            );
                        }
                        WorkerMessage::DoctorFinished(report) => {
                            *doctor_busy_c.borrow_mut() = false;
                            show_doctor_modal(&win_c, &report, &toast_c);
                        }
                    }
                }
                glib::ControlFlow::Continue
            });
        }

        // Kick off initial non-blocking system scan, security shield scan & startup load
        refresh_maintenance_ui();
        refresh_history_ui();
        refresh_quarantine_ui();
        refresh_baseline_ui();
        start_full_scan();
        start_av_scan(AvScanScope::QuickScan);
        start_startup_refresh();

        Rc::new(Self { window, nav_list })
    }

    pub fn select_page(&self, idx: i32) {
        if let Some(row) = self.nav_list.row_at_index(idx) {
            self.nav_list.select_row(Some(&row));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn update_dashboard_and_cleanup(
    scan: &FullScanReport,
    disk: &DiskAnalysisReport,
    av_report: Option<&AvScanReport>,
    config: &Rc<RefCell<AppConfig>>,
    paths: &SystemPaths,
    gauge: &SpaceRecoveryGauge,
    hero_hl: &gtk4::Label,
    hero_sub: &gtk4::Label,
    dash_bar: &SegmentedStorageBar,
    rec_box: &gtk4::Box,
    dash_slices_box: &gtk4::Box,
    cleanup_box: &gtk4::Box,
    cleanup_lbl: &gtk4::Label,
    window: &adw::ApplicationWindow,
    open_modal: &Rc<dyn Fn(BTreeSet<CategoryId>, String)>,
    nav_list: &gtk4::ListBox,
) {
    gauge.update_metrics(
        scan.total_reclaimable_bytes,
        scan.quick_clean_bytes,
        disk.used_bytes,
        disk.total_bytes,
        "RECOVERABLE",
    );

    hero_hl.set_text(&format!(
        "{} used of {}  •  {} free",
        format_bytes(disk.used_bytes),
        format_bytes(disk.total_bytes),
        format_bytes(disk.available_bytes)
    ));
    hero_sub.set_text(&format!(
        "Quick Clean: {} safe now   |   Deep Clean: {} total across {} categories ({} ms scan)",
        format_bytes(scan.quick_clean_bytes),
        format_bytes(scan.total_reclaimable_bytes),
        scan.categories
            .iter()
            .filter(|c| c.reclaimable_bytes > 0)
            .count(),
        scan.duration_ms
    ));
    dash_bar.set_data(disk.used_percent() / 100.0, disk.categories.clone());

    // Populate Recommendations
    clear_box(rec_box);
    let recs = RecommendationEngine::generate_with_security(
        scan,
        Some(disk),
        av_report,
        &config.borrow(),
    );
    if recs.is_empty() {
        let clean_lbl = gtk4::Label::new(Some(
            "Your system caches and logs are lean — no immediate cleanup actions needed.",
        ));
        clean_lbl.set_wrap(true);
        clean_lbl.set_xalign(0.0);
        clean_lbl.add_css_class("oma-muted");
        rec_box.append(&clean_lbl);
    } else {
        for rec in recs.into_iter().take(4) {
            let r_card = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
            r_card.add_css_class("oma-row-item");

            let txt_col = gtk4::Box::new(gtk4::Orientation::Vertical, 3);
            txt_col.set_hexpand(true);
            let hl = gtk4::Label::new(Some(&rec.headline));
            hl.set_wrap(true);
            hl.set_xalign(0.0);
            hl.add_css_class("oma-card-title");
            let ex = gtk4::Label::new(Some(&rec.explanation));
            ex.set_wrap(true);
            ex.set_xalign(0.0);
            ex.add_css_class("oma-muted");
            txt_col.append(&hl);
            txt_col.append(&ex);

            let act_btn = gtk4::Button::with_label(&rec.action_label);
            act_btn.set_valign(gtk4::Align::Center);
            act_btn.add_css_class("oma-btn-deep");

            let modal_ref = open_modal.clone();
            let nl_ref = nav_list.clone();
            let rel_cat = rec.related_category;
            let action_lbl = rec.action_label.clone();
            act_btn.connect_clicked(move |_| {
                if let Some(cat) = rel_cat {
                    let mut set = BTreeSet::new();
                    set.insert(cat);
                    modal_ref(set, format!("Clean {}", cat.title()));
                } else {
                    let target_idx = if action_lbl.contains("Antivirus") {
                        2
                    } else if action_lbl.contains("Analyzer") {
                        3
                    } else {
                        4
                    };
                    if let Some(r) = nl_ref.row_at_index(target_idx) {
                        nl_ref.select_row(Some(&r));
                    }
                }
            });

            r_card.append(&txt_col);
            r_card.append(&act_btn);
            rec_box.append(&r_card);
        }
    }

    // Populate Dashboard Storage Snapshot
    clear_box(dash_slices_box);
    for sl in disk.categories.iter().take(5) {
        let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        let name = gtk4::Label::new(Some(&sl.name));
        name.set_halign(gtk4::Align::Start);
        name.set_hexpand(true);
        let sz = gtk4::Label::new(Some(&format!(
            "{} ({:.1}%)",
            format_bytes(sl.bytes),
            sl.share_percent
        )));
        sz.add_css_class("oma-mono");
        sz.add_css_class("oma-muted");
        row.append(&name);
        row.append(&sz);
        dash_slices_box.append(&row);
    }

    populate_cleanup_rows(cleanup_box, scan, config, paths, cleanup_lbl, window);
}

fn populate_cleanup_rows(
    container: &gtk4::Box,
    scan: &FullScanReport,
    config: &Rc<RefCell<AppConfig>>,
    paths: &SystemPaths,
    summary_lbl: &gtk4::Label,
    window: &adw::ApplicationWindow,
) {
    clear_box(container);

    let update_summary = {
        let scan_c = scan.clone();
        let cfg_c = config.clone();
        let lbl_c = summary_lbl.clone();
        Rc::new(move || {
            let sel = &cfg_c.borrow().selected_categories;
            let bytes: u64 = scan_c
                .categories
                .iter()
                .filter(|c| sel.contains(&c.category) && c.available && c.blocked_reason.is_none())
                .map(|c| c.reclaimable_bytes)
                .sum();
            lbl_c.set_text(&format!(
                "{} categories selected  •  {} potential space recovery",
                sel.len(),
                format_bytes(bytes)
            ));
        })
    };
    update_summary();

    for cat_res in &scan.categories {
        let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        row.add_css_class("oma-row-item");

        let check = gtk4::CheckButton::new();
        check.set_valign(gtk4::Align::Center);
        check.set_sensitive(cat_res.available && cat_res.blocked_reason.is_none());
        check.set_active(
            cat_res.available
                && config
                    .borrow()
                    .selected_categories
                    .contains(&cat_res.category),
        );

        {
            let cfg_c = config.clone();
            let p_c = paths.clone();
            let cat_id = cat_res.category;
            let upd = update_summary.clone();
            check.connect_toggled(move |cb| {
                {
                    let mut cfg = cfg_c.borrow_mut();
                    if cb.is_active() {
                        cfg.selected_categories.insert(cat_id);
                    } else {
                        cfg.selected_categories.remove(&cat_id);
                    }
                    let _ = cfg.save(&p_c);
                }
                upd();
            });
        }

        let icon = gtk4::Image::from_icon_name(cat_res.category.icon_name());
        icon.set_pixel_size(20);

        let text_col = gtk4::Box::new(gtk4::Orientation::Vertical, 3);
        text_col.set_hexpand(true);

        let title_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let t_lbl = gtk4::Label::new(Some(cat_res.category.title()));
        t_lbl.add_css_class("oma-card-title");
        title_row.append(&t_lbl);

        let risk_pill = gtk4::Label::new(Some(cat_res.category.risk_level().label()));
        risk_pill.add_css_class(match cat_res.category.risk_level() {
            RiskLevel::Safe => "oma-pill-safe",
            RiskLevel::Low => "oma-pill-accent",
            RiskLevel::ConfirmationRequired => "oma-pill-warn",
        });
        title_row.append(&risk_pill);

        if cat_res.requires_root {
            let root_pill = gtk4::Label::new(Some("Polkit / Root"));
            root_pill.add_css_class("oma-pill-muted");
            title_row.append(&root_pill);
        }

        let sub_lbl = gtk4::Label::new(Some(&format!(
            "{} — {}",
            cat_res.category.subtitle(),
            cat_res
                .blocked_reason
                .as_deref()
                .unwrap_or(&cat_res.status_note)
        )));
        sub_lbl.set_wrap(true);
        sub_lbl.set_xalign(0.0);
        sub_lbl.add_css_class("oma-muted");

        text_col.append(&title_row);
        text_col.append(&sub_lbl);

        let size_lbl = gtk4::Label::new(Some(&if !cat_res.available {
            "Not Installed".to_string()
        } else {
            format_bytes(cat_res.reclaimable_bytes)
        }));
        size_lbl.add_css_class("oma-mono");
        size_lbl.add_css_class(if cat_res.reclaimable_bytes > 0 {
            "oma-pill-accent"
        } else {
            "oma-pill-muted"
        });
        size_lbl.set_valign(gtk4::Align::Center);

        let inspect_btn = gtk4::Button::with_label("Inspect");
        inspect_btn.set_valign(gtk4::Align::Center);
        inspect_btn.add_css_class("flat");
        inspect_btn.set_sensitive(!cat_res.items.is_empty());
        {
            let win_c = window.clone();
            let res_clone = cat_res.clone();
            let cfg_c = config.clone();
            let p_c = paths.clone();
            inspect_btn.connect_clicked(move |_| {
                show_category_items_modal(&win_c, &res_clone, &cfg_c, &p_c);
            });
        }

        row.append(&check);
        row.append(&icon);
        row.append(&text_col);
        row.append(&size_lbl);
        row.append(&inspect_btn);
        container.append(&row);
    }
}

thread_local! {
    /// Main-window hook invoked whenever the user toggles an item exclusion from an
    /// inspect modal (updates the "Clear Exclusions" button and triggers a rescan).
    static EXCLUSIONS_CHANGED_HOOK: RefCell<Option<Rc<dyn Fn()>>> = RefCell::new(None);
}

fn notify_exclusions_changed() {
    let hook = EXCLUSIONS_CHANGED_HOOK.with(|h| h.borrow().clone());
    if let Some(cb) = hook {
        cb();
    }
}

fn exclusion_key(item: &omacleaner_core::ScanItem) -> String {
    item.path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| item.label.clone())
}

fn show_category_items_modal(
    parent: &adw::ApplicationWindow,
    res: &CategoryScanResult,
    config: &Rc<RefCell<AppConfig>>,
    paths: &SystemPaths,
) {
    let dlg = gtk4::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title(format!(
            "{} — {} ({} items)",
            res.category.title(),
            format_bytes(res.reclaimable_bytes),
            res.items.len()
        ))
        .default_width(680)
        .default_height(460)
        .build();

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
    vbox.add_css_class("oma-root");
    vbox.set_margin_top(18);
    vbox.set_margin_bottom(18);
    vbox.set_margin_start(20);
    vbox.set_margin_end(20);

    let title = gtk4::Label::new(Some(&format!(
        "{} — Detailed File & Package Manifest",
        res.category.title()
    )));
    title.set_halign(gtk4::Align::Start);
    title.add_css_class("oma-section-title");
    vbox.append(&title);

    let scroll = gtk4::ScrolledWindow::builder()
        .vexpand(true)
        .hexpand(true)
        .build();
    let list_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);

    for item in &res.items {
        let r = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        r.add_css_class("oma-row-item");
        let top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let l = gtk4::Label::new(Some(&item.label));
        l.set_halign(gtk4::Align::Start);
        l.set_hexpand(true);
        l.add_css_class("oma-card-title");
        let sz = gtk4::Label::new(Some(&format_bytes(item.size_bytes)));
        sz.add_css_class("oma-mono");
        sz.add_css_class(if item.safe_to_clean {
            "oma-pill-safe"
        } else {
            "oma-pill-warn"
        });
        top.append(&l);
        top.append(&sz);

        let key = exclusion_key(item);
        let currently_excluded = config.borrow().excluded_items.contains(&key)
            || config.borrow().is_excluded(&item.label, item.path.as_deref());
        let ex_btn = gtk4::Button::with_label(if currently_excluded {
            "Unexclude"
        } else {
            "Exclude"
        });
        ex_btn.add_css_class("flat");
        ex_btn.set_tooltip_text(Some(
            "Exclusions are never cleaned (persisted in config.toml as excluded_items)",
        ));
        {
            let cfg_c = config.clone();
            let p_c = paths.clone();
            ex_btn.connect_clicked(move |b| {
                let now_excluded = {
                    let mut cfg = cfg_c.borrow_mut();
                    let was = cfg.excluded_items.remove(&key);
                    if !was {
                        cfg.excluded_items.insert(key.clone());
                    }
                    let _ = cfg.save(&p_c);
                    !was
                };
                b.set_label(if now_excluded { "Unexclude" } else { "Exclude" });
                notify_exclusions_changed();
            });
        }
        top.append(&ex_btn);
        r.append(&top);

        let path_txt = item
            .path
            .as_ref()
            .map(|p| format!("{} — {}", p.display(), item.detail))
            .unwrap_or_else(|| item.detail.clone());
        let sub = gtk4::Label::new(Some(&path_txt));
        sub.set_wrap(true);
        sub.set_xalign(0.0);
        sub.add_css_class("oma-mono");
        sub.add_css_class("oma-muted");
        r.append(&sub);
        list_box.append(&r);
    }

    scroll.set_child(Some(&list_box));
    vbox.append(&scroll);

    let close_btn = gtk4::Button::with_label("Close");
    close_btn.set_halign(gtk4::Align::End);
    close_btn.add_css_class("oma-btn-deep");
    let d_ref = dlg.clone();
    close_btn.connect_clicked(move |_| d_ref.close());
    vbox.append(&close_btn);

    dlg.set_child(Some(&vbox));
    dlg.present();
}

fn populate_disk_analyzer(
    disk: &DiskAnalysisReport,
    bar: &SegmentedStorageBar,
    summary_lbl: &gtk4::Label,
    legend_flow: &gtk4::FlowBox,
    dirs_box: &gtk4::Box,
    files_box: &gtk4::Box,
) {
    bar.set_data(disk.used_percent() / 100.0, disk.categories.clone());
    summary_lbl.set_text(&format!(
        "Mount {}  •  Capacity: {}  •  Used: {} ({:.1}%)  •  Available: {}  •  Scanned in {} ms",
        disk.mount_target.display(),
        format_bytes(disk.total_bytes),
        format_bytes(disk.used_bytes),
        disk.used_percent(),
        format_bytes(disk.available_bytes),
        disk.scan_duration_ms
    ));

    while let Some(child) = legend_flow.first_child() {
        legend_flow.remove(&child);
    }
    for sl in &disk.categories {
        let chip = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
        chip.add_css_class("oma-card-elevated");
        let lbl = gtk4::Label::new(Some(&format!(
            "{}: {} ({:.1}%)",
            sl.name,
            format_bytes(sl.bytes),
            sl.share_percent
        )));
        lbl.add_css_class("oma-mono");
        chip.append(&lbl);
        legend_flow.insert(&chip, -1);
    }

    clear_box(dirs_box);
    if disk.largest_directories.is_empty() {
        let none = gtk4::Label::new(Some("No directories analyzed yet."));
        none.add_css_class("oma-muted");
        dirs_box.append(&none);
    } else {
        let top_max = disk
            .largest_directories
            .first()
            .map(|d| d.bytes.max(1))
            .unwrap_or(1) as f64;
        for dir in &disk.largest_directories {
            let card = gtk4::Box::new(gtk4::Orientation::Vertical, 5);
            card.add_css_class("oma-row-item");
            let top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
            let name = gtk4::Label::new(Some(&dir.path.display().to_string()));
            name.set_halign(gtk4::Align::Start);
            name.set_hexpand(true);
            name.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
            name.add_css_class("oma-mono");
            let sz = gtk4::Label::new(Some(&format_bytes(dir.bytes)));
            sz.add_css_class("oma-pill-accent");
            top.append(&name);
            top.append(&sz);

            let bar_p = gtk4::ProgressBar::new();
            bar_p.set_fraction((dir.bytes as f64 / top_max).clamp(0.03, 1.0));
            card.append(&top);
            card.append(&bar_p);
            dirs_box.append(&card);
        }
    }

    clear_box(files_box);
    if disk.largest_files.is_empty() {
        let none = gtk4::Label::new(Some(
            "No unusually large files found above the selected threshold.",
        ));
        none.set_halign(gtk4::Align::Start);
        none.add_css_class("oma-muted");
        files_box.append(&none);
    } else {
        for f in disk.largest_files.iter().take(15) {
            let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
            row.add_css_class("oma-row-item");

            let col = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
            col.set_hexpand(true);
            let fn_lbl = gtk4::Label::new(Some(&format!("{}  [{}]", f.name, f.category_hint)));
            fn_lbl.set_halign(gtk4::Align::Start);
            fn_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
            fn_lbl.add_css_class("oma-card-title");
            let p_lbl = gtk4::Label::new(Some(&f.path.display().to_string()));
            p_lbl.set_halign(gtk4::Align::Start);
            p_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
            p_lbl.add_css_class("oma-mono");
            p_lbl.add_css_class("oma-muted");
            col.append(&fn_lbl);
            col.append(&p_lbl);

            let sz = gtk4::Label::new(Some(&format_bytes(f.bytes)));
            sz.set_valign(gtk4::Align::Center);
            sz.add_css_class("oma-pill-warn");

            let open_btn = gtk4::Button::from_icon_name("folder-open-symbolic");
            open_btn.set_valign(gtk4::Align::Center);
            open_btn.set_tooltip_text(Some("Open containing folder in file manager"));
            open_btn.add_css_class("flat");
            let parent_dir: Option<PathBuf> = f.path.parent().map(|p| p.to_path_buf());
            open_btn.connect_clicked(move |_| {
                if let Some(dir) = &parent_dir {
                    let uri = format!("file://{}", dir.display());
                    let _ = gio::AppInfo::launch_default_for_uri(&uri, None::<&gio::AppLaunchContext>);
                }
            });

            row.append(&col);
            row.append(&sz);
            row.append(&open_btn);
            files_box.append(&row);
        }
    }
}

fn populate_startup_and_services(
    startup_box: &gtk4::Box,
    services_box: &gtk4::Box,
    startup: &[StartupEntry],
    services: &[BackgroundServiceInfo],
    paths: &SystemPaths,
    toast_overlay: &adw::ToastOverlay,
    refresh_cb: &Rc<dyn Fn()>,
) {
    clear_box(startup_box);
    if startup.is_empty() {
        let empty = gtk4::Label::new(Some(
            "No custom autostart entries found in ~/.config/hypr/autostart.{lua,conf} or ~/.config/autostart.",
        ));
        empty.set_wrap(true);
        empty.set_xalign(0.0);
        empty.add_css_class("oma-muted");
        startup_box.append(&empty);
    } else {
        for item in startup {
            let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
            row.add_css_class("oma-row-item");

            let col = gtk4::Box::new(gtk4::Orientation::Vertical, 3);
            col.set_hexpand(true);

            let hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
            let name = gtk4::Label::new(Some(&item.name));
            name.add_css_class("oma-card-title");
            let src_pill = gtk4::Label::new(Some(item.source.kind_badge()));
            src_pill.add_css_class("oma-pill-muted");
            hdr.append(&name);
            hdr.append(&src_pill);

            if item.is_system_critical {
                let crit = gtk4::Label::new(Some("Protected Core"));
                crit.add_css_class("oma-pill-accent");
                hdr.append(&crit);
            }

            let cmd_lbl = gtk4::Label::new(Some(&item.command));
            cmd_lbl.set_halign(gtk4::Align::Start);
            cmd_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
            cmd_lbl.add_css_class("oma-mono");
            cmd_lbl.add_css_class("oma-muted");

            col.append(&hdr);
            col.append(&cmd_lbl);

            if let Some(note) = &item.recommendation_note {
                let n_lbl = gtk4::Label::new(Some(note));
                n_lbl.set_halign(gtk4::Align::Start);
                n_lbl.add_css_class("oma-muted");
                col.append(&n_lbl);
            }

            row.append(&col);

            if item.is_system_critical {
                let lock_lbl = gtk4::Label::new(Some("Required"));
                lock_lbl.set_valign(gtk4::Align::Center);
                lock_lbl.add_css_class("oma-pill-safe");
                row.append(&lock_lbl);
            } else {
                let sw = gtk4::Switch::builder()
                    .valign(gtk4::Align::Center)
                    .active(item.enabled)
                    .build();
                let p_c = paths.clone();
                let entry_c = item.clone();
                let toast_c = toast_overlay.clone();
                let ref_c = refresh_cb.clone();
                sw.connect_state_set(move |_, state| {
                    let opt = StartupOptimizer::new(p_c.clone());
                    match opt.set_startup_enabled(&entry_c, state) {
                        Ok(()) => {
                            toast_c.add_toast(adw::Toast::new(&format!(
                                "{} '{}' at startup",
                                if state { "Enabled" } else { "Disabled" },
                                entry_c.name
                            )));
                            ref_c();
                        }
                        Err(e) => {
                            toast_c.add_toast(adw::Toast::new(&format!("Failed: {e}")));
                        }
                    }
                    glib::Propagation::Proceed
                });
                row.append(&sw);
            }

            startup_box.append(&row);
        }
    }

    clear_box(services_box);
    if services.is_empty() {
        let empty = gtk4::Label::new(Some("No background service telemetry available."));
        empty.add_css_class("oma-muted");
        services_box.append(&empty);
    } else {
        for svc in services.iter().take(20) {
            let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
            row.add_css_class("oma-row-item");

            let col = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
            col.set_hexpand(true);
            let name = gtk4::Label::new(Some(&svc.unit_name));
            name.set_halign(gtk4::Align::Start);
            name.add_css_class("oma-mono");
            name.add_css_class("oma-card-title");
            let desc = gtk4::Label::new(Some(&format!(
                "{}  •  Scope: {}",
                svc.description, svc.scope
            )));
            desc.set_halign(gtk4::Align::Start);
            desc.set_ellipsize(gtk4::pango::EllipsizeMode::End);
            desc.add_css_class("oma-muted");
            col.append(&name);
            col.append(&desc);

            let ram_pill = gtk4::Label::new(Some(&if svc.memory_bytes > 0 {
                format_bytes(svc.memory_bytes)
            } else {
                "Active".to_string()
            }));
            ram_pill.set_valign(gtk4::Align::Center);
            ram_pill.add_css_class("oma-mono");
            ram_pill.add_css_class("oma-pill-muted");

            let role_pill = gtk4::Label::new(Some(if svc.is_system_critical {
                "Core Protected"
            } else {
                "Optional"
            }));
            role_pill.set_valign(gtk4::Align::Center);
            role_pill.add_css_class(if svc.is_system_critical {
                "oma-pill-accent"
            } else {
                "oma-pill-safe"
            });

            row.append(&col);
            row.append(&ram_pill);
            row.append(&role_pill);
            services_box.append(&row);
        }
    }
}

fn scrolled_page() -> gtk4::ScrolledWindow {
    gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .hexpand(true)
        .build()
}

fn page_container() -> gtk4::Box {
    let b = gtk4::Box::new(gtk4::Orientation::Vertical, 18);
    b.set_margin_top(22);
    b.set_margin_bottom(26);
    b.set_margin_start(26);
    b.set_margin_end(26);
    b
}

fn clear_box(b: &gtk4::Box) {
    while let Some(child) = b.first_child() {
        b.remove(&child);
    }
}

/// Captures a crisp PNG render of the live GTK4 window for automated visual verification.
pub fn save_window_png(window: &adw::ApplicationWindow, out_path: &std::path::Path) {
    let paintable = gtk4::WidgetPaintable::new(Some(window));
    let width = window.width().max(1180);
    let height = window.height().max(780);
    let snapshot = gtk4::Snapshot::new();
    paintable.snapshot(&snapshot, width as f64, height as f64);
    let Some(node) = snapshot.to_node() else {
        return;
    };
    let renderer = gtk4::gsk::CairoRenderer::new();
    if renderer.realize(None::<&gdk::Surface>).is_ok() {
        let rect = gtk4::graphene::Rect::new(0.0, 0.0, width as f32, height as f32);
        let texture = renderer.render_texture(&node, Some(&rect));
        let _ = texture.save_to_png(out_path);
        renderer.unrealize();
    }
}

#[allow(clippy::too_many_arguments)]
fn populate_antivirus_view(
    report: &AvScanReport,
    dash_badge: &gtk4::Label,
    dash_desc: &gtk4::Label,
    av_status_lbl: &gtk4::Label,
    av_score_pill: &gtk4::Label,
    av_engine_pill: &gtk4::Label,
    findings_box: &gtk4::Box,
    quarantine_all_btn: &gtk4::Button,
    fix_perms_btn: &gtk4::Button,
    config: &Rc<RefCell<AppConfig>>,
    paths: &SystemPaths,
    toast_overlay: &adw::ToastOverlay,
    rescan_av: &Rc<dyn Fn(AvScanScope)>,
) {
    let threat_count = report
        .findings
        .iter()
        .filter(|f| !matches!(f.category, ThreatCategory::InsecurePermission))
        .count();
    let perm_count = report
        .findings
        .iter()
        .filter(|f| matches!(f.category, ThreatCategory::InsecurePermission))
        .count();

    for lbl in [dash_badge, av_score_pill] {
        lbl.remove_css_class("oma-pill-safe");
        lbl.remove_css_class("oma-pill-warn");
        lbl.remove_css_class("oma-pill-danger");
        lbl.remove_css_class("oma-pill-muted");
        if threat_count > 0 {
            lbl.add_css_class("oma-pill-danger");
            lbl.set_text(&format!("{}/100 • {} Threat(s)", report.security_score, threat_count));
        } else if perm_count > 0 {
            lbl.add_css_class("oma-pill-warn");
            lbl.set_text(&format!("{}/100 • {} Notice(s)", report.security_score, perm_count));
        } else {
            lbl.add_css_class("oma-pill-safe");
            lbl.set_text(&format!("{}/100 • Protected", report.security_score));
        }
    }

    dash_desc.set_text(&format!(
        "{} — {} files ({}) & {} processes checked in {} ms",
        report.status_headline,
        report.files_scanned,
        format_bytes(report.bytes_scanned),
        report.processes_scanned,
        report.duration_ms
    ));
    av_status_lbl.set_text(&format!(
        "{}  •  Scope: {}  •  {} files ({}), {} processes & {} network sockets scanned in {} ms\nActive protection layers: {}",
        report.status_headline,
        report.scope_label,
        report.files_scanned,
        format_bytes(report.bytes_scanned),
        report.processes_scanned,
        report.network_sockets_scanned,
        report.duration_ms,
        report.active_engines.join(" • ")
    ));
    av_engine_pill.set_text(&format!(
        "{} protection layers active",
        report.active_engines.len()
    ));
    av_engine_pill.set_tooltip_text(Some(&report.active_engines.join("\n")));

    let has_quarantinable = report.findings.iter().any(|f| f.can_quarantine);
    let has_fixable_perms = report.findings.iter().any(|f| f.can_fix_permission);
    quarantine_all_btn.set_sensitive(has_quarantinable);
    fix_perms_btn.set_sensitive(has_fixable_perms);

    clear_box(findings_box);
    if report.findings.is_empty() {
        let ok_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        ok_row.add_css_class("oma-row-item");
        let icon = gtk4::Image::from_icon_name("security-high-symbolic");
        icon.set_pixel_size(22);
        let lbl = gtk4::Label::new(Some(
            "System is clean — no malware signatures, reverse shells, miners, suspicious autostart hooks, or weak SSH/GPG permissions detected.",
        ));
        lbl.set_wrap(true);
        lbl.set_xalign(0.0);
        lbl.add_css_class("oma-muted");
        ok_row.append(&icon);
        ok_row.append(&lbl);
        findings_box.append(&ok_row);
        return;
    }

    for finding in &report.findings {
        let card = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        card.add_css_class("oma-row-item");

        let top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let title = gtk4::Label::new(Some(&finding.title));
        title.set_halign(gtk4::Align::Start);
        title.set_hexpand(true);
        title.add_css_class("oma-card-title");

        let sev_pill = gtk4::Label::new(Some(finding.severity.label()));
        sev_pill.add_css_class(match finding.severity {
            ThreatSeverity::Critical | ThreatSeverity::High => "oma-pill-danger",
            ThreatSeverity::Medium => "oma-pill-warn",
            ThreatSeverity::Low => "oma-pill-accent",
        });

        let cat_pill = gtk4::Label::new(Some(finding.category.label()));
        cat_pill.add_css_class("oma-pill-muted");

        top.append(&title);
        top.append(&cat_pill);
        top.append(&sev_pill);
        card.append(&top);

        let desc = gtk4::Label::new(Some(&finding.description));
        desc.set_wrap(true);
        desc.set_xalign(0.0);
        desc.add_css_class("oma-muted");
        card.append(&desc);

        if let Some(p) = &finding.path {
            let meta_line = if let Some(hash) = &finding.sha256 {
                format!(
                    "{}  ({})  •  SHA-256: {}...",
                    p.display(),
                    format_bytes(finding.size_bytes),
                    &hash[..16.min(hash.len())]
                )
            } else {
                format!("{}  ({})", p.display(), format_bytes(finding.size_bytes))
            };
            let p_lbl = gtk4::Label::new(Some(&meta_line));
            p_lbl.set_halign(gtk4::Align::Start);
            p_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
            p_lbl.add_css_class("oma-mono");
            p_lbl.add_css_class("oma-muted");
            card.append(&p_lbl);
        }

        let actions = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        actions.set_halign(gtk4::Align::End);

        if finding.can_quarantine {
            let q_btn = gtk4::Button::with_label("Quarantine");
            q_btn.add_css_class("oma-btn-primary");
            let p_c = paths.clone();
            let f_c: ThreatFinding = finding.clone();
            let toast_c = toast_overlay.clone();
            let rescan_c = rescan_av.clone();
            q_btn.connect_clicked(move |_| {
                let av = AntivirusEngine::new(p_c.clone());
                match av.quarantine_finding(&f_c) {
                    Ok(rec) => {
                        toast_c.add_toast(adw::Toast::new(&format!(
                            "Quarantined '{}' safely",
                            rec.signature_name
                        )));
                        rescan_c(AvScanScope::QuickScan);
                    }
                    Err(e) => {
                        toast_c.add_toast(adw::Toast::new(&format!("Quarantine failed: {e}")));
                    }
                }
            });
            actions.append(&q_btn);
        }

        if finding.can_fix_permission {
            if let (Some(target_p), RecommendedAction::FixPermissions { target_mode }) =
                (&finding.path, &finding.recommended_action)
            {
                let fix_btn = gtk4::Button::with_label(&format!(
                    "Fix Mode ({:04o})",
                    target_mode & 0o777
                ));
                fix_btn.add_css_class("oma-btn-primary");
                let p_c = paths.clone();
                let tp = target_p.clone();
                let mode_val = *target_mode;
                let toast_c = toast_overlay.clone();
                let rescan_c = rescan_av.clone();
                fix_btn.connect_clicked(move |_| {
                    let av = AntivirusEngine::new(p_c.clone());
                    match av.fix_permission(&tp, mode_val) {
                        Ok(msg) => {
                            toast_c.add_toast(adw::Toast::new(&msg));
                            rescan_c(AvScanScope::QuickScan);
                        }
                        Err(e) => {
                            toast_c.add_toast(adw::Toast::new(&format!("Permission fix failed: {e}")));
                        }
                    }
                });
                actions.append(&fix_btn);
            }
        }

        if let Some(hash) = &finding.sha256 {
            let trust_btn = gtk4::Button::with_label("Trust Hash");
            trust_btn.add_css_class("oma-btn-deep");
            let cfg_c = config.clone();
            let p_c = paths.clone();
            let h_c = hash.clone();
            let toast_c = toast_overlay.clone();
            let rescan_c = rescan_av.clone();
            trust_btn.connect_clicked(move |_| {
                {
                    let mut cfg = cfg_c.borrow_mut();
                    cfg.trusted_sha256_hashes.insert(h_c.clone());
                    let _ = cfg.save(&p_c);
                }
                toast_c.add_toast(adw::Toast::new("Added file SHA-256 to trusted allowlist"));
                rescan_c(AvScanScope::QuickScan);
            });
            actions.append(&trust_btn);
        }

        if actions.first_child().is_some() {
            card.append(&actions);
        }
        findings_box.append(&card);
    }
}

fn populate_quarantine_vault(
    vault_box: &gtk4::Box,
    vault_badge: &gtk4::Label,
    records: &[QuarantineRecord],
    paths: &SystemPaths,
    toast_overlay: &adw::ToastOverlay,
    rescan_av: &Rc<dyn Fn(AvScanScope)>,
) {
    vault_badge.set_text(&format!("{} isolated", records.len()));
    vault_badge.remove_css_class("oma-pill-warn");
    vault_badge.remove_css_class("oma-pill-muted");
    vault_badge.add_css_class(if records.is_empty() {
        "oma-pill-muted"
    } else {
        "oma-pill-warn"
    });

    clear_box(vault_box);
    if records.is_empty() {
        let empty = gtk4::Label::new(Some("Quarantine Vault is empty."));
        empty.set_halign(gtk4::Align::Start);
        empty.add_css_class("oma-muted");
        vault_box.append(&empty);
        return;
    }

    for rec in records {
        let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        row.add_css_class("oma-row-item");

        let col = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        col.set_hexpand(true);
        let title = gtk4::Label::new(Some(&format!(
            "{}  •  {}",
            rec.signature_name,
            format_bytes(rec.size_bytes)
        )));
        title.set_halign(gtk4::Align::Start);
        title.add_css_class("oma-card-title");
        let sub = gtk4::Label::new(Some(&format!(
            "Original: {}  •  Isolated: {}",
            rec.original_path.display(),
            rec.quarantined_at.format("%Y-%m-%d %H:%M UTC")
        )));
        sub.set_halign(gtk4::Align::Start);
        sub.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
        sub.add_css_class("oma-mono");
        sub.add_css_class("oma-muted");
        col.append(&title);
        col.append(&sub);

        let restore_btn = gtk4::Button::with_label("Restore (0600)");
        restore_btn.set_valign(gtk4::Align::Center);
        restore_btn.add_css_class("oma-btn-deep");
        {
            let p_c = paths.clone();
            let id_c = rec.id.clone();
            let toast_c = toast_overlay.clone();
            let rescan_c = rescan_av.clone();
            restore_btn.connect_clicked(move |_| {
                let av = AntivirusEngine::new(p_c.clone());
                match av.restore_quarantined(&id_c) {
                    Ok(restored) => {
                        toast_c.add_toast(adw::Toast::new(&format!(
                            "Restored to {}",
                            restored.display()
                        )));
                        rescan_c(AvScanScope::QuickScan);
                    }
                    Err(e) => {
                        toast_c.add_toast(adw::Toast::new(&format!("Restore failed: {e}")));
                    }
                }
            });
        }

        let del_btn = gtk4::Button::with_label("Delete");
        del_btn.set_valign(gtk4::Align::Center);
        del_btn.add_css_class("oma-btn-deep");
        {
            let p_c = paths.clone();
            let id_c = rec.id.clone();
            let toast_c = toast_overlay.clone();
            let rescan_c = rescan_av.clone();
            del_btn.connect_clicked(move |_| {
                let av = AntivirusEngine::new(p_c.clone());
                match av.delete_quarantined(&id_c) {
                    Ok(sz) => {
                        toast_c.add_toast(adw::Toast::new(&format!(
                            "Permanently deleted quarantined threat ({})",
                            format_bytes(sz)
                        )));
                        rescan_c(AvScanScope::QuickScan);
                    }
                    Err(e) => {
                        toast_c.add_toast(adw::Toast::new(&format!("Delete failed: {e}")));
                    }
                }
            });
        }

        row.append(&col);
        row.append(&restore_btn);
        row.append(&del_btn);
        vault_box.append(&row);
    }
}

fn open_folder_in_file_manager(dir: &std::path::Path) {
    let uri = gio::File::for_path(dir).uri();
    let _ = gio::AppInfo::launch_default_for_uri(&uri, None::<&gio::AppLaunchContext>);
}

fn empty_hint(text: &str) -> gtk4::Label {
    let l = gtk4::Label::new(Some(text));
    l.set_halign(gtk4::Align::Start);
    l.set_wrap(true);
    l.set_xalign(0.0);
    l.add_css_class("oma-muted");
    l
}

/// Populates the Disk Analyzer "Stale Project Builds" and "Duplicate Files" cards.
/// Build directories are only removed after manifest verification; duplicate copies are
/// moved to the Freedesktop Trash (fully reversible) — never hard-deleted.
#[allow(clippy::too_many_arguments)]
fn populate_build_and_duplicates(
    disk: &DiskAnalysisReport,
    stale_badge: &gtk4::Label,
    stale_box: &gtk4::Box,
    dup_badge: &gtk4::Label,
    dup_box: &gtk4::Box,
    paths: &SystemPaths,
    toast: &adw::ToastOverlay,
    rescan_disk: &Rc<dyn Fn()>,
) {
    clear_box(stale_box);
    clear_box(dup_box);

    let stale_total: u64 = disk.stale_build_artifacts.iter().map(|a| a.bytes).sum();
    stale_badge.set_text(&format!(
        "{} • {} dir(s)",
        format_bytes(stale_total),
        disk.stale_build_artifacts.len()
    ));
    if disk.stale_build_artifacts.is_empty() {
        stale_box.append(&empty_hint(
            "No stale build directories found. Rust target/, node_modules/, CMake build/, Gradle and Zig caches untouched for a while will appear here.",
        ));
    }
    for art in disk.stale_build_artifacts.iter().take(25) {
        let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        row.add_css_class("oma-row-item");
        let col = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        col.set_hexpand(true);
        let t = gtk4::Label::new(Some(&format!(
            "{}  ·  {}  ·  idle {} days",
            art.project_name, art.ecosystem, art.stale_days
        )));
        t.set_halign(gtk4::Align::Start);
        t.add_css_class("oma-card-title");
        let p_str = art.artifact_path.display().to_string();
        let p = gtk4::Label::new(Some(&p_str));
        p.set_halign(gtk4::Align::Start);
        p.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
        p.set_tooltip_text(Some(&p_str));
        p.set_xalign(0.0);
        p.add_css_class("oma-mono");
        p.add_css_class("oma-muted");
        col.append(&t);
        col.append(&p);

        let sz = gtk4::Label::new(Some(&format_bytes(art.bytes)));
        sz.add_css_class("oma-pill-accent");
        sz.set_valign(gtk4::Align::Center);

        let open_btn = gtk4::Button::from_icon_name("folder-open-symbolic");
        open_btn.set_valign(gtk4::Align::Center);
        open_btn.set_tooltip_text(Some("Open Folder"));
        open_btn.add_css_class("flat");
        {
            let dir = art.artifact_path.clone();
            open_btn.connect_clicked(move |_| open_folder_in_file_manager(&dir));
        }

        let clean_btn = gtk4::Button::with_label("Clean Build Dir");
        clean_btn.set_valign(gtk4::Align::Center);
        clean_btn.add_css_class("oma-btn-deep");
        clean_btn.set_tooltip_text(Some(
            "Removes only this regenerable build output after verifying the adjacent project manifest. Source files are never touched.",
        ));
        {
            let dir = art.artifact_path.clone();
            let p_c = paths.clone();
            let t_c = toast.clone();
            let rs = rescan_disk.clone();
            clean_btn.connect_clicked(move |b| {
                b.set_sensitive(false);
                match DiskAnalyzer::new(p_c.clone()).clean_stale_build_artifact(&dir, false) {
                    Ok((bytes, items, eco)) => t_c.add_toast(adw::Toast::new(&format!(
                        "Freed {} ({items} items) from {eco} build output",
                        format_bytes(bytes)
                    ))),
                    Err(e) => {
                        b.set_sensitive(true);
                        t_c.add_toast(adw::Toast::new(&format!("Refused: {e}")));
                    }
                }
                rs();
            });
        }

        row.append(&col);
        row.append(&sz);
        row.append(&open_btn);
        row.append(&clean_btn);
        stale_box.append(&row);
    }

    let wasted: u64 = disk.duplicate_groups.iter().map(|g| g.wasted_bytes).sum();
    dup_badge.set_text(&format!(
        "{} wasted • {} group(s)",
        format_bytes(wasted),
        disk.duplicate_groups.len()
    ));
    if disk.duplicate_groups.is_empty() {
        dup_box.append(&empty_hint(
            "No duplicate files found. Groups are confirmed by exact size, head/tail fingerprint and full SHA-256 — zero false positives.",
        ));
    }
    for grp in disk.duplicate_groups.iter().take(20) {
        let card = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        card.add_css_class("oma-row-item");
        let hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let name = grp
            .files
            .first()
            .and_then(|f| f.file_name())
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "duplicate".to_string());
        let t = gtk4::Label::new(Some(&format!(
            "{name}  ·  {} copies × {}",
            grp.files.len(),
            format_bytes(grp.each_bytes)
        )));
        t.set_halign(gtk4::Align::Start);
        t.set_hexpand(true);
        t.add_css_class("oma-card-title");
        let w = gtk4::Label::new(Some(&format!("{} wasted", format_bytes(grp.wasted_bytes))));
        w.add_css_class("oma-pill-warn");
        hdr.append(&t);
        hdr.append(&w);
        card.append(&hdr);

        let sha = gtk4::Label::new(Some(&format!("SHA-256 {}", grp.sha256)));
        sha.set_halign(gtk4::Align::Start);
        sha.set_selectable(true);
        sha.add_css_class("oma-mono");
        sha.add_css_class("oma-muted");
        card.append(&sha);

        for (i, f) in grp.files.iter().enumerate() {
            let r = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
            let f_str = f.display().to_string();
            let pl = gtk4::Label::new(Some(&f_str));
            pl.set_halign(gtk4::Align::Start);
            pl.set_hexpand(true);
            pl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
            pl.set_tooltip_text(Some(&f_str));
            pl.set_xalign(0.0);
            pl.add_css_class("oma-mono");
            r.append(&pl);
            if i == 0 {
                let keep = gtk4::Label::new(Some("Keep (original)"));
                keep.add_css_class("oma-pill-safe");
                r.append(&keep);
            } else {
                let trash_btn = gtk4::Button::with_label("Move to Trash");
                trash_btn.add_css_class("flat");
                trash_btn.set_tooltip_text(Some(
                    "Reversible: moved to ~/.local/share/Trash with a .trashinfo record",
                ));
                let fp = f.clone();
                let p_c = paths.clone();
                let t_c = toast.clone();
                let rs = rescan_disk.clone();
                trash_btn.connect_clicked(move |b| {
                    b.set_sensitive(false);
                    match DiskAnalyzer::new(p_c.clone()).move_duplicate_to_trash(&fp) {
                        Ok(_) => t_c.add_toast(adw::Toast::new(&format!(
                            "Moved {} to Trash (restorable)",
                            fp.file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_default()
                        ))),
                        Err(e) => {
                            b.set_sensitive(true);
                            t_c.add_toast(adw::Toast::new(&format!("Trash failed: {e}")));
                        }
                    }
                    rs();
                });
                r.append(&trash_btn);
            }
            card.append(&r);
        }
        dup_box.append(&card);
    }
}

fn severity_pill_class(sev: ThreatSeverity) -> &'static str {
    match sev {
        ThreatSeverity::Critical | ThreatSeverity::High => "oma-pill-danger",
        ThreatSeverity::Medium => "oma-pill-warn",
        ThreatSeverity::Low => "oma-pill-muted",
    }
}

fn fill_signature_list(
    list_box: &gtk4::Box,
    paths: &SystemPaths,
    toast: &adw::ToastOverlay,
    rescan_av: &Rc<dyn Fn(AvScanScope)>,
) {
    clear_box(list_box);
    let sigs: Vec<CustomSignature> = AntivirusEngine::new(paths.clone()).list_custom_signatures();
    if sigs.is_empty() {
        list_box.append(&empty_hint(
            "No custom signatures yet. Add a SHA-256 hash below (e.g. from an incident report or VirusTotal) to flag matching files during every scan.",
        ));
        return;
    }
    for sig in sigs {
        let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        row.add_css_class("oma-row-item");
        let col = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        col.set_hexpand(true);
        let n = gtk4::Label::new(Some(&sig.name));
        n.set_halign(gtk4::Align::Start);
        n.add_css_class("oma-card-title");
        let h = gtk4::Label::new(Some(&sig.sha256));
        h.set_halign(gtk4::Align::Start);
        h.set_selectable(true);
        h.add_css_class("oma-mono");
        h.add_css_class("oma-muted");
        col.append(&n);
        col.append(&h);
        let sev = gtk4::Label::new(Some(sig.severity.label()));
        sev.set_valign(gtk4::Align::Center);
        sev.add_css_class(severity_pill_class(sig.severity));
        let rm = gtk4::Button::with_label("Remove");
        rm.set_valign(gtk4::Align::Center);
        rm.add_css_class("flat");
        {
            let lb = list_box.clone();
            let p_c = paths.clone();
            let t_c = toast.clone();
            let rs = rescan_av.clone();
            let hash = sig.sha256.clone();
            rm.connect_clicked(move |_| {
                match AntivirusEngine::new(p_c.clone()).remove_custom_signature(&hash) {
                    Ok(true) => t_c.add_toast(adw::Toast::new("Removed custom signature")),
                    Ok(false) => t_c.add_toast(adw::Toast::new("Signature already removed")),
                    Err(e) => t_c.add_toast(adw::Toast::new(&format!("Remove failed: {e}"))),
                }
                fill_signature_list(&lb, &p_c, &t_c, &rs);
                rs(AvScanScope::QuickScan);
            });
        }
        row.append(&col);
        row.append(&sev);
        row.append(&rm);
        list_box.append(&row);
    }
}

/// Modal for viewing, adding and removing user-defined SHA-256 malware signatures.
fn show_custom_signatures_modal(
    parent: &adw::ApplicationWindow,
    paths: &SystemPaths,
    toast: &adw::ToastOverlay,
    rescan_av: &Rc<dyn Fn(AvScanScope)>,
) {
    let dlg = gtk4::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title("Custom Malware Signatures")
        .default_width(700)
        .default_height(520)
        .build();

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
    vbox.add_css_class("oma-root");
    vbox.set_margin_top(18);
    vbox.set_margin_bottom(18);
    vbox.set_margin_start(20);
    vbox.set_margin_end(20);

    let title = gtk4::Label::new(Some("Custom SHA-256 Signature Database"));
    title.set_halign(gtk4::Align::Start);
    title.add_css_class("oma-section-title");
    vbox.append(&title);

    let scroll = gtk4::ScrolledWindow::builder()
        .vexpand(true)
        .hexpand(true)
        .build();
    let list_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
    fill_signature_list(&list_box, paths, toast, rescan_av);
    scroll.set_child(Some(&list_box));
    vbox.append(&scroll);

    let form = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    let hash_entry = gtk4::Entry::builder()
        .placeholder_text("SHA-256 (64 hex chars)")
        .hexpand(true)
        .build();
    let name_entry = gtk4::Entry::builder()
        .placeholder_text("Threat name")
        .width_chars(18)
        .build();
    let sev_dd = gtk4::DropDown::from_strings(&["Critical", "High", "Medium", "Low"]);
    sev_dd.set_selected(1);
    let add_btn = gtk4::Button::with_label("Add Signature");
    add_btn.add_css_class("oma-btn-primary");
    form.append(&hash_entry);
    form.append(&name_entry);
    form.append(&sev_dd);
    form.append(&add_btn);
    vbox.append(&form);

    {
        let lb = list_box.clone();
        let p_c = paths.clone();
        let t_c = toast.clone();
        let rs = rescan_av.clone();
        let he = hash_entry.clone();
        let ne = name_entry.clone();
        let sd = sev_dd.clone();
        add_btn.connect_clicked(move |_| {
            let severity = match sd.selected() {
                0 => ThreatSeverity::Critical,
                2 => ThreatSeverity::Medium,
                3 => ThreatSeverity::Low,
                _ => ThreatSeverity::High,
            };
            match AntivirusEngine::new(p_c.clone()).add_custom_signature(
                he.text().as_str(),
                ne.text().as_str(),
                severity,
            ) {
                Ok(sig) => {
                    t_c.add_toast(adw::Toast::new(&format!("Added signature '{}'", sig.name)));
                    he.set_text("");
                    ne.set_text("");
                    fill_signature_list(&lb, &p_c, &t_c, &rs);
                    rs(AvScanScope::QuickScan);
                }
                Err(e) => t_c.add_toast(adw::Toast::new(&format!("Invalid signature: {e}"))),
            }
        });
    }

    let close_btn = gtk4::Button::with_label("Close");
    close_btn.set_halign(gtk4::Align::End);
    close_btn.add_css_class("oma-btn-deep");
    let d_ref = dlg.clone();
    close_btn.connect_clicked(move |_| d_ref.close());
    vbox.append(&close_btn);

    dlg.set_child(Some(&vbox));
    dlg.present();
}

fn doctor_status_class(status: DoctorCheckStatus) -> &'static str {
    match status {
        DoctorCheckStatus::Healthy => "oma-pill-safe",
        DoctorCheckStatus::Notice => "oma-pill-accent",
        DoctorCheckStatus::Warning => "oma-pill-warn",
        DoctorCheckStatus::Critical => "oma-pill-danger",
    }
}

/// Modal presenting the 8-point System Doctor health report with Markdown export.
fn show_doctor_modal(
    parent: &adw::ApplicationWindow,
    report: &SystemHealthReport,
    toast: &adw::ToastOverlay,
) {
    let dlg = gtk4::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title("System Doctor — Health Report")
        .default_width(760)
        .default_height(620)
        .build();

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
    vbox.add_css_class("oma-root");
    vbox.set_margin_top(18);
    vbox.set_margin_bottom(18);
    vbox.set_margin_start(20);
    vbox.set_margin_end(20);

    let hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
    let title = gtk4::Label::new(Some(&format!(
        "Health Score {} / 100  ·  Grade {}",
        report.health_score, report.health_grade
    )));
    title.set_halign(gtk4::Align::Start);
    title.set_hexpand(true);
    title.add_css_class("oma-section-title");
    let sec = gtk4::Label::new(Some(&format!("Security {}/100", report.security_score)));
    sec.add_css_class(if report.security_score >= 80 {
        "oma-pill-safe"
    } else if report.security_score >= 50 {
        "oma-pill-warn"
    } else {
        "oma-pill-danger"
    });
    hdr.append(&title);
    hdr.append(&sec);
    vbox.append(&hdr);

    let sub = gtk4::Label::new(Some(&format!(
        "{}{}  ·  Theme {}  ·  Disk {} / {} used  ·  {} reclaimable  ·  generated in {} ms",
        report.distro_name,
        report
            .omarchy_version
            .as_deref()
            .map(|v| format!(" (Omarchy {v})"))
            .unwrap_or_default(),
        report.active_theme,
        format_bytes(report.disk_used_bytes),
        format_bytes(report.disk_total_bytes),
        format_bytes(report.total_reclaimable_bytes),
        report.duration_ms
    )));
    sub.set_wrap(true);
    sub.set_xalign(0.0);
    sub.add_css_class("oma-muted");
    vbox.append(&sub);

    let scroll = gtk4::ScrolledWindow::builder()
        .vexpand(true)
        .hexpand(true)
        .build();
    let list_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
    for chk in &report.checks {
        let card = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        card.add_css_class("oma-row-item");
        let top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let t = gtk4::Label::new(Some(&chk.title));
        t.set_halign(gtk4::Align::Start);
        t.set_hexpand(true);
        t.add_css_class("oma-card-title");
        let pill = gtk4::Label::new(Some(chk.status.label()));
        pill.add_css_class(doctor_status_class(chk.status));
        top.append(&t);
        top.append(&pill);
        card.append(&top);
        let s = gtk4::Label::new(Some(&chk.summary));
        s.set_wrap(true);
        s.set_xalign(0.0);
        s.add_css_class("oma-muted");
        card.append(&s);
        if let Some(fix) = &chk.remediation {
            let f = gtk4::Label::new(Some(&format!("Fix: {fix}")));
            f.set_wrap(true);
            f.set_xalign(0.0);
            f.set_selectable(true);
            f.add_css_class("oma-mono");
            card.append(&f);
        }
        list_box.append(&card);
    }
    scroll.set_child(Some(&list_box));
    vbox.append(&scroll);

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    btn_row.set_halign(gtk4::Align::End);
    let export_btn = gtk4::Button::with_label("Export Markdown Report...");
    export_btn.add_css_class("oma-btn-primary");
    {
        let md = report.to_markdown();
        let d_c = dlg.clone();
        let t_c = toast.clone();
        export_btn.connect_clicked(move |_| {
            let fd = gtk4::FileDialog::builder()
                .title("Export Health Report")
                .modal(true)
                .initial_name("omacleaner-health-report.md")
                .build();
            let md_c = md.clone();
            let t_inner = t_c.clone();
            fd.save(Some(&d_c), None::<&gio::Cancellable>, move |res| {
                if let Ok(file) = res {
                    if let Some(path) = file.path() {
                        match std::fs::write(&path, md_c.as_bytes()) {
                            Ok(()) => t_inner.add_toast(adw::Toast::new(&format!(
                                "Exported report to {}",
                                path.display()
                            ))),
                            Err(e) => {
                                t_inner.add_toast(adw::Toast::new(&format!("Export failed: {e}")))
                            }
                        }
                    }
                }
            });
        });
    }
    let close_btn = gtk4::Button::with_label("Close");
    close_btn.add_css_class("oma-btn-deep");
    let d_ref = dlg.clone();
    close_btn.connect_clicked(move |_| d_ref.close());
    btn_row.append(&export_btn);
    btn_row.append(&close_btn);
    vbox.append(&btn_row);

    dlg.set_child(Some(&vbox));
    dlg.present();
}
