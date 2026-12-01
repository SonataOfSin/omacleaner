use omacleaner_core::cleaners::pacman::{compare_alpm_versions, parse_arch_pkg_filename};
use omacleaner_core::{
    AppConfig, CategoryId, CleanupEngine, DiskAnalyzer, MaintenanceScheduler,
    RecommendationEngine, ScheduleFrequency, StartupOptimizer, SystemPaths, ThemePalette,
};
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn write_bytes(path: &Path, size: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut f = File::create(path).unwrap();
    let chunk = vec![0xABu8; 4096];
    let mut remaining = size;
    while remaining > 0 {
        let n = remaining.min(chunk.len());
        f.write_all(&chunk[..n]).unwrap();
        remaining -= n;
    }
}

fn backdate_file(path: &Path, hours_ago: u64) {
    // Use `touch -d` for reliable mtime backdating on Linux without extra crates
    let spec = format!("{hours_ago} hours ago");
    let status = Command::new("touch")
        .args(["-d", &spec])
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn test_safety_guard_blocks_personal_system_and_traversal_paths() {
    let tmp = TempDir::new().unwrap();
    let paths = SystemPaths::sandboxed(tmp.path());

    // Create personal & critical OS files
    let doc_file = paths.home.join("Documents/tax_2026.pdf");
    let pic_file = paths.home.join("Pictures/vacation.png");
    let dl_file = paths.home.join("Downloads/archive.tar.zst");
    let proj_file = paths.home.join("Projects/omarchy-plugin/src/lib.rs");
    let browser_login = paths.config_dir.join("chromium/Default/Login Data");
    let ssh_key = paths.home.join(".ssh/id_ed25519");
    let boot_cfg = paths.root.join("boot/limine.conf");
    let snapshot_dir = paths.root.join(".snapshots/1/info.xml");

    for p in [
        &doc_file,
        &pic_file,
        &dl_file,
        &proj_file,
        &browser_login,
        &ssh_key,
        &boot_cfg,
        &snapshot_dir,
    ] {
        write_bytes(p, 2048);
    }

    let engine = CleanupEngine::new(paths.clone());

    for forbidden in [
        &paths.root,
        &paths.home,
        &paths.cache_dir, // root itself cannot be deleted
        &doc_file,
        &pic_file,
        &dl_file,
        &proj_file,
        &browser_login,
        &ssh_key,
        &boot_cfg,
        &snapshot_dir,
    ] {
        assert!(
            engine.safety.validate_delete_target(forbidden).is_err(),
            "Expected SafetyGuard to reject {:?}",
            forbidden
        );
    }

    // Path traversal inside allowed root must also be rejected
    let traversal = paths.cache_dir.join("pip/../../Documents/tax_2026.pdf");
    assert!(engine.safety.validate_delete_target(&traversal).is_err());

    // Flatpak data/config must be rejected while Flatpak cache is permitted
    let fp_data = paths
        .flatpak_user_app_dir
        .join("md.obsidian.Obsidian/data/notes.md");
    let fp_cache = paths
        .flatpak_user_app_dir
        .join("md.obsidian.Obsidian/cache/shader.bin");
    write_bytes(&fp_data, 1024);
    write_bytes(&fp_cache, 1024);
    assert!(engine.safety.validate_delete_target(&fp_data).is_err());
    assert!(engine.safety.validate_delete_target(&fp_cache).is_ok());
}

#[test]
fn test_symlink_escape_never_deletes_personal_files() {
    let tmp = TempDir::new().unwrap();
    let paths = SystemPaths::sandboxed(tmp.path());

    let precious_doc = paths.home.join("Documents/secret_novel.md");
    write_bytes(&precious_doc, 16_384);

    let evil_cache = paths.cache_dir.join("rogue-app");
    fs::create_dir_all(&evil_cache).unwrap();
    let symlink_to_docs = evil_cache.join("docs_shortcut");
    symlink(paths.home.join("Documents"), &symlink_to_docs).unwrap();

    let engine = CleanupEngine::new(paths.clone());
    let cfg = AppConfig::default();
    let mut cats = BTreeSet::new();
    cats.insert(CategoryId::UserAppCache);

    let report = engine.clean_selected(&cats, &cfg, false, false, "Symlink Test", |_| {});
    assert!(report.warnings.is_empty());
    // Symlink is unlinked, NEVER traversed!
    assert!(!symlink_to_docs.exists());
    assert!(
        precious_doc.exists(),
        "Personal file inside symlinked ~/Documents MUST remain untouched!"
    );
    assert_eq!(fs::metadata(&precious_doc).unwrap().len(), 16_384);
}

#[test]
fn test_alpm_version_parsing_and_comparison() {
    assert_eq!(
        parse_arch_pkg_filename("hyprland-0.55.2-1-x86_64.pkg.tar.zst"),
        Some(("hyprland".to_string(), "0.55.2-1".to_string()))
    );
    assert_eq!(
        parse_arch_pkg_filename("linux-cachyos-headers-6.18.4-2-x86_64.pkg.tar.zst"),
        Some((
            "linux-cachyos-headers".to_string(),
            "6.18.4-2".to_string()
        ))
    );
    assert_eq!(compare_alpm_versions("6.12.10-1", "6.12.2-1"), Ordering::Greater);
    assert_eq!(compare_alpm_versions("1:2.0.0-1", "5.9.0-3"), Ordering::Greater);
}

#[test]
fn test_end_to_end_all_10_cleaners_dry_run_locks_and_space_recovery() {
    let tmp = TempDir::new().unwrap();
    let paths = SystemPaths::sandboxed(tmp.path());

    // Simulate Omarchy 4 theme & os-release
    fs::create_dir_all(paths.root.join("etc")).unwrap();
    fs::write(
        paths.root.join("etc/os-release"),
        "PRETTY_NAME=\"Omarchy Linux 4.5 (Quattro)\"\nID=omarchy\nID_LIKE=arch\n",
    )
    .unwrap();
    let theme_dir = paths.state_dir.join("omarchy/current/theme");
    fs::create_dir_all(&theme_dir).unwrap();
    fs::write(
        paths.state_dir.join("omarchy/current/theme.name"),
        "tokyo-night\n",
    )
    .unwrap();
    fs::write(
        theme_dir.join("colors.toml"),
        "background = \"#1a1b26\"\nforeground = \"#c0caf5\"\naccent = \"#7aa2f7\"\ncolor2 = \"#9ece6a\"\n",
    )
    .unwrap();

    let pal = ThemePalette::resolve(&paths, None);
    assert!(pal.is_live_omarchy);
    assert_eq!(pal.accent, "#7aa2f7");

    // Protected personal files that must survive everything
    let personal_photo = paths.home.join("Pictures/family.jpg");
    let personal_dl = paths.home.join("Downloads/omarchy.iso");
    let chromium_cookies = paths.config_dir.join("chromium/Default/Cookies");
    write_bytes(&personal_photo, 32_768);
    write_bytes(&personal_dl, 2 * 1024 * 1024);
    write_bytes(&chromium_cookies, 8_192);

    // 1. Pacman cache: 4 versions of mesa (keep 2 -> prune 2 oldest)
    for ver in ["25.0.1-1", "25.0.2-1", "25.1.0-1", "25.1.2-1"] {
        write_bytes(
            &paths
                .pacman_pkg_cache
                .join(format!("mesa-{ver}-x86_64.pkg.tar.zst")),
            50_000,
        );
    }

    // 2. Orphans mock: includes critical packages (must be shielded!) + 2 safe orphans
    let orphans_mock = paths.root.join("var/lib/pacman/orphans.mock");
    fs::create_dir_all(orphans_mock.parent().unwrap()).unwrap();
    fs::write(
        &orphans_mock,
        "hyprland:99999999\nlinux:99999999\nomarchy-shell:8888888\ncmake-doc:40000\ndoxygen:60000\n",
    )
    .unwrap();

    // 3. AUR cache
    write_bytes(&paths.cache_dir.join("yay/pacsea-bin/pacsea.tar.zst"), 30_000);
    write_bytes(&paths.cache_dir.join("yay/vcs.json"), 512); // preserved metadata

    // 4. User app cache
    write_bytes(&paths.cache_dir.join("mesa_shader_cache/index"), 45_000);
    write_bytes(&paths.cache_dir.join("pip/http-v2/wheel.whl"), 35_000);

    // 5. Browser cache (Chromium + Zen) — first simulate Chromium running in /proc/500/comm!
    write_bytes(&paths.cache_dir.join("chromium/Default/Cache/data_1"), 80_000);
    write_bytes(&paths.cache_dir.join("zen/default/cache2/entries/a1"), 40_000);
    let mock_proc = paths.root.join("proc/500");
    fs::create_dir_all(&mock_proc).unwrap();
    fs::write(mock_proc.join("comm"), "chromium\n").unwrap();

    // 6. Thumbnails
    write_bytes(&paths.thumbnails_dir().join("large/abc123.png"), 25_000);

    // 7. Temp files (1 stale 96h old, 1 fresh, 1 protected hypr socket dir)
    let stale_tmp = paths.tmp_dir.join("stale_compile_artifact.o");
    let fresh_tmp = paths.tmp_dir.join("fresh_buffer.tmp");
    let hypr_tmp = paths.tmp_dir.join("hypr/session_lock");
    write_bytes(&stale_tmp, 28_000);
    backdate_file(&stale_tmp, 96);
    write_bytes(&fresh_tmp, 12_000);
    write_bytes(&hypr_tmp, 4_096);
    backdate_file(&hypr_tmp, 96);

    // 8. Systemd journal (archived @.journal vs active system.journal)
    write_bytes(
        &paths.journal_dir.join("machine1/system@0001.journal"),
        70_000,
    );
    write_bytes(&paths.journal_dir.join("machine1/system.journal"), 20_000);

    // 9. Flatpak cache vs protected Flatpak data
    write_bytes(
        &paths.flatpak_user_app_dir.join("org.gimp.GIMP/cache/tile.swap"),
        32_000,
    );
    let gimp_data = paths
        .flatpak_user_app_dir
        .join("org.gimp.GIMP/data/brushes.gbr");
    write_bytes(&gimp_data, 16_000);

    // 10. Trash
    write_bytes(&paths.trash_dir().join("files/deleted_clip.mkv"), 90_000);
    write_bytes(
        &paths.trash_dir().join("info/deleted_clip.mkv.trashinfo"),
        200,
    );

    let engine = CleanupEngine::new(paths.clone());
    let mut cfg = AppConfig::default();
    cfg.pacman_keep_versions = 2;

    // Scan all
    let scan1 = engine.scan_all(&cfg, |_| {});
    // Verify Chromium was skipped while running, while Zen was counted
    let browser_res = scan1
        .categories
        .iter()
        .find(|c| c.category == CategoryId::BrowserCache)
        .unwrap();
    assert_eq!(browser_res.reclaimable_bytes, 40_000);

    // Verify Orphans shielded hyprland, linux, and omarchy-shell, leaving only cmake-doc + doxygen = 100_000
    let orphan_res = scan1
        .categories
        .iter()
        .find(|c| c.category == CategoryId::OrphanedPackages)
        .unwrap();
    assert_eq!(orphan_res.item_count, 2);
    assert_eq!(orphan_res.reclaimable_bytes, 100_000);

    // Close Chromium & test Pacman db.lck protection
    fs::remove_dir_all(&mock_proc).unwrap();
    write_bytes(&paths.pacman_db_lock, 0);
    let locked_scan = engine.scan_all(&cfg, |_| {});
    let pac_locked = locked_scan
        .categories
        .iter()
        .find(|c| c.category == CategoryId::PacmanCache)
        .unwrap();
    assert!(pac_locked.blocked_reason.is_some());
    fs::remove_file(&paths.pacman_db_lock).unwrap();

    // Dry-run across ALL categories must NOT delete any file
    let all_cats: BTreeSet<CategoryId> = CategoryId::ALL.iter().copied().collect();
    let dry_report = engine.clean_selected(&all_cats, &cfg, true, true, "Dry Run Test", |_| {});
    assert!(dry_report.total_bytes_freed > 400_000);
    assert!(stale_tmp.exists(), "Dry-run must never delete files!");
    assert!(paths.trash_dir().join("files/deleted_clip.mkv").exists());

    // Unconfirmed clean must skip Trash & OrphanedPackages while cleaning low-risk categories
    let unconfirmed_report =
        engine.clean_selected(&all_cats, &cfg, false, false, "Unconfirmed Clean", |_| {});
    assert!(paths.trash_dir().join("files/deleted_clip.mkv").exists());
    assert_eq!(unconfirmed_report.warnings.len(), 2);

    // Verify Pacman kept 2 newest versions (25.1.0-1 and 25.1.2-1) and pruned 2 oldest!
    assert!(!paths
        .pacman_pkg_cache
        .join("mesa-25.0.1-1-x86_64.pkg.tar.zst")
        .exists());
    assert!(!paths
        .pacman_pkg_cache
        .join("mesa-25.0.2-1-x86_64.pkg.tar.zst")
        .exists());
    assert!(paths
        .pacman_pkg_cache
        .join("mesa-25.1.0-1-x86_64.pkg.tar.zst")
        .exists());
    assert!(paths
        .pacman_pkg_cache
        .join("mesa-25.1.2-1-x86_64.pkg.tar.zst")
        .exists());

    // Verify fresh temp & hypr socket survived while stale temp was removed
    assert!(!stale_tmp.exists());
    assert!(fresh_tmp.exists());
    assert!(hypr_tmp.exists());

    // Confirmed clean now empties Trash & Orphans
    let confirmed_report =
        engine.clean_selected(&all_cats, &cfg, false, true, "Confirmed Deep Clean", |_| {});
    assert!(confirmed_report.total_bytes_freed >= 190_000);
    assert!(!paths.trash_dir().join("files/deleted_clip.mkv").exists());

    // Verify ALL personal files, browser cookies, Flatpak data, and AUR vcs.json survived untouched!
    assert!(personal_photo.exists());
    assert!(personal_dl.exists());
    assert!(chromium_cookies.exists());
    assert!(gimp_data.exists());
    assert!(paths.cache_dir.join("yay/vcs.json").exists());

    // Post-clean scan should now report 0 reclaimable bytes!
    let post_scan = engine.scan_all(&cfg, |_| {});
    assert_eq!(post_scan.total_reclaimable_bytes, 0);
}

#[test]
fn test_disk_analyzer_startup_optimizer_recommendations_and_scheduler() {
    let tmp = TempDir::new().unwrap();
    let paths = SystemPaths::sandboxed(tmp.path());

    // Large file in Downloads (must be detected by DiskAnalyzer, NEVER deleted)
    let big_iso = paths.home.join("Downloads/archlinux-x86_64.iso");
    write_bytes(&big_iso, 3 * 1024 * 1024); // 3 MB

    let analyzer = DiskAnalyzer::new(paths.clone());
    let disk_report = analyzer.analyze(2); // 2 MB threshold in sandbox
    assert!(disk_report.largest_files.iter().any(|f| f.name == "archlinux-x86_64.iso"));
    assert!(big_iso.exists());

    // Recommendations test
    write_bytes(
        &paths.thumbnails_dir().join("normal/preview.png"),
        6 * 1024 * 1024,
    );
    let cfg = AppConfig::default();
    let engine = CleanupEngine::new(paths.clone());
    let scan = engine.scan_all(&cfg, |_| {});
    let recs = RecommendationEngine::generate(&scan, Some(&disk_report), &cfg);
    assert!(recs
        .iter()
        .any(|r| r.headline.contains("thumbnail cache")));

    // Omarchy 4 autostart.lua & critical protection test
    let hypr_lua = paths.hypr_config_dir().join("autostart.lua");
    fs::create_dir_all(hypr_lua.parent().unwrap()).unwrap();
    fs::write(
        &hypr_lua,
        "o.launch_on_start(\"waybar\")\no.launch_on_start(\"steam -silent\")\n",
    )
    .unwrap();

    let opt = StartupOptimizer::new(paths.clone());
    let entries = opt.list_startup_entries();
    assert_eq!(entries.len(), 2);
    let waybar = entries.iter().find(|e| e.command.contains("waybar")).unwrap();
    let steam = entries.iter().find(|e| e.command.contains("steam")).unwrap();

    assert!(waybar.is_system_critical);
    assert!(
        opt.set_startup_enabled(waybar, false).is_err(),
        "Critical Waybar autostart must never be disabled!"
    );

    assert!(!steam.is_system_critical);
    opt.set_startup_enabled(steam, false).unwrap();
    let reloaded = opt.list_startup_entries();
    let steam_after = reloaded.iter().find(|e| e.command.contains("steam")).unwrap();
    assert!(!steam_after.enabled);

    // Automatic Maintenance Scheduler test
    let scheduler = MaintenanceScheduler::new(paths.clone());
    let mut sched_cfg = AppConfig::default();
    sched_cfg.auto_maintenance_enabled = true;
    sched_cfg.schedule_frequency = ScheduleFrequency::Daily;
    // Attempt to sneak Trash into auto_clean_categories -> sanitize must strip it!
    sched_cfg.auto_clean_categories.insert(CategoryId::Trash);

    let st = scheduler.apply_schedule(&mut sched_cfg).unwrap();
    assert!(st.enabled);
    assert!(st.timer_unit_path.exists());
    assert!(st.service_unit_path.exists());
    assert!(!sched_cfg.auto_clean_categories.contains(&CategoryId::Trash));

    let auto_rep = scheduler.run_auto_maintenance(false);
    assert!(auto_rep.total_bytes_freed >= 6 * 1024 * 1024);
}
