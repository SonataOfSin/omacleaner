use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use omacleaner_core::{
    format_bytes, AntivirusEngine, AppConfig, AvScanScope, CategoryId, CleanupEngine,
    DiskAnalyzer, EnvironmentInfo, HistoryStore, MaintenanceScheduler, RecommendationEngine,
    RecommendedAction, ScheduleFrequency, StartupOptimizer, SystemPaths,
};
use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "omacleaner-cli",
    version,
    about = "OmaCleaner — Safe System Cleaner, Storage Analyzer, Optimizer & Antivirus for Omarchy Linux"
)]
struct Cli {
    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect system environment, detected tools, and active Omarchy theme
    Status,
    /// Scan all cleanup categories and report potential space recovery
    Scan,
    /// Clean selected or preset categories (defaults to dry-run unless --apply is passed or --quick/--deep)
    Clean {
        /// Run safe Quick Clean preset (low-risk user caches, thumbnails, temp files)
        #[arg(long)]
        quick: bool,
        /// Run Deep Clean across all available categories
        #[arg(long)]
        deep: bool,
        /// Explicit comma-separated category IDs (e.g. thumbnails,temp_files,user_app_cache)
        #[arg(long)]
        categories: Option<String>,
        /// Simulate deletions without modifying disk
        #[arg(long)]
        dry_run: bool,
        /// Explicitly confirm permanent deletion for confirmation-gated categories (trash, orphaned_packages)
        #[arg(long)]
        confirm_high_risk: bool,
    },
    /// Analyze storage capacity, largest directories, category slices, and unusually large files
    Analyze,
    /// Generate intelligent cleanup recommendations from live system state
    Recommendations,
    /// Run Antivirus & Security Shield scans, quarantine management, and permission hardening
    #[command(alias = "av")]
    Antivirus {
        /// Run Quick Security Scan (Downloads, Desktop, /tmp, Omarchy hooks, /proc, SSH/GPG perms)
        #[arg(long)]
        quick: bool,
        /// Run Full Home & Temp Security Scan
        #[arg(long)]
        full: bool,
        /// Scan a custom file or directory path
        #[arg(long)]
        path: Option<PathBuf>,
        /// Automatically isolate all file-based threats detected into the Quarantine Vault
        #[arg(long)]
        quarantine_all: bool,
        /// Repair detected SSH, GPG, and hook file permission issues
        #[arg(long)]
        fix_permissions: bool,
        /// List items currently isolated in the Quarantine Vault
        #[arg(long)]
        list_quarantine: bool,
        /// Restore a quarantined file by ID back to its original path (with safe 0600 permissions)
        #[arg(long)]
        restore: Option<String>,
        /// Permanently delete a quarantined item by ID
        #[arg(long)]
        delete_quarantine: Option<String>,
        /// Update ClamAV definitions (freshclam) or verify built-in native signatures
        #[arg(long)]
        update_defs: bool,
        /// Add a custom threat signature as SHA256:NAME (stored in ~/.local/share/omacleaner/signatures.json)
        #[arg(long, value_name = "SHA256:NAME")]
        add_signature: Option<String>,
    },
    /// List startup applications and active background services
    Startup,
    /// Configure or view scheduled automatic maintenance (systemd --user timer)
    Schedule {
        /// Enable or disable automatic scheduled cleaning
        #[arg(long)]
        enable: Option<bool>,
        /// Set schedule cadence: daily, weekly, or monthly
        #[arg(long)]
        frequency: Option<String>,
    },
    /// Execute unattended low-risk scheduled maintenance (invoked by systemd timer)
    Maintain {
        #[arg(long)]
        auto: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Show recent cleanup audit history
    History {
        #[arg(long, default_value_t = 15)]
        limit: usize,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let paths = SystemPaths::detect();
    let mut config = AppConfig::load(&paths);

    match cli.command {
        Commands::Status => {
            let env = EnvironmentInfo::detect(&paths);
            let sched = MaintenanceScheduler::new(paths.clone()).status(&config);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "environment": env,
                        "maintenance": sched,
                        "sandboxed": paths.is_sandboxed,
                    }))?
                );
            } else {
                println!("=== OmaCleaner Environment Status ===");
                println!("Distribution : {}", env.distro_name);
                println!(
                    "Omarchy Mode : {}",
                    env.omarchy_version.as_deref().unwrap_or("Standard Arch/Linux")
                );
                println!(
                    "Active Theme : {}",
                    env.active_theme_name.as_deref().unwrap_or("Tokyo Night (Default)")
                );
                println!(
                    "Detected CLI : pacman={} paccache={} yay={} paru={} flatpak={} journalctl={} systemctl={} pkexec={} clamscan={} freshclam={}",
                    env.has_pacman,
                    env.has_paccache,
                    env.has_yay,
                    env.has_paru,
                    env.has_flatpak,
                    env.has_journalctl,
                    env.has_systemctl,
                    env.has_pkexec,
                    env.has_clamscan,
                    env.has_freshclam
                );
                println!("Auto-Clean   : {}", sched.status_detail);
            }
        }
        Commands::Scan => {
            let engine = CleanupEngine::new(paths);
            let report = engine.scan_all(&config, |_| {});
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "=== Smart Cleanup Scan ({} ms) ===",
                    report.duration_ms
                );
                for cat in &report.categories {
                    let state = if !cat.available {
                        "N/A"
                    } else if cat.blocked_reason.is_some() {
                        "LOCKED"
                    } else {
                        cat.category.risk_level().label()
                    };
                    println!(
                        "  {:<32} {:>10}  [{:<16}]  {}",
                        cat.category.title(),
                        format_bytes(cat.reclaimable_bytes),
                        state,
                        cat.status_note
                    );
                }
                println!("------------------------------------------------------------");
                println!(
                    "Quick Clean Recoverable : {}",
                    format_bytes(report.quick_clean_bytes)
                );
                println!(
                    "Total Deep Recoverable  : {}",
                    format_bytes(report.total_reclaimable_bytes)
                );
            }
        }
        Commands::Clean {
            quick,
            deep,
            categories,
            dry_run,
            confirm_high_risk,
        } => {
            let engine = CleanupEngine::new(paths);
            let mut selected = BTreeSet::new();

            if let Some(cat_csv) = categories {
                for raw_id in cat_csv.split(',') {
                    let id = raw_id.trim();
                    if id.is_empty() {
                        continue;
                    }
                    let Some(cat) = CategoryId::from_id(id) else {
                        bail!(
                            "Unknown category '{}'. Valid IDs: {}",
                            id,
                            CategoryId::ALL
                                .iter()
                                .map(|c| c.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                    };
                    selected.insert(cat);
                }
            } else if deep {
                for &c in CategoryId::ALL {
                    selected.insert(c);
                }
            } else if quick {
                for &c in CategoryId::ALL {
                    if c.is_quick_clean_default() {
                        selected.insert(c);
                    }
                }
            } else {
                selected = config.selected_categories.clone();
            }

            let trigger = if dry_run {
                "CLI Dry Run"
            } else if deep {
                "CLI Deep Clean"
            } else if quick {
                "CLI Quick Clean"
            } else {
                "CLI Custom Clean"
            };

            let report = engine.clean_selected(
                &selected,
                &config,
                dry_run,
                confirm_high_risk,
                trigger,
                |_| {},
            );

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "=== {} Completed ({} ms) ===",
                    trigger, report.duration_ms
                );
                for s in &report.category_summaries {
                    println!(
                        "  {:<32} {:>10}  ({} items) — {}",
                        s.category.title(),
                        format_bytes(s.bytes_freed),
                        s.items_cleaned,
                        s.status
                    );
                }
                if !report.warnings.is_empty() {
                    println!("\nWarnings:");
                    for w in &report.warnings {
                        println!("  ! {w}");
                    }
                }
                println!(
                    "\nTotal Space {}: {} ({} items)",
                    if dry_run { "Would Recover" } else { "Recovered" },
                    format_bytes(report.total_bytes_freed),
                    report.total_items_cleaned
                );
            }
        }
        Commands::Analyze => {
            let analyzer = DiskAnalyzer::new(paths);
            let report = analyzer.analyze(config.large_file_threshold_mb);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "=== Storage Analyzer ({}) ===",
                    report.mount_target.display()
                );
                println!(
                    "Capacity : {} total | {} used ({:.1}%) | {} available",
                    format_bytes(report.total_bytes),
                    format_bytes(report.used_bytes),
                    report.used_percent(),
                    format_bytes(report.available_bytes)
                );
                println!("\nUsage by Category:");
                for slice in &report.categories {
                    println!(
                        "  {:<28} {:>10}  ({:>5.1}%)",
                        slice.name,
                        format_bytes(slice.bytes),
                        slice.share_percent
                    );
                }
                println!("\nLargest Directories:");
                for dir in &report.largest_directories {
                    println!(
                        "  {:>10}  {}",
                        format_bytes(dir.bytes),
                        dir.path.display()
                    );
                }
                println!(
                    "\nUnusually Large Files (>= {} MB):",
                    config.large_file_threshold_mb
                );
                if report.largest_files.is_empty() {
                    println!("  None above threshold.");
                } else {
                    for f in &report.largest_files {
                        println!(
                            "  {:>10}  [{}]  {}",
                            format_bytes(f.bytes),
                            f.category_hint,
                            f.path.display()
                        );
                    }
                }
            }
        }
        Commands::Recommendations => {
            let engine = CleanupEngine::new(paths.clone());
            let scan = engine.scan_all(&config, |_| {});
            let disk = DiskAnalyzer::new(paths.clone()).analyze(config.large_file_threshold_mb);
            let av_report = AntivirusEngine::new(paths).scan(AvScanScope::QuickScan, &config, |_| {});
            let recs = RecommendationEngine::generate_with_security(
                &scan,
                Some(&disk),
                Some(&av_report),
                &config,
            );
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&recs)?);
            } else if recs.is_empty() {
                println!("Your Omarchy system is clean — no urgent recommendations.");
            } else {
                println!("=== Intelligent Cleanup & Security Recommendations ===");
                for r in &recs {
                    println!("* {}", r.headline);
                    println!("  {}", r.explanation);
                }
            }
        }
        Commands::Antivirus {
            quick: _,
            full,
            path,
            quarantine_all,
            fix_permissions,
            list_quarantine,
            restore,
            delete_quarantine,
            update_defs,
            add_signature,
        } => {
            let av = AntivirusEngine::new(paths);

            if let Some(spec) = add_signature {
                let Some((hash, name)) = spec.split_once(':') else {
                    bail!("--add-signature expects SHA256:NAME, e.g. --add-signature <64-hex>:Trojan.Example");
                };
                let sig = av.add_custom_signature(hash, name, omacleaner_core::ThreatSeverity::High)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&sig)?);
                } else {
                    println!("Added custom signature '{}' ({})", sig.name, sig.sha256);
                }
                return Ok(());
            }

            if update_defs {
                let msg = av.update_definitions()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "status": msg }))?);
                } else {
                    println!("{msg}");
                }
                return Ok(());
            }

            if let Some(id) = restore {
                let restored_to = av.restore_quarantined(&id)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "restored_id": id,
                            "path": restored_to,
                        }))?
                    );
                } else {
                    println!("Restored quarantined item '{id}' to {} (mode 0600)", restored_to.display());
                }
                return Ok(());
            }

            if let Some(id) = delete_quarantine {
                let freed = av.delete_quarantined(&id)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "deleted_id": id,
                            "bytes_freed": freed,
                        }))?
                    );
                } else {
                    println!("Permanently deleted quarantined item '{id}' ({})", format_bytes(freed));
                }
                return Ok(());
            }

            if list_quarantine {
                let records = av.list_quarantine();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&records)?);
                } else if records.is_empty() {
                    println!("Quarantine Vault is empty.");
                } else {
                    println!("=== Quarantine Vault ({}) ===", records.len());
                    for r in &records {
                        println!(
                            "  {} | [{:<8}] {:<30} | {:>9} | {}",
                            r.id,
                            r.severity.label(),
                            r.signature_name,
                            format_bytes(r.size_bytes),
                            r.original_path.display()
                        );
                    }
                }
                return Ok(());
            }

            let scope = if let Some(custom_path) = path {
                AvScanScope::CustomPath(custom_path)
            } else if full {
                AvScanScope::FullHomeScan
            } else {
                AvScanScope::QuickScan
            };

            let report = av.scan(scope, &config, |_| {});
            let mut quarantined = Vec::new();
            let mut fixed_perms = Vec::new();

            if quarantine_all {
                for f in &report.findings {
                    if f.can_quarantine {
                        if let Ok(rec) = av.quarantine_finding(f) {
                            quarantined.push(rec);
                        }
                    }
                }
            }

            if fix_permissions {
                for f in &report.findings {
                    if f.can_fix_permission {
                        if let (Some(p), RecommendedAction::FixPermissions { target_mode }) =
                            (&f.path, &f.recommended_action)
                        {
                            if let Ok(msg) = av.fix_permission(p, *target_mode) {
                                fixed_perms.push(msg);
                            }
                        }
                    }
                }
            }

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "report": report,
                        "quarantined": quarantined,
                        "fixed_permissions": fixed_perms,
                    }))?
                );
            } else {
                println!(
                    "=== {} ({} ms) ===",
                    report.scope_label, report.duration_ms
                );
                println!(
                    "Security Score : {}/100  ({})",
                    report.security_score, report.status_headline
                );
                println!(
                    "Telemetry      : {} files ({}) | {} processes | {} network sockets | ClamAV={}",
                    report.files_scanned,
                    format_bytes(report.bytes_scanned),
                    report.processes_scanned,
                    report.network_sockets_scanned,
                    report.clamav_used
                );
                println!("Active Engines : {}", report.active_engines.join(" • "));
                if report.findings.is_empty() {
                    println!("No threats or permission vulnerabilities detected.");
                } else {
                    println!("\nFindings ({}):", report.findings.len());
                    for f in &report.findings {
                        let loc = f
                            .path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "Active Process".to_string());
                        println!(
                            "  [{:<8}] {:<30} | {} ({})",
                            f.severity.label(),
                            f.signature_name,
                            loc,
                            format_bytes(f.size_bytes)
                        );
                        println!("           {}", f.description);
                    }
                }
                if !quarantined.is_empty() {
                    println!("\nQuarantined {} threat(s) into Quarantine Vault.", quarantined.len());
                }
                if !fixed_perms.is_empty() {
                    println!("\nPermission Repairs:");
                    for m in &fixed_perms {
                        println!("  * {m}");
                    }
                }
            }
        }
        Commands::Startup => {
            let opt = StartupOptimizer::new(paths);
            let startup = opt.list_startup_entries();
            let services = opt.list_background_services();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "startup_entries": startup,
                        "background_services": services,
                    }))?
                );
            } else {
                println!("=== Startup Applications ({}) ===", startup.len());
                for s in &startup {
                    println!(
                        "  [{}] {:<26} ({}) -> {}{}",
                        if s.enabled { "ON " } else { "OFF" },
                        s.name,
                        s.source.kind_badge(),
                        s.command,
                        if s.is_system_critical {
                            " [PROTECTED]"
                        } else {
                            ""
                        }
                    );
                }
                println!("\n=== Active Background Services / Daemons (Top 15 by RAM) ===");
                for svc in services.iter().take(15) {
                    println!(
                        "  {:>10}  {:<34} [{}]{}",
                        format_bytes(svc.memory_bytes),
                        svc.unit_name,
                        svc.scope,
                        if svc.is_system_critical {
                            " [CORE PROTECTED]"
                        } else {
                            ""
                        }
                    );
                }
            }
        }
        Commands::Schedule { enable, frequency } => {
            let scheduler = MaintenanceScheduler::new(paths);
            let mut mutated = false;
            if let Some(en) = enable {
                config.auto_maintenance_enabled = en;
                mutated = true;
            }
            if let Some(freq_str) = frequency {
                config.schedule_frequency = match freq_str.to_ascii_lowercase().as_str() {
                    "daily" => ScheduleFrequency::Daily,
                    "weekly" => ScheduleFrequency::Weekly,
                    "monthly" => ScheduleFrequency::Monthly,
                    other => bail!("Invalid frequency '{other}'. Choose daily, weekly, or monthly."),
                };
                mutated = true;
            }
            let st = if mutated {
                scheduler.apply_schedule(&mut config)?
            } else {
                scheduler.status(&config)
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("=== Automatic Maintenance Schedule ===");
                println!("Enabled   : {}", st.enabled);
                println!("Frequency : {}", st.frequency.label());
                println!("Timer     : {}", st.timer_unit_path.display());
                println!("Status    : {}", st.status_detail);
            }
        }
        Commands::Maintain { auto: _, dry_run } => {
            let scheduler = MaintenanceScheduler::new(paths);
            let report = scheduler.run_auto_maintenance(dry_run);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Scheduled Maintenance finished: freed {} across {} item(s).",
                    format_bytes(report.total_bytes_freed),
                    report.total_items_cleaned
                );
            }
        }
        Commands::History { limit } => {
            let store = HistoryStore::new(paths);
            let mut entries = store.load_entries();
            entries.truncate(limit);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else if entries.is_empty() {
                println!("No cleanup history recorded yet.");
            } else {
                println!("=== Recent Cleanup History ===");
                for e in &entries {
                    println!(
                        "  {} | {:<22} | {:>10} | {} items{}",
                        e.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
                        e.trigger,
                        format_bytes(e.total_bytes_freed),
                        e.total_items_cleaned,
                        if e.dry_run { " (dry-run)" } else { "" }
                    );
                }
            }
        }
    }

    Ok(())
}
