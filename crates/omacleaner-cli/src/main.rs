use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use omacleaner_core::{
    format_bytes, AntivirusEngine, AppConfig, AvScanScope, CategoryCleanSummary, CategoryId,
    CleanExecutionReport, CleanupEngine, DiskAnalyzer, EnvironmentInfo, HistoryStore,
    MaintenanceScheduler, RecommendationEngine, RecommendedAction, ScheduleFrequency,
    StartupOptimizer, SystemDoctor, SystemPaths,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "omacleaner-cli",
    version,
    about = "OmaCleaner — Safe System Cleaner, Storage Analyzer, Optimizer, Doctor & 8-Layer EDR Shield for Omarchy Linux"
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
    /// Single-shot combined storage, cache & security summary (powers the Omarchy Quickshell plugin)
    Summary,
    /// Run 8-point Omarchy System Health & Security Doctor diagnostics (with optional Markdown/JSON export)
    #[command(alias = "health")]
    Doctor {
        /// Export diagnostic report to a file (.md for Markdown, .json for JSON)
        #[arg(long)]
        export: Option<PathBuf>,
    },
    /// Scan all 13 cleanup categories and report potential space recovery
    Scan,
    /// Clean selected or preset categories
    Clean {
        /// Run safe Quick Clean preset (low-risk user caches, dev caches, thumbnails, temp files)
        #[arg(long)]
        quick: bool,
        /// Run Deep Clean across all 13 available categories
        #[arg(long)]
        deep: bool,
        /// Explicit comma-separated category IDs (e.g. thumbnails,temp_files,developer_caches)
        #[arg(long)]
        categories: Option<String>,
        /// Simulate deletions without modifying disk
        #[arg(long)]
        dry_run: bool,
        /// Explicitly confirm permanent deletion for confirmation-gated categories (trash, orphaned_packages)
        #[arg(long)]
        confirm_high_risk: bool,
        /// Comma-separated path prefixes or item labels to exclude during this run (or persist with --save-exclusions)
        #[arg(long)]
        exclude: Option<String>,
        /// Persist `--exclude` rules into config.json
        #[arg(long)]
        save_exclusions: bool,
        /// Remove a saved exclusion rule from config.json
        #[arg(long)]
        remove_exclusion: Option<String>,
        /// List currently saved exclusion rules
        #[arg(long)]
        list_exclusions: bool,
    },
    /// Analyze storage capacity, largest directories/files, stale project builds, and SHA-256 duplicate files
    Analyze {
        /// Explicitly clean a verified stale project build directory (e.g. ~/Projects/demo/target)
        #[arg(long)]
        clean_build: Option<PathBuf>,
        /// Simulate `--clean-build` without deleting files
        #[arg(long)]
        dry_run: bool,
        /// Move a verified duplicate file safely into Freedesktop Trash (~/.local/share/Trash)
        #[arg(long)]
        trash_duplicate: Option<PathBuf>,
    },
    /// Generate intelligent cleanup & security recommendations from live system state
    Recommendations,
    /// Run 8-layer Antivirus & EDR Security Shield scans, quarantine vault, custom signatures & integrity baselines
    #[command(alias = "av")]
    Antivirus {
        /// Run Quick Security Scan (Downloads, Desktop, /tmp, Omarchy hooks, /proc, /proc/net, cron, SSH/GPG)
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
        /// Repair detected SSH, GPG, SUID, and hook file permission issues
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
        /// Remove a custom threat signature by SHA-256 hex digest
        #[arg(long)]
        remove_signature: Option<String>,
        /// List all user-added custom SHA-256 signatures
        #[arg(long)]
        list_signatures: bool,
        /// Seal a cryptographic SHA-256 integrity baseline of SSH, shell, and Omarchy hook configs
        #[arg(long)]
        baseline_save: bool,
        /// Verify monitored persistence and SSH configs against the saved cryptographic baseline
        #[arg(long)]
        baseline_verify: bool,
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
        /// Enable or disable Quick Security Shield checks during scheduled maintenance
        #[arg(long)]
        av_scan: Option<bool>,
    },
    /// Execute unattended low-risk scheduled maintenance (invoked by systemd timer)
    Maintain {
        #[arg(long)]
        auto: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Show or clear recent cleanup audit history
    History {
        #[arg(long, default_value_t = 15)]
        limit: usize,
        /// Clear recorded cleanup history entries
        #[arg(long)]
        clear: bool,
    },
    /// Internal structured Polkit batch helper (single authorization prompt for root categories)
    #[command(hide = true)]
    PrivilegedBatch {
        #[arg(long)]
        categories: String,
        #[arg(long, default_value_t = 2)]
        pacman_keep: usize,
        #[arg(long, default_value_t = 500)]
        journal_mb: u64,
        #[arg(long, default_value_t = 3)]
        coredump_days: u64,
        #[arg(long)]
        confirm_high_risk: bool,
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
                    "Detected CLI : pacman={} paccache={} yay={} paru={} flatpak={} docker={} podman={} journalctl={} coredumpctl={} systemctl={} pkexec={} clamscan={} btrfs={}",
                    env.has_pacman,
                    env.has_paccache,
                    env.has_yay,
                    env.has_paru,
                    env.has_flatpak,
                    env.has_docker,
                    env.has_podman,
                    env.has_journalctl,
                    env.has_coredumpctl,
                    env.has_systemctl,
                    env.has_pkexec,
                    env.has_clamscan,
                    env.has_btrfs
                );
                println!("Auto-Clean   : {}", sched.status_detail);
            }
        }
        Commands::Summary => {
            let summary = SystemDoctor::new(paths).quick_summary(&config);
            if cli.json {
                println!("{}", serde_json::to_string(&summary)?);
            } else {
                println!("=== OmaCleaner Quick Summary ===");
                println!("Storage      : {}", summary.disk);
                println!(
                    "Quick Clean  : {}  |  Total Recoverable: {}",
                    format_bytes(summary.scan.quick_clean_bytes),
                    format_bytes(summary.scan.total_reclaimable_bytes)
                );
                println!(
                    "Shield Score : {}/100 ({} finding(s), {} quarantined)",
                    summary.av.report.security_score,
                    summary.av.report.findings.len(),
                    summary.quarantine_count
                );
            }
        }
        Commands::Doctor { export } => {
            let report = SystemDoctor::new(paths).diagnose(&config);
            if let Some(ref out_path) = export {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                let is_json_ext = out_path
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|e| e.eq_ignore_ascii_case("json"))
                    .unwrap_or(false);
                let body = if is_json_ext {
                    serde_json::to_string_pretty(&report)?
                } else {
                    report.to_markdown()
                };
                fs::write(out_path, body)?;
            }

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "=== OmaCleaner System Doctor ({} ms) ===",
                    report.duration_ms
                );
                println!(
                    "Overall Health : {}/100 ({})  |  Security Shield: {}/100",
                    report.health_score, report.health_grade, report.security_score
                );
                println!(
                    "System         : {} ({})",
                    report.distro_name,
                    report.omarchy_version.as_deref().unwrap_or("Linux")
                );
                println!("------------------------------------------------------------");
                for c in &report.checks {
                    println!("  [{:<8}] {}", c.status.label(), c.title);
                    println!("             {}", c.summary);
                    if let Some(ref rem) = c.remediation {
                        println!("             -> {rem}");
                    }
                }
                if let Some(out_path) = export {
                    println!("\nExported diagnostic report to {}", out_path.display());
                }
            }
        }
        Commands::Scan => {
            let engine = CleanupEngine::new(paths);
            let report = engine.scan_all(&config, |_| {});
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("=== Smart Cleanup Scan ({} ms) ===", report.duration_ms);
                for cat in &report.categories {
                    let state = if !cat.available {
                        "N/A"
                    } else if cat.blocked_reason.is_some() {
                        "LOCKED"
                    } else {
                        cat.category.risk_level().label()
                    };
                    println!(
                        "  {:<34} {:>10}  [{:<16}]  {}",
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
            exclude,
            save_exclusions,
            remove_exclusion,
            list_exclusions,
        } => {
            if let Some(rem) = remove_exclusion {
                let removed = config.excluded_items.remove(rem.trim());
                config.save(&paths)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "removed": rem,
                            "existed": removed,
                            "excluded_items": config.excluded_items,
                        }))?
                    );
                } else {
                    println!(
                        "{} exclusion rule '{}'.",
                        if removed { "Removed" } else { "No matching" },
                        rem.trim()
                    );
                }
                return Ok(());
            }

            if let Some(ref ex_csv) = exclude {
                for tok in ex_csv.split(',') {
                    let t = tok.trim();
                    if !t.is_empty() {
                        config.excluded_items.insert(t.to_string());
                    }
                }
                if save_exclusions {
                    config.save(&paths)?;
                }
            }

            if list_exclusions {
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&config.excluded_items)?);
                } else if config.excluded_items.is_empty() {
                    println!("No cleanup exclusion rules configured.");
                } else {
                    println!("=== Configured Cleanup Exclusions ({}) ===", config.excluded_items.len());
                    for r in &config.excluded_items {
                        println!("  * {r}");
                    }
                }
                return Ok(());
            }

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
                        "  {:<34} {:>10}  ({} items) — {}",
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
        Commands::Analyze {
            clean_build,
            dry_run,
            trash_duplicate,
        } => {
            let analyzer = DiskAnalyzer::new(paths);
            if let Some(build_dir) = clean_build {
                let (bytes, items, note) = analyzer.clean_stale_build_artifact(&build_dir, dry_run)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "dry_run": dry_run,
                            "bytes_freed": bytes,
                            "items_cleaned": items,
                            "status": note,
                        }))?
                    );
                } else {
                    println!("{note} — {} ({items} items)", format_bytes(bytes));
                }
                return Ok(());
            }

            if let Some(dup_file) = trash_duplicate {
                let dest = analyzer.move_duplicate_to_trash(&dup_file)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "original_path": dup_file,
                            "trashed_to": dest,
                        }))?
                    );
                } else {
                    println!(
                        "Moved duplicate '{}' safely into Trash ({})",
                        dup_file.display(),
                        dest.display()
                    );
                }
                return Ok(());
            }

            let report = analyzer.analyze_detailed(
                config.large_file_threshold_mb,
                config.stale_build_min_age_days,
                config.duplicate_min_size_mb,
            );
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
                    "\nStale Project Build Directories (>= {}d inactive, {} total):",
                    config.stale_build_min_age_days,
                    format_bytes(report.total_stale_build_bytes)
                );
                if report.stale_build_artifacts.is_empty() {
                    println!("  None detected.");
                } else {
                    for b in &report.stale_build_artifacts {
                        println!(
                            "  {:>10}  [{:<26} • {:>3}d old]  {}",
                            format_bytes(b.bytes),
                            b.ecosystem,
                            b.stale_days,
                            b.artifact_path.display()
                        );
                    }
                }
                println!(
                    "\nExact Duplicate File Groups (SHA-256 verified, {} wasted):",
                    format_bytes(report.total_duplicate_wasted_bytes)
                );
                if report.duplicate_groups.is_empty() {
                    println!("  None above {} MB threshold.", config.duplicate_min_size_mb);
                } else {
                    for g in &report.duplicate_groups {
                        println!(
                            "  {:>10} wasted ({} copies x {}, sha256={}...)",
                            format_bytes(g.wasted_bytes),
                            g.files.len(),
                            format_bytes(g.each_bytes),
                            &g.sha256[..12.min(g.sha256.len())]
                        );
                        for p in &g.files {
                            println!("      - {}", p.display());
                        }
                    }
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
            let disk = DiskAnalyzer::new(paths.clone()).analyze_detailed(
                config.large_file_threshold_mb,
                config.stale_build_min_age_days,
                config.duplicate_min_size_mb,
            );
            let av_report =
                AntivirusEngine::new(paths).scan(AvScanScope::QuickScan, &config, |_| {});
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
            remove_signature,
            list_signatures,
            baseline_save,
            baseline_verify,
        } => {
            let av = AntivirusEngine::new(paths);

            if let Some(spec) = add_signature {
                let Some((hash, name)) = spec.split_once(':') else {
                    bail!("--add-signature expects SHA256:NAME, e.g. --add-signature <64-hex>:Trojan.Example");
                };
                let sig =
                    av.add_custom_signature(hash, name, omacleaner_core::ThreatSeverity::High)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&sig)?);
                } else {
                    println!("Added custom signature '{}' ({})", sig.name, sig.sha256);
                }
                return Ok(());
            }

            if let Some(hash) = remove_signature {
                let removed = av.remove_custom_signature(&hash)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "sha256": hash,
                            "removed": removed,
                        }))?
                    );
                } else if removed {
                    println!("Removed custom signature {hash}");
                } else {
                    println!("No custom signature found matching {hash}");
                }
                return Ok(());
            }

            if list_signatures {
                let sigs = av.list_custom_signatures();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&sigs)?);
                } else if sigs.is_empty() {
                    println!("No custom user signatures configured.");
                } else {
                    println!("=== Custom SHA-256 Signatures ({}) ===", sigs.len());
                    for s in &sigs {
                        println!("  {} | [{}] {}", s.sha256, s.severity.label(), s.name);
                    }
                }
                return Ok(());
            }

            if baseline_save {
                let b = av.save_integrity_baseline()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&b)?);
                } else {
                    let present_count = b.files.iter().filter(|f| f.present).count();
                    println!(
                        "Sealed cryptographic SHA-256 integrity baseline ({} monitored slots, {} active files present).",
                        b.files.len(),
                        present_count
                    );
                }
                return Ok(());
            }

            if baseline_verify {
                let Some(ver) = av.verify_integrity_baseline() else {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "has_baseline": false,
                            }))?
                        );
                    } else {
                        println!("No integrity baseline saved yet. Run `omacleaner-cli av --baseline-save` first.");
                    }
                    return Ok(());
                };
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&ver)?);
                } else if ver.intact {
                    println!(
                        "Integrity Baseline INTACT — all {} monitored SSH, shell & Omarchy hook paths match snapshot from {}.",
                        ver.checked_files,
                        ver.baseline_created_at.format("%Y-%m-%d %H:%M:%S UTC")
                    );
                } else {
                    println!(
                        "Integrity Baseline DRIFT DETECTED ({} change(s) since {}):",
                        ver.drifts.len(),
                        ver.baseline_created_at.format("%Y-%m-%d %H:%M:%S UTC")
                    );
                    for d in &ver.drifts {
                        println!(
                            "  [{:<19}] {} — {}",
                            d.change_kind,
                            d.path.display(),
                            d.detail
                        );
                    }
                }
                return Ok(());
            }

            if update_defs {
                let msg = av.update_definitions()?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({ "status": msg }))?
                    );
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
                    println!(
                        "Restored quarantined item '{id}' to {} (mode 0600)",
                        restored_to.display()
                    );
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
                    println!(
                        "Permanently deleted quarantined item '{id}' ({})",
                        format_bytes(freed)
                    );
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
                            .unwrap_or_else(|| "Active Process / Socket".to_string());
                        println!(
                            "  [{:<8}] {:<34} | {} ({})",
                            f.severity.label(),
                            f.signature_name,
                            loc,
                            format_bytes(f.size_bytes)
                        );
                        println!("           {}", f.description);
                    }
                }
                if !quarantined.is_empty() {
                    println!(
                        "\nQuarantined {} threat(s) into Quarantine Vault.",
                        quarantined.len()
                    );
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
        Commands::Schedule {
            enable,
            frequency,
            av_scan,
        } => {
            let scheduler = MaintenanceScheduler::new(paths);
            let mut mutated = false;
            if let Some(en) = enable {
                config.auto_maintenance_enabled = en;
                mutated = true;
            }
            if let Some(av_en) = av_scan {
                config.av_auto_scan_on_maintenance = av_en;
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
                println!("AV Shield : {}", config.av_auto_scan_on_maintenance);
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
                for w in &report.warnings {
                    println!("  ! {w}");
                }
            }
        }
        Commands::History { limit, clear } => {
            let store = HistoryStore::new(paths);
            if clear {
                store.clear_entries()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "cleared": true }))?);
                } else {
                    println!("Cleared cleanup history.");
                }
                return Ok(());
            }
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
        Commands::PrivilegedBatch {
            categories,
            pacman_keep,
            journal_mb,
            coredump_days,
            confirm_high_risk,
        } => {
            let start = Instant::now();
            config.pacman_keep_versions = pacman_keep.clamp(1, 5);
            config.journal_max_size_mb = journal_mb.clamp(50, 10_240);
            config.coredump_min_age_days = coredump_days.clamp(0, 365);

            let engine = CleanupEngine::new(paths);
            let mut total_bytes_freed = 0u64;
            let mut total_items_cleaned = 0usize;
            let mut summaries = Vec::new();
            let mut warnings = Vec::new();

            for raw_id in categories.split(',') {
                let id = raw_id.trim();
                if id.is_empty() {
                    continue;
                }
                let Some(cat) = CategoryId::from_id(id) else {
                    bail!("Invalid privileged category '{id}'");
                };
                if !cat.requires_root() {
                    bail!("Category '{id}' does not belong in privileged-batch");
                }
                if cat.requires_confirmation() && !confirm_high_risk {
                    warnings.push(format!("Skipped {} (unconfirmed)", cat.title()));
                    continue;
                }
                match engine.execute_single_category(cat, &config, false) {
                    Ok((b, items, note)) => {
                        total_bytes_freed = total_bytes_freed.saturating_add(b);
                        total_items_cleaned += items;
                        summaries.push(CategoryCleanSummary {
                            category: cat,
                            bytes_freed: b,
                            items_cleaned: items,
                            status: note,
                        });
                    }
                    Err(e) => {
                        warnings.push(format!("{}: {e}", cat.title()));
                        summaries.push(CategoryCleanSummary {
                            category: cat,
                            bytes_freed: 0,
                            items_cleaned: 0,
                            status: format!("Failed: {e}"),
                        });
                    }
                }
            }

            let rep = CleanExecutionReport {
                dry_run: false,
                trigger: "Polkit Privileged Batch".to_string(),
                total_bytes_freed,
                total_items_cleaned,
                duration_ms: start.elapsed().as_millis() as u64,
                category_summaries: summaries,
                warnings,
            };
            println!("{}", serde_json::to_string(&rep)?);
        }
    }

    Ok(())
}
