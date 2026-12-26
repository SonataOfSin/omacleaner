use crate::analyzer::DiskAnalysisReport;
use crate::antivirus::{AvScanReport, ThreatCategory};
use crate::cleaners::{format_bytes, CategoryId, FullScanReport};
use crate::config::AppConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendationSeverity {
    High,
    Medium,
    Tip,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupRecommendation {
    pub severity: RecommendationSeverity,
    pub headline: String,
    pub explanation: String,
    pub potential_savings_bytes: u64,
    pub related_category: Option<CategoryId>,
    pub action_label: String,
}

/// Generates actionable, accurate recommendations derived strictly from live scan and storage telemetry.
pub struct RecommendationEngine;

impl RecommendationEngine {
    pub fn generate(
        scan: &FullScanReport,
        disk: Option<&DiskAnalysisReport>,
        config: &AppConfig,
    ) -> Vec<CleanupRecommendation> {
        Self::generate_with_security(scan, disk, None, config)
    }

    pub fn generate_with_security(
        scan: &FullScanReport,
        disk: Option<&DiskAnalysisReport>,
        av: Option<&AvScanReport>,
        config: &AppConfig,
    ) -> Vec<CleanupRecommendation> {
        let mut recs = Vec::new();

        if let Some(av_report) = av {
            let malware_count = av_report
                .findings
                .iter()
                .filter(|f| !matches!(f.category, ThreatCategory::InsecurePermission))
                .count();
            let hardening_count = av_report
                .findings
                .iter()
                .filter(|f| matches!(f.category, ThreatCategory::InsecurePermission))
                .count();
            if malware_count > 0 {
                recs.push(CleanupRecommendation {
                    severity: RecommendationSeverity::High,
                    headline: format!(
                        "Security Alert: {malware_count} potential threat(s) detected by Antivirus Shield."
                    ),
                    explanation: "Open Antivirus & Security to inspect hashes/heuristics and safely isolate threats into the Quarantine Vault."
                        .to_string(),
                    potential_savings_bytes: av_report.findings.iter().map(|f| f.size_bytes).sum(),
                    related_category: None,
                    action_label: "Open Antivirus".to_string(),
                });
            } else if hardening_count > 0 {
                recs.push(CleanupRecommendation {
                    severity: RecommendationSeverity::Medium,
                    headline: format!(
                        "{hardening_count} file permission hardening issue(s) found (~/.ssh / ~/.gnupg / hooks)."
                    ),
                    explanation: "Open Antivirus & Security to repair exposed key or script permissions with one click."
                        .to_string(),
                    potential_savings_bytes: 0,
                    related_category: None,
                    action_label: "Open Antivirus".to_string(),
                });
            }
        }

        for cat in &scan.categories {
            if !cat.available || cat.reclaimable_bytes == 0 {
                continue;
            }

            let human = format_bytes(cat.reclaimable_bytes);
            match cat.category {
                CategoryId::PacmanCache if cat.reclaimable_bytes >= 50 * 1024 * 1024 => {
                    recs.push(CleanupRecommendation {
                        severity: if cat.reclaimable_bytes >= 1024 * 1024 * 1024 {
                            RecommendationSeverity::High
                        } else {
                            RecommendationSeverity::Medium
                        },
                        headline: format!(
                            "You have {human} of old package cache that could be cleaned."
                        ),
                        explanation: format!(
                            "Retaining the {} most recent version(s) per package preserves safe downgrades while freeing {} from /var/cache/pacman/pkg.",
                            config.pacman_keep_versions,
                            human
                        ),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::PacmanCache),
                        action_label: "Clean Package Cache".to_string(),
                    });
                }
                CategoryId::SystemdJournal if cat.reclaimable_bytes >= 20 * 1024 * 1024 => {
                    let cap_bytes = config.journal_max_size_mb * 1024 * 1024;
                    let headline = if cat.total_inspected_bytes > cap_bytes {
                        format!(
                            "Your system journal is using {} ({human} above your {} MB cap).",
                            format_bytes(cat.total_inspected_bytes),
                            config.journal_max_size_mb
                        )
                    } else {
                        format!(
                            "Your system journal is using {} ({human} in archived rotated logs).",
                            format_bytes(cat.total_inspected_bytes)
                        )
                    };
                    recs.push(CleanupRecommendation {
                        severity: if cat.total_inspected_bytes >= 1024 * 1024 * 1024 {
                            RecommendationSeverity::High
                        } else {
                            RecommendationSeverity::Medium
                        },
                        headline,
                        explanation: "Vacuuming archived systemd journal segments keeps recent boot diagnostics intact while reclaiming log storage."
                            .to_string(),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::SystemdJournal),
                        action_label: "Vacuum Journal".to_string(),
                    });
                }
                CategoryId::Thumbnails if cat.reclaimable_bytes >= 5 * 1024 * 1024 => {
                    recs.push(CleanupRecommendation {
                        severity: RecommendationSeverity::Tip,
                        headline: format!(
                            "Your thumbnail cache contains {human} of unnecessary preview data."
                        ),
                        explanation: "File managers regenerate thumbnails automatically on demand when you browse image or video folders."
                            .to_string(),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::Thumbnails),
                        action_label: "Clear Thumbnails".to_string(),
                    });
                }
                CategoryId::AurCache if cat.reclaimable_bytes >= 25 * 1024 * 1024 => {
                    recs.push(CleanupRecommendation {
                        severity: RecommendationSeverity::Medium,
                        headline: format!(
                            "AUR build caches (yay/paru) are holding {human} of old build artifacts."
                        ),
                        explanation: "Compiled PKGBUILD source trees and tarballs in ~/.cache are safe to remove once packages are installed."
                            .to_string(),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::AurCache),
                        action_label: "Clean AUR Cache".to_string(),
                    });
                }
                CategoryId::BrowserCache if cat.reclaimable_bytes >= 25 * 1024 * 1024 => {
                    recs.push(CleanupRecommendation {
                        severity: RecommendationSeverity::Medium,
                        headline: format!(
                            "Detected web browsers have {human} of cached web & shader assets."
                        ),
                        explanation: "Clearing HTTP & GPU caches frees disk space without touching logins, cookies, bookmarks, or history."
                            .to_string(),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::BrowserCache),
                        action_label: "Clear Browser Cache".to_string(),
                    });
                }
                CategoryId::UserAppCache if cat.reclaimable_bytes >= 25 * 1024 * 1024 => {
                    recs.push(CleanupRecommendation {
                        severity: RecommendationSeverity::Medium,
                        headline: format!(
                            "Application & developer caches in ~/.cache occupy {human}."
                        ),
                        explanation: format!(
                            "{} regenerable cache folders (shaders, package caches, streaming buffers) can be safely cleared.",
                            cat.item_count
                        ),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::UserAppCache),
                        action_label: "Clean App Caches".to_string(),
                    });
                }
                CategoryId::OrphanedPackages if cat.item_count > 0 => {
                    recs.push(CleanupRecommendation {
                        severity: RecommendationSeverity::Tip,
                        headline: format!(
                            "{} orphaned dependency package(s) ({human}) are no longer required.",
                            cat.item_count
                        ),
                        explanation: "Review the package list before confirming removal via pacman -Rns."
                            .to_string(),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::OrphanedPackages),
                        action_label: "Review Orphans".to_string(),
                    });
                }
                CategoryId::Trash if cat.reclaimable_bytes >= 50 * 1024 * 1024 => {
                    recs.push(CleanupRecommendation {
                        severity: RecommendationSeverity::Tip,
                        headline: format!(
                            "Your Trash bin holds {human} across {} deleted item(s).",
                            cat.item_count
                        ),
                        explanation: "Emptying Trash permanently frees space after you verify nothing inside is needed."
                            .to_string(),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::Trash),
                        action_label: "Review Trash".to_string(),
                    });
                }
                CategoryId::FlatpakUnused if cat.reclaimable_bytes >= 20 * 1024 * 1024 => {
                    recs.push(CleanupRecommendation {
                        severity: RecommendationSeverity::Medium,
                        headline: format!(
                            "Flatpak has {human} in unused runtimes and sandboxed app caches."
                        ),
                        explanation: "Old Flatpak runtimes left behind after app upgrades can be safely pruned."
                            .to_string(),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::FlatpakUnused),
                        action_label: "Prune Flatpak".to_string(),
                    });
                }
                CategoryId::TempFiles if cat.reclaimable_bytes >= 10 * 1024 * 1024 => {
                    recs.push(CleanupRecommendation {
                        severity: RecommendationSeverity::Tip,
                        headline: format!(
                            "{human} of stale temporary files (> {}h old) can be removed.",
                            config.temp_file_min_age_hours
                        ),
                        explanation: "Active sockets, locks, and open temporary files are automatically skipped."
                            .to_string(),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::TempFiles),
                        action_label: "Clear Temp Files".to_string(),
                    });
                }
                CategoryId::DeveloperCaches if cat.reclaimable_bytes >= 30 * 1024 * 1024 => {
                    recs.push(CleanupRecommendation {
                        severity: RecommendationSeverity::Medium,
                        headline: format!(
                            "Developer toolchain archives (Cargo / npm / Bun / Gradle) hold {human}."
                        ),
                        explanation: "Downloaded package tarballs in ~/.cargo/registry/cache and ~/.npm/_cacache are safe to prune without affecting installed binaries or auth tokens."
                            .to_string(),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::DeveloperCaches),
                        action_label: "Clean Dev Caches".to_string(),
                    });
                }
                CategoryId::SystemdCoredumps if cat.reclaimable_bytes >= 10 * 1024 * 1024 => {
                    recs.push(CleanupRecommendation {
                        severity: RecommendationSeverity::Medium,
                        headline: format!(
                            "Systemd crash coredumps are consuming {human} in /var/lib/systemd/coredump."
                        ),
                        explanation: "Old compressed process crash dumps can be pruned once debugging is no longer needed."
                            .to_string(),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::SystemdCoredumps),
                        action_label: "Clean Coredumps".to_string(),
                    });
                }
                CategoryId::ContainerCache if cat.reclaimable_bytes >= 50 * 1024 * 1024 => {
                    recs.push(CleanupRecommendation {
                        severity: RecommendationSeverity::Medium,
                        headline: format!(
                            "Container engines hold {human} in dangling layers and BuildKit cache."
                        ),
                        explanation: "Prunes untagged dangling Podman images and Docker build cache without touching containers or volumes."
                            .to_string(),
                        potential_savings_bytes: cat.reclaimable_bytes,
                        related_category: Some(CategoryId::ContainerCache),
                        action_label: "Prune Containers".to_string(),
                    });
                }
                _ => {}
            }
        }

        if let Some(disk_report) = disk {
            if disk_report.used_percent() >= 85.0 {
                recs.push(CleanupRecommendation {
                    severity: RecommendationSeverity::High,
                    headline: format!(
                        "Primary storage is {:.1}% full ({} free of {}).",
                        disk_report.used_percent(),
                        format_bytes(disk_report.available_bytes),
                        format_bytes(disk_report.total_bytes)
                    ),
                    explanation: "Inspect the Disk Analyzer tab to review unusually large files in ~/Downloads or build artifacts."
                        .to_string(),
                    potential_savings_bytes: 0,
                    related_category: None,
                    action_label: "Open Disk Analyzer".to_string(),
                });
            }
            if disk_report.total_stale_build_bytes >= 50 * 1024 * 1024 {
                recs.push(CleanupRecommendation {
                    severity: RecommendationSeverity::Medium,
                    headline: format!(
                        "{} stale project build director{} ({}) found across inactive projects.",
                        disk_report.stale_build_artifacts.len(),
                        if disk_report.stale_build_artifacts.len() == 1 {
                            "y"
                        } else {
                            "ies"
                        },
                        format_bytes(disk_report.total_stale_build_bytes)
                    ),
                    explanation: "Open Disk Analyzer to inspect inactive target/, node_modules/, or build/ trees and reclaim space without touching source code."
                        .to_string(),
                    potential_savings_bytes: disk_report.total_stale_build_bytes,
                    related_category: None,
                    action_label: "Open Disk Analyzer".to_string(),
                });
            }
            if disk_report.total_duplicate_wasted_bytes >= 25 * 1024 * 1024 {
                recs.push(CleanupRecommendation {
                    severity: RecommendationSeverity::Tip,
                    headline: format!(
                        "{} duplicate file group(s) are wasting {} of identical data.",
                        disk_report.duplicate_groups.len(),
                        format_bytes(disk_report.total_duplicate_wasted_bytes)
                    ),
                    explanation: "Verified byte-for-byte via SHA-256. Review copies in Disk Analyzer and move redundant duplicates to Trash safely."
                        .to_string(),
                    potential_savings_bytes: disk_report.total_duplicate_wasted_bytes,
                    related_category: None,
                    action_label: "Open Disk Analyzer".to_string(),
                });
            }
        }

        if !config.auto_maintenance_enabled && scan.quick_clean_bytes >= 50 * 1024 * 1024 {
            recs.push(CleanupRecommendation {
                severity: RecommendationSeverity::Tip,
                headline: "Enable Automatic Maintenance to keep low-risk caches clean on schedule."
                    .to_string(),
                explanation: "Uses a lightweight native systemd --user timer with zero idle background RAM overhead."
                    .to_string(),
                potential_savings_bytes: scan.quick_clean_bytes,
                related_category: None,
                action_label: "Configure Schedule".to_string(),
            });
        }

        recs.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| b.potential_savings_bytes.cmp(&a.potential_savings_bytes))
        });

        recs
    }
}
