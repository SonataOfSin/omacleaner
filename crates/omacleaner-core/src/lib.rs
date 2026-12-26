pub mod analyzer;
pub mod antivirus;
pub mod cleaners;
pub mod config;
pub mod doctor;
pub mod env_detect;
pub mod history;
pub mod paths;
pub mod privilege;
pub mod recommendations;
pub mod safety;
pub mod scheduler;
pub mod startup;
pub mod theme;

pub use analyzer::{
    DirectoryUsageEntry, DiskAnalysisReport, DiskAnalyzer, DuplicateFileGroup, LargeFileEntry,
    StaleBuildArtifact, StorageCategorySlice,
};
pub use antivirus::{
    compute_file_sha256, compute_sha256_hex, compute_shannon_entropy, AntivirusEngine,
    AvScanProgress, AvScanReport, AvScanScope, BaselineDriftItem, BaselineFileRecord,
    BaselineVerificationReport, CustomSignature, IntegrityBaseline, QuarantineRecord,
    RecommendedAction, ThreatCategory, ThreatFinding, ThreatSeverity, ACTIVE_ENGINE_NAMES,
};
pub use cleaners::{
    format_bytes, CategoryId, CategoryScanResult, CleanExecutionReport, CleanProgress,
    CleanupEngine, FullScanReport, RiskLevel, ScanItem, ScanProgress,
};
pub use config::{AppConfig, ScheduleFrequency};
pub use doctor::{
    AvSummaryEnvelope, DoctorCheckItem, DoctorCheckStatus, QuickSummaryPayload, SystemDoctor,
    SystemHealthReport,
};
pub use env_detect::EnvironmentInfo;
pub use history::{CategoryCleanSummary, CleanupHistoryEntry, HistoryStore};
pub use paths::SystemPaths;
pub use recommendations::{CleanupRecommendation, RecommendationEngine, RecommendationSeverity};
pub use safety::{SafetyError, SafetyGuard};
pub use scheduler::{MaintenanceScheduler, MaintenanceStatus};
pub use startup::{BackgroundServiceInfo, StartupEntry, StartupOptimizer, StartupSource};
pub use theme::ThemePalette;
