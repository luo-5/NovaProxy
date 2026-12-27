//! Data models for NovaProxy
//! Includes ProxyNode, Subscription, Settings, and Routing rules.

mod expectation;
pub mod node;
pub mod routing;
pub mod settings;
pub mod subscription;

pub use expectation::*;
pub use node::*;
pub use routing::*;
pub use settings::*;
pub use subscription::*;

#[cfg(test)]
use crate::core::{
    AppReleaseCheckResult, AppUpdateInstallResult, AppUpdateProgress, CapabilityRule,
    ComponentsHealth, CoreBinaryStatus, CoreCapabilities, CoreLifecycleState, CoreLockEntry,
    CoreSelection, CoreStartRequest, CoreStatusInfo, CoreUpdateCheckResult, CoreUpdateResult,
    SelectionReason,
};
#[cfg(test)]
use crate::generator::rule_simulator::{
    RuleEvaluationStep, RuleSimulationInput, RuleSimulationResult,
};
#[cfg(test)]
use crate::monitor::{
    CoreLogEntry, CoreStartSample, CrashSample, DiagnosticBundleResult, FailoverEvent,
    FrontendErrorSample, HealthAlertEvent, InsightSeverity, LatencyTestMode, LogFileInfo,
    LogStream, NodeExitCheckReport, OptimizationInsight, ProtocolLatencyStats, ServiceCheckStatus,
    ServiceReachabilityItem, TelemetrySummary, ThroughputCheckResult, TrafficSnapshot,
};
#[cfg(test)]
use crate::parser::{
    LocalConfigImportResult, SubscriptionFormat, SubscriptionParseReport, SubscriptionUserInfo,
};
#[cfg(test)]
use crate::storage::{TrafficDailyRecord, TrafficDelta, TrafficStatsSummary};
#[cfg(test)]
use crate::system::{
    HelperServiceInfo, PendingDeepLink, PlatformInfo, ServiceState, SysProxySnapshot, TunSettings,
    UrlSchemeStatus, WintunStatus,
};
#[cfg(test)]
use ts_rs::TS;

/// Generates consolidated TypeScript type definitions for all IPC models using `ts-rs`
#[cfg(test)]
pub fn generate_typescript_bindings() -> String {
    let decls = [
        CoreType::decl(),
        ProtocolType::decl(),
        TransportKind::decl(),
        TransportConfig::decl(),
        RealityConfig::decl(),
        TlsConfig::decl(),
        ShadowsocksConfig::decl(),
        ShadowsocksRConfig::decl(),
        VmessConfig::decl(),
        VlessConfig::decl(),
        TrojanConfig::decl(),
        HysteriaConfig::decl(),
        Hysteria2Config::decl(),
        TuicConfig::decl(),
        WireGuardConfig::decl(),
        AnyTlsConfig::decl(),
        ShadowTlsConfig::decl(),
        NaiveConfig::decl(),
        SnellConfig::decl(),
        MieruConfig::decl(),
        SshConfig::decl(),
        Socks5Config::decl(),
        HttpConfig::decl(),
        AmneziaWgConfig::decl(),
        TrustTunnelConfig::decl(),
        MasqueConfig::decl(),
        TailscaleConfig::decl(),
        TorConfig::decl(),
        SudokuConfig::decl(),
        MultiplexConfig::decl(),
        ProtocolConfig::decl(),
        ProxyNode::decl(),
        Subscription::decl(),
        GroupType::decl(),
        NodeGroup::decl(),
        LatencyRecord::decl(),
        RoutingMode::decl(),
        LogLevel::decl(),
        AndroidProxyAppMode::decl(),
        AndroidInstalledApp::decl(),
        AppSettings::decl(),
        LogStream::decl(),
        CoreLogEntry::decl(),
        LogFileInfo::decl(),
        DiagnosticBundleResult::decl(),
        crate::monitor::telemetry::StartupTiming::decl(),
        CoreStartSample::decl(),
        FailoverEvent::decl(),
        HealthAlertEvent::decl(),
        ProtocolLatencyStats::decl(),
        FrontendErrorSample::decl(),
        CrashSample::decl(),
        InsightSeverity::decl(),
        OptimizationInsight::decl(),
        TelemetrySummary::decl(),
        CoreLifecycleState::decl(),
        crate::core::manager::RulesetPhase::decl(),
        CoreStatusInfo::decl(),
        CoreStartRequest::decl(),
        CapabilityRule::decl(),
        CoreCapabilities::decl(),
        SelectionReason::decl(),
        CoreSelection::decl(),
        CoreLockEntry::decl(),
        CoreBinaryStatus::decl(),
        CoreUpdateCheckResult::decl(),
        CoreUpdateResult::decl(),
        AppReleaseCheckResult::decl(),
        AppUpdateProgress::decl(),
        AppUpdateInstallResult::decl(),
        ComponentsHealth::decl(),
        LatencyTestMode::decl(),
        TrafficSnapshot::decl(),
        TrafficDelta::decl(),
        TrafficDailyRecord::decl(),
        TrafficStatsSummary::decl(),
        ServiceCheckStatus::decl(),
        ServiceReachabilityItem::decl(),
        ThroughputCheckResult::decl(),
        NodeExitCheckReport::decl(),
        ExpectedAction::decl(),
        ExpectationProtocol::decl(),
        RoutingExpectation::decl(),
        ExpectationVerdict::decl(),
        ExpectationReason::decl(),
        RoutingExpectationResult::decl(),
        RuleSimulationInput::decl(),
        RuleEvaluationStep::decl(),
        RuleSimulationResult::decl(),
        SubscriptionFormat::decl(),
        SubscriptionParseReport::decl(),
        SubscriptionRefreshPreview::decl(),
        SubscriptionRefreshTicket::decl(),
        SubscriptionUserInfo::decl(),
        LocalConfigImportResult::decl(),
        RuleType::decl(),
        RuleAction::decl(),
        RuleItem::decl(),
        SceneTargetMode::decl(),
        SceneGroup::decl(),
        SceneSwitchResult::decl(),
        RoutingSettings::decl(),
        DnsStrategy::decl(),
        DnsSettings::decl(),
        PlatformInfo::decl(),
        SysProxySnapshot::decl(),
        ServiceState::decl(),
        HelperServiceInfo::decl(),
        WintunStatus::decl(),
        UrlSchemeStatus::decl(),
        PendingDeepLink::decl(),
        TunSettings::decl(),
    ];

    let mut out = String::from(
        "// AUTO-GENERATED BY ts-rs FROM src-tauri/src/model/mod.rs — DO NOT EDIT MANUALLY\n\n",
    );
    for decl in decls {
        out.push_str("export ");
        out.push_str(decl.trim());
        out.push_str("\n\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_export_typescript_bindings() {
        let content = generate_typescript_bindings();
        assert!(content.contains("export type ProxyNode ="));
        assert!(content.contains("export type Subscription ="));
        assert!(content.contains("export type PendingDeepLink ="));
        assert!(content.contains("export type AppSettings ="));
        assert!(content.contains("export type RoutingMode ="));
        assert!(content.contains("export type CoreLifecycleState ="));
        assert!(content.contains("export type CoreStatusInfo ="));

        let out_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("src")
            .join("types")
            .join("bindings.ts");
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&out_path, content).unwrap();
    }
}
