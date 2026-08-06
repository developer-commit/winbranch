mod native;
mod project;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fmt, fs,
    path::{Path, PathBuf},
    process::Command,
    str::FromStr,
    time::Duration,
};
use winbranch_domain::sha256_file;

pub use native::NativeVBoxBackend;
pub use project::ProjectVBoxBackend;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// Kept only so archived pre-retirement contract reports remain readable.
    Legacy,
    Native,
}

impl fmt::Display for BackendKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Legacy => "legacy",
            Self::Native => "native",
        })
    }
}

impl FromStr for BackendKind {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "legacy" => bail!(
                "legacy is archival-only after the virtualbox_rs backend retirement; use native"
            ),
            "native" | "raw" => Ok(Self::Native),
            _ => bail!("unknown VirtualBox backend {value:?}; expected native"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeVersion {
    pub raw: u32,
    pub api_raw: u32,
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub api_major: u32,
    pub api_minor: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostEnvironment {
    pub architecture: String,
    pub virtualbox_version: String,
    pub virtualbox_api_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedImage {
    pub index: u32,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IsoDetection {
    pub os_type_id: String,
    pub version: String,
    pub flavor: String,
    pub languages: String,
    pub hints: String,
    pub unattended_supported: bool,
    pub images: Vec<DetectedImage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IsoInspection {
    pub canonical_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub os_type_id: String,
    pub os_version: String,
    pub os_flavor: String,
    pub languages: String,
    pub hints: String,
    pub unattended_supported: bool,
    pub images: Vec<DetectedImage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachineSummary {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgressReport {
    pub completed: bool,
    pub canceled: bool,
    pub result_code: i32,
    pub error_info: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenCapture {
    pub width: u32,
    pub height: u32,
    pub png: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AbiGateReport {
    pub runtime: RuntimeVersion,
    pub machines_before: Vec<MachineSummary>,
    pub test_machine: MachineSummary,
    pub saved_cpu: u32,
    pub saved_memory_mb: u32,
    pub storage_create: ProgressReport,
    pub storage_delete: ProgressReport,
    pub machine_delete: ProgressReport,
    pub machines_after: Vec<MachineSummary>,
    pub client_shutdown: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaseMachineSpec {
    pub name: String,
    pub settings_file: String,
    pub group: String,
    pub os_type_id: String,
    pub cpu_count: u32,
    pub memory_mb: u32,
    pub disk_path: String,
    pub disk_size_bytes: i64,
    pub ownership_key: String,
    pub ownership_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnedMachineDeleteSpec {
    pub machine_id: String,
    pub expected_name: String,
    pub allowed_groups: Vec<String>,
    pub ownership_key: String,
    pub expected_ownership_value: String,
}

/// Credentials remain borrowed and this request intentionally implements
/// neither `Debug` nor serialization, preventing accidental secret logging.
pub struct UnattendedInstallRequest<'a> {
    pub machine_id: &'a str,
    pub iso_path: &'a str,
    pub additions_iso_path: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    pub full_user_name: &'a str,
    pub hostname: &'a str,
    pub locale: &'a str,
    pub language: &'a str,
    pub country: &'a str,
    pub keyboard_layout: &'a str,
    pub time_zone: &'a str,
    pub post_install_command: &'a str,
    pub image_index: u32,
    pub expected_os_type_id: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaseMachineResources {
    pub machine: MachineSummary,
    pub settings_file: String,
    pub medium_id: String,
    pub medium_path: String,
    pub mac_address: String,
    pub disk_create: ProgressReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkedCloneSpec {
    pub source_machine_id: String,
    pub snapshot_id: String,
    pub expected_root_medium_id: String,
    pub expected_ownership_key: String,
    pub expected_ownership_value: String,
    pub target_name: String,
    pub target_settings_file: String,
    pub target_group: String,
    pub target_ownership_key: String,
    pub target_ownership_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkedCloneResult {
    pub machine: MachineSummary,
    pub source_machine_id: String,
    pub snapshot_id: String,
    pub source_mac_address: String,
    pub clone_mac_address: String,
    pub medium_chain_ids: Vec<String>,
    pub differencing_medium_id: String,
    pub parent_medium_id: String,
    pub root_medium_id: String,
    pub progress: ProgressReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SerialPortState {
    pub machine: MachineSummary,
    pub slot: u32,
    pub enabled: bool,
    pub io_address: u32,
    pub irq: u32,
    pub host_mode: i32,
    pub server: bool,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NatRedirectRule {
    pub name: String,
    pub protocol: String,
    pub host_ip: String,
    pub host_port: u16,
    pub guest_ip: String,
    pub guest_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachineStateInfo {
    pub machine: MachineSummary,
    pub state_code: i32,
    pub powered_off: bool,
    pub saved: bool,
    pub aborted: bool,
    pub running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestAdditionsInfo {
    pub machine: MachineSummary,
    pub version: String,
    pub run_level: i32,
    pub system_active: bool,
    pub vbox_service_status: i32,
    pub vbox_service_timestamp_ms: i64,
    pub guest_control_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcpiPowerButtonReport {
    pub machine: MachineSummary,
    pub guest_entered_acpi_mode: bool,
    pub handled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestShutdownReport {
    pub machine: MachineSummary,
    pub power_off_requested: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachineResetReport {
    pub machine: MachineSummary,
    pub reset_requested: bool,
}

/// Guest credentials are borrowed and this request intentionally implements
/// neither `Debug` nor serialization.
pub struct GuestProcessRequest<'a> {
    pub machine_id: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    pub domain: &'a str,
    pub session_name: &'a str,
    pub executable: &'a str,
    pub working_directory: &'a str,
    pub arguments: &'a [&'a str],
    pub environment_changes: &'a [&'a str],
    pub cancel_requested: Option<&'a dyn Fn() -> bool>,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestProcessReport {
    pub pid: u32,
    pub status_code: i32,
    pub terminated_normally: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

/// Guest credentials are borrowed and this request intentionally implements
/// neither `Debug` nor serialization.
pub struct GuestFileCopyRequest<'a> {
    pub machine_id: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    pub domain: &'a str,
    pub session_name: &'a str,
    pub source: &'a str,
    pub destination: &'a str,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotResult {
    pub machine: MachineSummary,
    pub snapshot_name: String,
    pub snapshot_id: String,
    pub snapshot_count: u32,
    pub progress: ProgressReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageMedium {
    pub id: String,
    pub location: String,
    pub format: String,
    pub medium_type: i32,
    pub device_type: i32,
    pub logical_size: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageAttachment {
    pub controller: String,
    pub port: i32,
    pub device: i32,
    pub device_type: i32,
    pub medium_chain: Vec<StorageMedium>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchSnapshotNode {
    pub snapshot_id: String,
    pub name: String,
    pub description: String,
    pub timestamp_ms: i64,
    pub online: bool,
    pub parent_snapshot_id: Option<String>,
    pub child_snapshot_ids: Vec<String>,
    pub attachments: Vec<StorageAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotTreeReport {
    pub machine: MachineSummary,
    pub machine_state: MachineStateInfo,
    pub session_state_code: i32,
    pub current_snapshot_id: Option<String>,
    pub current_state_modified: bool,
    pub nodes: Vec<BranchSnapshotNode>,
    pub working_attachments: Vec<StorageAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TakeBranchSnapshotSpec {
    pub machine_id: String,
    pub name: String,
    pub description_marker: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchSnapshotResult {
    pub snapshot_id: String,
    pub progress: ProgressReport,
    pub before: SnapshotTreeReport,
    pub after: SnapshotTreeReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestoreBranchSnapshotSpec {
    pub machine_id: String,
    pub snapshot_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotRestoreResult {
    pub snapshot_id: String,
    pub progress: ProgressReport,
    pub before: SnapshotTreeReport,
    pub after: SnapshotTreeReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeleteBranchSnapshotSpec {
    pub machine_id: String,
    pub snapshot_id: String,
    pub expected_current_leaf_description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotDeleteResult {
    pub snapshot_id: String,
    pub progress: ProgressReport,
    pub before: SnapshotTreeReport,
    pub after: SnapshotTreeReport,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BranchCloneMode {
    Linked,
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloneBranchSnapshotSpec {
    pub source_machine_id: String,
    pub snapshot_id: String,
    pub expected_source_ownership_key: String,
    pub expected_source_ownership_value: String,
    pub target_name: String,
    pub target_settings_file: String,
    pub target_group: String,
    pub target_ownership_key: String,
    pub target_ownership_value: String,
    pub mode: BranchCloneMode,
    pub max_chain_depth: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchCloneResult {
    pub machine: MachineSummary,
    pub source_machine_id: String,
    pub source_snapshot_id: String,
    pub mode: BranchCloneMode,
    pub source_mac_address: String,
    pub target_mac_address: String,
    pub source_attachments: Vec<StorageAttachment>,
    pub target_attachments: Vec<StorageAttachment>,
    pub progress: ProgressReport,
    pub source_before: SnapshotTreeReport,
    pub source_after: SnapshotTreeReport,
    pub target_after: SnapshotTreeReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaseFinalizeReport {
    pub machine: MachineSummary,
    pub dvd_drives_unmounted: u32,
    pub hdd_first_boot: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessMetrics {
    pub handle_count: u64,
    pub working_set_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IsoDetectionSmokeReport {
    pub iterations: u32,
    pub inspection: IsoInspection,
    pub before: ProcessMetrics,
    pub after: ProcessMetrics,
    pub handle_growth: i64,
    pub working_set_growth_bytes: i64,
    pub obvious_growth: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendContractReport {
    pub implementation: BackendKind,
    pub environment: HostEnvironment,
    pub machines: Vec<MachineSummary>,
    pub iso_smoke: Option<IsoDetectionSmokeReport>,
    pub abi_gate: AbiGateReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContractComparisonReport {
    pub legacy_implementation: BackendKind,
    pub native_implementation: BackendKind,
    pub environment_matches: bool,
    pub machine_inventory_matches: bool,
    pub iso_metadata_matches: bool,
    pub abi_semantics_match: bool,
    pub equivalent: bool,
}

/// Stable project-owned VirtualBox contract. No external crate or COM type is
/// allowed in this interface.
pub trait VBoxBackend {
    fn implementation(&self) -> BackendKind;
    fn runtime_version(&self) -> RuntimeVersion;
    fn detect_iso(&self, path: &Path) -> Result<IsoDetection>;
    fn list_machines(&self) -> Result<Vec<MachineSummary>>;
    fn create_base_machine(&self, spec: &BaseMachineSpec) -> Result<BaseMachineResources>;
    fn configure_unattended(&self, spec: UnattendedInstallRequest<'_>) -> Result<IsoDetection>;
    fn start_machine(&self, machine_id: &str) -> Result<ProgressReport>;
    fn machine_state(&self, machine_id: &str) -> Result<MachineStateInfo>;
    fn capture_primary_screen_png(&self, machine_id: &str) -> Result<ScreenCapture>;
    fn guest_additions_info(&self, machine_id: &str) -> Result<GuestAdditionsInfo>;
    fn request_acpi_shutdown(&self, machine_id: &str) -> Result<AcpiPowerButtonReport>;
    fn request_guest_shutdown(&self, machine_id: &str) -> Result<GuestShutdownReport>;
    fn force_reset_machine(&self, machine_id: &str) -> Result<MachineResetReport>;
    fn guest_process(&self, request: GuestProcessRequest<'_>) -> Result<GuestProcessReport>;
    fn guest_copy_to(&self, request: GuestFileCopyRequest<'_>) -> Result<ProgressReport>;
    fn guest_copy_from(&self, request: GuestFileCopyRequest<'_>) -> Result<ProgressReport>;
    fn take_offline_snapshot(&self, machine_id: &str, name: &str) -> Result<SnapshotResult>;
    fn branch_snapshot_tree(&self, machine_id: &str) -> Result<SnapshotTreeReport>;
    fn take_branch_snapshot(&self, spec: &TakeBranchSnapshotSpec) -> Result<BranchSnapshotResult>;
    fn restore_branch_snapshot(
        &self,
        spec: &RestoreBranchSnapshotSpec,
    ) -> Result<SnapshotRestoreResult>;
    fn delete_branch_snapshot(
        &self,
        spec: &DeleteBranchSnapshotSpec,
    ) -> Result<SnapshotDeleteResult>;
    fn clone_branch_from_snapshot(
        &self,
        spec: &CloneBranchSnapshotSpec,
    ) -> Result<BranchCloneResult>;
    fn create_linked_clone(&self, spec: &LinkedCloneSpec) -> Result<LinkedCloneResult>;
    fn serial_port_state(&self, machine_id: &str) -> Result<SerialPortState>;
    fn configure_serial_pipe(
        &self,
        machine_id: &str,
        enabled: bool,
        path: &str,
    ) -> Result<SerialPortState>;
    fn nat_redirects(&self, machine_id: &str) -> Result<Vec<NatRedirectRule>>;
    fn configure_nat_redirect(
        &self,
        machine_id: &str,
        rule: &NatRedirectRule,
        enabled: bool,
    ) -> Result<Vec<NatRedirectRule>>;
    fn finalize_base_machine(&self, machine_id: &str) -> Result<BaseFinalizeReport>;
    fn cleanup_abi_gate_machine(&self, machine_id: &str) -> Result<ProgressReport>;
    fn delete_owned_machine(&self, spec: &OwnedMachineDeleteSpec) -> Result<ProgressReport>;
    fn force_power_off_owned_machine(
        &self,
        spec: &OwnedMachineDeleteSpec,
    ) -> Result<ProgressReport>;
    fn run_abi_gate(self: Box<Self>, directory: &Path) -> Result<AbiGateReport>;

    fn host_environment(&self) -> HostEnvironment {
        let version = self.runtime_version();
        HostEnvironment {
            architecture: std::env::consts::ARCH.to_owned(),
            virtualbox_version: format!("{}.{}.{}", version.major, version.minor, version.patch),
            virtualbox_api_version: version.api_raw,
        }
    }

    fn inspect_iso(&self, path: &Path) -> Result<IsoInspection> {
        let canonical_path = fs::canonicalize(path)
            .with_context(|| format!("failed to canonicalize ISO {}", path.display()))?;
        let metadata = fs::metadata(&canonical_path)
            .with_context(|| format!("failed to stat ISO {}", canonical_path.display()))?;
        if !metadata.is_file() {
            bail!(
                "ISO path is not a regular file: {}",
                canonical_path.display()
            );
        }
        let sha256 = sha256_file(&canonical_path)
            .with_context(|| format!("failed to hash ISO {}", canonical_path.display()))?;
        let detected = self.detect_iso(&canonical_path).with_context(|| {
            format!(
                "VirtualBox could not inspect ISO {}",
                canonical_path.display()
            )
        })?;
        Ok(IsoInspection {
            canonical_path,
            size_bytes: metadata.len(),
            sha256,
            os_type_id: detected.os_type_id,
            os_version: detected.version,
            os_flavor: detected.flavor,
            languages: detected.languages,
            hints: detected.hints,
            unattended_supported: detected.unattended_supported,
            images: detected.images,
        })
    }

    fn inspect_iso_smoke(&self, path: &Path, iterations: u32) -> Result<IsoDetectionSmokeReport> {
        if iterations == 0 {
            bail!("ISO detection smoke test requires at least one iteration");
        }
        let inspection = self.inspect_iso(path)?;
        let expected = self.detect_iso(&inspection.canonical_path)?;
        let before = current_process_metrics()?;
        for iteration in 0..iterations {
            let actual = self
                .detect_iso(&inspection.canonical_path)
                .with_context(|| format!("ISO detection iteration {iteration} failed"))?;
            if actual != expected {
                bail!("ISO detection iteration {iteration} returned inconsistent metadata");
            }
        }
        let after = current_process_metrics()?;
        let handle_growth = signed_delta(after.handle_count, before.handle_count);
        let working_set_growth_bytes =
            signed_delta(after.working_set_bytes, before.working_set_bytes);
        let obvious_growth = handle_growth > 16 || working_set_growth_bytes > 64 * 1024 * 1024;
        Ok(IsoDetectionSmokeReport {
            iterations,
            inspection,
            before,
            after,
            handle_growth,
            working_set_growth_bytes,
            obvious_growth,
        })
    }
}

pub fn connect_backend(kind: BackendKind) -> Result<Box<dyn VBoxBackend>> {
    match kind {
        BackendKind::Legacy => bail!(
            "the legacy virtualbox_rs backend has been retired after native live contract validation; use native"
        ),
        BackendKind::Native => Ok(Box::new(NativeVBoxBackend::connect()?)),
    }
}

/// Native is the default only after its ISO/list/ABI methods passed the exact
/// same live contract as the transitional adapter on VirtualBox 7.2.6.
pub fn connect_default_backend() -> Result<Box<dyn winbranch_hypervisor::HypervisorBackend>> {
    let kind = std::env::var("WINBRANCH_VBOX_BACKEND")
        .ok()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(BackendKind::Native);
    match kind {
        BackendKind::Legacy => bail!("legacy is archival-only; use the native VirtualBox adapter"),
        BackendKind::Native => Ok(Box::new(ProjectVBoxBackend::connect()?)),
    }
}

pub fn run_backend_contract(
    kind: BackendKind,
    iso_path: Option<&Path>,
    gate_directory: &Path,
    smoke_iterations: u32,
) -> Result<BackendContractReport> {
    let backend = connect_backend(kind)?;
    let environment = backend.host_environment();
    let machines = backend.list_machines()?;
    let iso_smoke = iso_path
        .map(|path| backend.inspect_iso_smoke(path, smoke_iterations))
        .transpose()?;
    drop(backend);

    let abi_gate = connect_backend(kind)?.run_abi_gate(gate_directory)?;
    let report = BackendContractReport {
        implementation: kind,
        environment,
        machines,
        iso_smoke,
        abi_gate,
    };
    validate_backend_contract(&report)?;
    Ok(report)
}

pub fn validate_backend_contract(report: &BackendContractReport) -> Result<()> {
    let runtime = &report.abi_gate.runtime;
    if runtime.major != 7 || runtime.minor != 2 || runtime.api_major != 7 || runtime.api_minor != 2
    {
        bail!("backend contract requires VirtualBox runtime and API 7.2");
    }
    if report.environment.architecture != "x86_64" {
        bail!("backend contract requires an x86_64 host");
    }
    if !report.abi_gate.client_shutdown {
        bail!("backend contract did not shut the VirtualBox client down cleanly");
    }
    for (name, progress) in [
        ("storage_create", &report.abi_gate.storage_create),
        ("storage_delete", &report.abi_gate.storage_delete),
        ("machine_delete", &report.abi_gate.machine_delete),
    ] {
        if !progress.completed || progress.canceled || progress.result_code < 0 {
            bail!("backend contract progress {name} was not successful: {progress:?}");
        }
    }
    if report
        .abi_gate
        .machines_after
        .iter()
        .any(|machine| machine.id == report.abi_gate.test_machine.id)
    {
        bail!("ABI gate test machine remained registered after cleanup");
    }
    if let Some(smoke) = &report.iso_smoke {
        if smoke.obvious_growth {
            bail!("repeated ISO detection showed obvious handle or memory growth");
        }
        if smoke.inspection.os_type_id.is_empty() || smoke.inspection.images.is_empty() {
            bail!("ISO detection did not return the required OS/image metadata");
        }
    }
    Ok(())
}

pub fn compare_backend_contracts(
    legacy: &BackendContractReport,
    native: &BackendContractReport,
) -> Result<ContractComparisonReport> {
    validate_backend_contract(legacy)?;
    validate_backend_contract(native)?;
    if legacy.implementation != BackendKind::Legacy || native.implementation != BackendKind::Native
    {
        bail!("contract comparison requires legacy then native reports");
    }
    let environment_matches = legacy.environment == native.environment;
    let machine_inventory_matches = legacy.machines == native.machines;
    let iso_metadata_matches = match (&legacy.iso_smoke, &native.iso_smoke) {
        (Some(left), Some(right)) => {
            left.iterations == right.iterations && left.inspection == right.inspection
        }
        (None, None) => true,
        _ => false,
    };
    let left_gate = &legacy.abi_gate;
    let right_gate = &native.abi_gate;
    let progress_semantics = |progress: &ProgressReport| {
        (
            progress.completed,
            progress.canceled,
            progress.result_code,
            progress.error_info.is_some(),
        )
    };
    let abi_semantics_match = left_gate.runtime == right_gate.runtime
        && left_gate.machines_before == right_gate.machines_before
        && left_gate.saved_cpu == right_gate.saved_cpu
        && left_gate.saved_memory_mb == right_gate.saved_memory_mb
        && progress_semantics(&left_gate.storage_create)
            == progress_semantics(&right_gate.storage_create)
        && progress_semantics(&left_gate.storage_delete)
            == progress_semantics(&right_gate.storage_delete)
        && progress_semantics(&left_gate.machine_delete)
            == progress_semantics(&right_gate.machine_delete)
        && left_gate.machines_after == right_gate.machines_after
        && left_gate.client_shutdown == right_gate.client_shutdown;
    let equivalent = environment_matches
        && machine_inventory_matches
        && iso_metadata_matches
        && abi_semantics_match;
    if !equivalent {
        bail!("legacy and native VirtualBox contract reports are not semantically equivalent");
    }
    Ok(ContractComparisonReport {
        legacy_implementation: legacy.implementation,
        native_implementation: native.implementation,
        environment_matches,
        machine_inventory_matches,
        iso_metadata_matches,
        abi_semantics_match,
        equivalent,
    })
}

fn signed_delta(after: u64, before: u64) -> i64 {
    i64::try_from(after).unwrap_or(i64::MAX) - i64::try_from(before).unwrap_or(i64::MAX)
}

fn current_process_metrics() -> Result<ProcessMetrics> {
    let pid = std::process::id();
    let script = format!(
        "$p=Get-Process -Id {pid}; [Console]::Out.Write(('{{0}},{{1}}' -f $p.HandleCount,$p.WorkingSet64))"
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .context("failed to query process metrics with PowerShell")?;
    if !output.status.success() {
        bail!(
            "process metrics query failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let text = String::from_utf8(output.stdout)?.trim().to_owned();
    let (handles, working_set) = text
        .split_once(',')
        .with_context(|| format!("unexpected process metrics output: {text:?}"))?;
    Ok(ProcessMetrics {
        handle_count: handles.trim().parse()?,
        working_set_bytes: working_set.trim().parse()?,
    })
}

pub fn discover_isos(workspace: &Path) -> Result<Vec<PathBuf>> {
    let mut results = Vec::new();
    visit(workspace, workspace, &mut results)?;
    results.sort();
    Ok(results)
}

fn visit(root: &Path, directory: &Path, results: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(directory)
        .with_context(|| format!("failed to read directory {}", directory.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            let relative = path.strip_prefix(root).unwrap_or(&path);
            let first = relative.components().next().map(|part| part.as_os_str());
            if first.is_some_and(|part| {
                matches!(
                    part.to_string_lossy().as_ref(),
                    "target" | ".git" | "vendor" | "state" | "artifacts"
                )
            }) {
                continue;
            }
            visit(root, &path, results)?;
        } else if file_type.is_file()
            && path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("iso"))
        {
            results.push(fs::canonicalize(&path)?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_is_case_insensitive_and_skips_build_outputs() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("a.ISO"), b"iso").unwrap();
        fs::create_dir(temp.path().join("target")).unwrap();
        fs::write(temp.path().join("target").join("ignored.iso"), b"iso").unwrap();
        let files = discover_isos(temp.path()).unwrap();
        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("a.ISO"));
    }

    #[test]
    fn backend_kind_accepts_raw_as_native_alias() {
        assert_eq!("raw".parse::<BackendKind>().unwrap(), BackendKind::Native);
    }

    #[test]
    fn legacy_backend_cannot_be_selected_for_execution() {
        assert!("legacy".parse::<BackendKind>().is_err());
        assert!(connect_backend(BackendKind::Legacy).is_err());
    }
}
