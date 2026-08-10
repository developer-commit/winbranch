//! Hypervisor-neutral contract owned by WinBranch.
//!
//! Product orchestration depends only on this crate. Hypervisor SDK objects,
//! raw handles, FFI types, and vendor-specific lifecycle rules belong in an
//! adapter crate and must never cross this boundary.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use thiserror::Error;
use winbranch_domain::sha256_file;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HypervisorErrorKind {
    Busy,
    SessionClosed,
    InvalidState,
    GuestTransportNotReady,
    ResourceExhausted,
    NotFound,
    Unsupported,
    Permanent,
}

impl HypervisorErrorKind {
    pub fn is_transient(self) -> bool {
        matches!(
            self,
            Self::Busy | Self::SessionClosed | Self::InvalidState | Self::GuestTransportNotReady
        )
    }
}

#[derive(Debug, Error)]
#[error(
    "hypervisor operation {operation} failed ({kind:?}, provider={provider}, code={provider_code}): {detail}"
)]
pub struct HypervisorError {
    pub kind: HypervisorErrorKind,
    pub operation: String,
    pub provider: String,
    pub provider_code: String,
    pub detail: String,
}

impl HypervisorError {
    pub fn new(
        kind: HypervisorErrorKind,
        operation: impl Into<String>,
        provider: impl Into<String>,
        provider_code: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            operation: operation.into(),
            provider: provider.into(),
            provider_code: provider_code.into(),
            detail: detail.into(),
        }
    }
}

pub fn hypervisor_error_kind(error: &anyhow::Error) -> Option<HypervisorErrorKind> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<HypervisorError>())
        .map(|error| error.kind)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostEnvironment {
    pub architecture: String,
    pub hypervisor_kind: String,
    pub hypervisor_version: String,
    pub hypervisor_api_version: u32,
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
    #[serde(skip)]
    pub host_pipe: bool,
    pub server: bool,
    pub path: String,
}

impl SerialPortState {
    pub fn uses_host_pipe(&self) -> bool {
        // Raw value fallback is a compatibility reader for reports written
        // before the semantic field existed. New live values are mapped by
        // the provider adapter.
        self.host_pipe || self.host_mode == 1
    }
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
pub struct GuestToolsInfo {
    pub machine: MachineSummary,
    pub version: String,
    pub run_level: i32,
    pub system_active: bool,
    pub guest_service_status: i32,
    pub guest_service_timestamp_ms: i64,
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
pub struct GuestFileCopyToRequest<'a> {
    pub machine_id: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    pub domain: &'a str,
    pub session_name: &'a str,
    pub source: &'a Path,
    pub destination: &'a str,
    pub timeout: Duration,
}

/// Guest credentials are borrowed and host/guest paths remain distinct.
pub struct GuestFileCopyFromRequest<'a> {
    pub machine_id: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    pub domain: &'a str,
    pub session_name: &'a str,
    pub source: &'a str,
    pub destination: &'a Path,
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
    #[serde(skip)]
    pub hard_disk: bool,
    /// Ordered from the attached leaf to its root medium.
    pub medium_chain: Vec<StorageMedium>,
}

impl StorageAttachment {
    pub fn is_hard_disk(&self) -> bool {
        // Raw value fallback preserves immutable legacy evidence. New live
        // values are classified at the provider adapter boundary.
        self.hard_disk || self.device_type == 3
    }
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
    #[serde(skip)]
    pub session_unlocked: bool,
    pub current_snapshot_id: Option<String>,
    pub current_state_modified: bool,
    pub nodes: Vec<BranchSnapshotNode>,
    pub working_attachments: Vec<StorageAttachment>,
}

impl SnapshotTreeReport {
    pub fn session_is_unlocked(&self) -> bool {
        // Raw value fallback is limited to compatibility reads of durable
        // reports that predate the semantic adapter field.
        self.session_unlocked || self.session_state_code == 1
    }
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

/// Vendor-neutral product contract. Implementations may use COM, C APIs, or
/// another SDK internally, but only owned WinBranch DTOs cross this boundary.
pub trait HypervisorBackend {
    fn host_environment(&self) -> HostEnvironment;
    fn machine_settings_path(&self, _directory: &Path, _machine_name: &str) -> Result<String> {
        bail!("MACHINE_SETTINGS_PATH_UNSUPPORTED: backend does not define a settings-file path")
    }
    fn guest_tools_media(&self) -> Result<Option<PathBuf>> {
        Ok(None)
    }
    fn machine_log_excerpt(&self, _machine_directory: &Path) -> Result<Option<String>> {
        Ok(None)
    }
    fn detect_iso(&self, path: &Path) -> Result<IsoDetection>;
    fn list_machines(&self) -> Result<Vec<MachineSummary>>;
    fn create_base_machine(&self, spec: &BaseMachineSpec) -> Result<BaseMachineResources>;
    fn configure_unattended(&self, spec: UnattendedInstallRequest<'_>) -> Result<IsoDetection>;
    fn start_machine(&self, machine_id: &str) -> Result<ProgressReport>;
    fn machine_state(&self, machine_id: &str) -> Result<MachineStateInfo>;
    fn capture_primary_screen_png(&self, machine_id: &str) -> Result<ScreenCapture>;
    fn guest_tools_info(&self, machine_id: &str) -> Result<GuestToolsInfo>;
    fn request_acpi_shutdown(&self, machine_id: &str) -> Result<AcpiPowerButtonReport>;
    fn request_guest_shutdown(&self, machine_id: &str) -> Result<GuestShutdownReport>;
    fn force_reset_machine(&self, machine_id: &str) -> Result<MachineResetReport>;
    fn guest_process(&self, request: GuestProcessRequest<'_>) -> Result<GuestProcessReport>;
    fn guest_copy_to(&self, request: GuestFileCopyToRequest<'_>) -> Result<ProgressReport>;
    fn guest_copy_from(&self, request: GuestFileCopyFromRequest<'_>) -> Result<ProgressReport>;
    fn take_offline_snapshot(&self, machine_id: &str, name: &str) -> Result<SnapshotResult>;
    fn branch_snapshot_tree(&self, _machine_id: &str) -> Result<SnapshotTreeReport> {
        bail!("BRANCH_SNAPSHOT_UNSUPPORTED: backend does not implement snapshot tree reads")
    }
    fn take_branch_snapshot(&self, _spec: &TakeBranchSnapshotSpec) -> Result<BranchSnapshotResult> {
        bail!("BRANCH_SNAPSHOT_UNSUPPORTED: backend does not implement branch snapshot creation")
    }
    fn restore_branch_snapshot(
        &self,
        _spec: &RestoreBranchSnapshotSpec,
    ) -> Result<SnapshotRestoreResult> {
        bail!("BRANCH_SNAPSHOT_UNSUPPORTED: backend does not implement branch snapshot restore")
    }
    fn delete_branch_snapshot(
        &self,
        _spec: &DeleteBranchSnapshotSpec,
    ) -> Result<SnapshotDeleteResult> {
        bail!("BRANCH_SNAPSHOT_UNSUPPORTED: backend does not implement branch snapshot deletion")
    }
    /// Executes an already validated clone request. Clone planning, disk
    /// headroom, target VM/path absence, source fingerprint and chain-budget
    /// hashing are deliberately orchestrator responsibilities; backends must
    /// revalidate ownership and the supplied maximum depth immediately before
    /// the vendor side effect.
    fn clone_branch_from_snapshot(
        &self,
        _spec: &CloneBranchSnapshotSpec,
    ) -> Result<BranchCloneResult> {
        bail!("BRANCH_SNAPSHOT_UNSUPPORTED: backend does not implement branch snapshot clone")
    }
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
    fn delete_owned_machine(&self, spec: &OwnedMachineDeleteSpec) -> Result<ProgressReport>;
    fn force_power_off_owned_machine(
        &self,
        spec: &OwnedMachineDeleteSpec,
    ) -> Result<ProgressReport>;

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
                "hypervisor could not inspect ISO {}",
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
    fn typed_error_kind_survives_anyhow_context() {
        let error = anyhow::Error::new(HypervisorError::new(
            HypervisorErrorKind::Busy,
            "machine.lock",
            "test",
            "TEST_BUSY",
            "resource is locked",
        ))
        .context("adapter context");

        assert_eq!(
            hypervisor_error_kind(&error),
            Some(HypervisorErrorKind::Busy)
        );
        assert!(HypervisorErrorKind::Busy.is_transient());
        assert!(!HypervisorErrorKind::Permanent.is_transient());
    }

    #[test]
    fn discovery_is_case_insensitive_and_skips_stateful_outputs() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("a.ISO"), b"iso").unwrap();
        fs::create_dir(temp.path().join("state")).unwrap();
        fs::write(temp.path().join("state").join("ignored.iso"), b"iso").unwrap();
        let found = discover_isos(temp.path()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].file_name().unwrap(), "a.ISO");
    }
}
