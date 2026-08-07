use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(windows)]
use std::os::windows::{fs::MetadataExt, process::CommandExt};
use std::{
    cell::RefCell,
    collections::HashSet,
    fs,
    io::{self, BufRead, BufReader, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Component, Path, PathBuf},
    process::Command,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use winbranch_domain::{
    BaseSpec, BaseState, Firmware, NativeBranchState, content_hash, sha256_file,
};
use winbranch_hypervisor::{
    BaseFinalizeReport, BaseMachineResources, BaseMachineSpec, GuestFileCopyRequest,
    GuestProcessReport, GuestProcessRequest, GuestToolsInfo, HostEnvironment, HypervisorBackend,
    HypervisorErrorKind, IsoInspection, LinkedCloneResult, LinkedCloneSpec, MachineStateInfo,
    NatRedirectRule, OwnedMachineDeleteSpec, ProgressReport, SerialPortState, SnapshotResult,
    UnattendedInstallRequest, discover_isos, hypervisor_error_kind,
};
use winbranch_state::{
    ArtifactRecord, BranchDestroyAudit, BranchInstanceRecord, IsoFingerprint, IsoResource,
    ManagedSnapshotRecord, MaterializationOrigin, MaterializationRecord, NewNativeBase,
    NewNativeBranch, NewOperationReceipt, NewPayload, NewPayloadRun, OperationReceiptRecord,
    PayloadRecord, PayloadRunRecord, StateStore, VerificationState,
};

mod agent_runtime;
mod agent_transport;
mod artifact;
mod base;
mod branch;
mod debug;
mod guest;
mod identity;
mod lifecycle;
mod payload;

const GUEST_CREDENTIAL_KIND: &str = "guest-admin";
const AGENT_TCP_CREDENTIAL_KIND: &str = "agent-tcp";
const MSCATALOGLTS_VERSION: &str = "2.1.0.2";
const WINDOWS_10_2004_STANDALONE_SSU: &str = "KB5005260";
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const MAX_EXCHANGE_FILES: usize = 10_000;
const MAX_EXCHANGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_PAYLOAD_CAPTURE_BYTES: u64 = 8 * 1024 * 1024;
const BRANCH_DESTROY_POLICY_VERSION: &str = "branch-destroy-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsoScanReport {
    pub schema_version: u32,
    pub scan_scope: PathBuf,
    pub environment: HostEnvironment,
    pub discovered: usize,
    pub inspected: Vec<Value>,
    pub resources: Vec<IsoResource>,
    pub failures: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialReport {
    pub credential_id: String,
    pub username: Option<String>,
    pub store_target: String,
    pub generated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CredentialStatusReport {
    pub credential_id: String,
    pub present: bool,
    pub username: Option<String>,
    pub scope: &'static str,
    pub store_target: String,
    pub secret_revealed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CredentialView {
    pub credential_id: String,
    pub username: Option<String>,
    pub password: String,
    pub store_target: String,
    pub warning: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct BaseProvisionReport {
    pub project: String,
    pub base_id: String,
    pub state: BaseState,
    pub iso: IsoResource,
    pub machine: BaseMachineResources,
    pub machine_state: MachineStateInfo,
    pub credential: CredentialReport,
    pub unattended_detection: Value,
    pub memory_policy: HostMemoryPolicyReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct BaseResumeReport {
    pub project: String,
    pub base_id: String,
    pub state: BaseState,
    pub vm_uuid: String,
    pub medium_uuid: String,
    pub snapshot_uuid: Option<String>,
    pub machine_state: MachineStateInfo,
    pub guest_additions: Option<GuestToolsInfo>,
    pub agent_binary_sha256: Option<String>,
    pub agent_health: Value,
    pub os_identity: Value,
    pub finalization: Option<BaseFinalizeReport>,
    pub snapshot: Option<SnapshotResult>,
    pub memory_policy: HostMemoryPolicyReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct BaseCreateReport {
    pub provision: BaseProvisionReport,
    pub sealed: BaseResumeReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchCreateReport {
    pub project: String,
    pub branch_id: String,
    pub invocation: String,
    pub execution_mode: String,
    pub compatibility_warning: Option<String>,
    pub recovery_command: String,
    pub requested_kb: Option<String>,
    pub state: NativeBranchState,
    pub clone: Option<LinkedCloneResult>,
    pub reused: bool,
    pub machine_state: MachineStateInfo,
    pub guest_additions: GuestToolsInfo,
    pub agent_health: Value,
    pub agent_identity: Value,
    pub kb_pending: bool,
    pub kb_state: Value,
    pub memory_policy: HostMemoryPolicyReport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BranchInvocation {
    Create,
    Resume,
}

impl BranchInvocation {
    fn command(self) -> &'static str {
        match self {
            Self::Create => "branch.create",
            Self::Resume => "branch.resume",
        }
    }

    fn execution_mode(self, was_registered: bool) -> &'static str {
        match (self, was_registered) {
            (Self::Create, false) => "CREATE_NEW",
            (Self::Create, true) => "VERIFY_EXISTING_COMPATIBILITY",
            (Self::Resume, _) => "RESUME",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchStopReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub already_powered_off: bool,
    pub forced: bool,
    pub method: String,
    pub force_progress: Option<ProgressReport>,
    pub machine_state: MachineStateInfo,
    pub force_plan_hash: Option<String>,
    pub receipt: Option<OperationReceiptRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchForceStopPlan {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub machine_state: MachineStateInfo,
    pub consequences: Vec<String>,
    pub blockers: Vec<String>,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchStartReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub already_running: bool,
    pub start_progress: Option<ProgressReport>,
    pub machine_state: MachineStateInfo,
    pub guest_additions: GuestToolsInfo,
    pub agent_health: Value,
    pub memory_policy: HostMemoryPolicyReport,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SnapshotGuestStateReport {
    pub(crate) identity: Value,
    pub(crate) windows: WindowsIdentityProfile,
    pub(crate) kb_verification: Option<Value>,
    pub(crate) guest_debug_enabled: bool,
    pub(crate) debug_status: String,
    pub(crate) agent_transport_status: Value,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HostMemoryPolicyReport {
    pub guest_memory_mb: u64,
    pub reserve_mb: u64,
    pub minimum_available_before_start_mb: u64,
    pub source: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsIdentityProfile {
    pub family: Option<String>,
    pub release: Option<String>,
    pub build: Option<u32>,
    pub ubr: Option<u64>,
    pub full_build: Option<String>,
    pub architecture: Option<String>,
    pub edition: Option<String>,
    pub installation_type: Option<String>,
    pub caption: Option<String>,
    pub consistency: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchIdentityReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub live: bool,
    pub source: String,
    pub machine_state: MachineStateInfo,
    pub windows: WindowsIdentityProfile,
    pub identity: Value,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchScreenshotReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub captured_at: DateTime<Utc>,
    pub path: PathBuf,
    pub width: u32,
    pub height: u32,
    pub size_bytes: u64,
    pub sha256: String,
    pub machine_state: MachineStateInfo,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchPowershellReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub script_path: PathBuf,
    pub script_sha256: String,
    pub changed: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub execution_identity: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchFileRootReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub guest_exchange_root: String,
    pub directory_creation_policy: &'static str,
    pub prohibited_scope: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchFileTransferEntry {
    pub guest_relative_path: String,
    pub host_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchFileTransferReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub direction: &'static str,
    pub kind: String,
    pub guest_exchange_root: String,
    pub guest_relative_path: String,
    pub host_path: PathBuf,
    pub created_directories: bool,
    pub overwrite: bool,
    pub file_count: usize,
    pub total_size_bytes: u64,
    pub files: Vec<BranchFileTransferEntry>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PayloadExecutionProfile {
    Restricted,
    UnrestrictedUser,
    UnrestrictedSystem,
}

impl PayloadExecutionProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Restricted => "RESTRICTED",
            Self::UnrestrictedUser => "UNRESTRICTED_USER",
            Self::UnrestrictedSystem => "UNRESTRICTED_SYSTEM",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PayloadStageReport {
    pub schema_version: u32,
    pub payload: PayloadRecord,
    pub transfer: BranchFileTransferReport,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct PayloadCatalogReport {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub current_materialization_id: String,
    pub payloads: Vec<PayloadRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PayloadRunPlan {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub materialization_id: String,
    pub vm_uuid: String,
    pub recipe_hash: String,
    pub payload_id: String,
    pub payload_manifest_sha256: String,
    pub entry_guest_path: String,
    pub entry_sha256: String,
    pub argv: Vec<String>,
    pub timeout_seconds: u64,
    pub execution_profile: PayloadExecutionProfile,
    pub execution_identity: String,
    pub credential_id: String,
    pub credential_updated_at: Option<String>,
    pub agent_binary_sha256: String,
    pub working_directory: String,
    pub environment_changes: Vec<String>,
    pub captured_working_fingerprint: String,
    pub state_assurance: String,
    pub requires_running_vm: bool,
    pub content_policy: String,
    pub risks: Vec<String>,
    pub blockers: Vec<String>,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PayloadRunReport {
    pub schema_version: u32,
    pub plan: PayloadRunPlan,
    pub run: PayloadRunRecord,
    pub stdout_artifact: Option<ArtifactRecord>,
    pub stderr_artifact: Option<ArtifactRecord>,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct PayloadRunCatalogReport {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub payload_id: String,
    pub runs: Vec<PayloadRunRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PayloadRunView {
    pub schema_version: u32,
    pub run: PayloadRunRecord,
    pub source_operation: Option<winbranch_state::OperationRecord>,
    pub receipt: Option<OperationReceiptRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PayloadDeletePlan {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub payload_id: String,
    pub payload_status: String,
    pub payload_materialization_id: String,
    pub current_materialization_id: String,
    pub vm_uuid: String,
    pub machine_state: MachineStateInfo,
    pub expected_guest_root: String,
    pub expected_manifest_sha256: String,
    pub live_payload_present: Option<bool>,
    pub live_manifest_sha256: Option<String>,
    pub running_run_ids: Vec<String>,
    pub consequences: Vec<String>,
    pub blockers: Vec<String>,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PayloadDeleteReport {
    pub schema_version: u32,
    pub plan: PayloadDeletePlan,
    pub payload: PayloadRecord,
    pub guest_result: Value,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PayloadRunRecoveryPlan {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub run_id: String,
    pub payload_id: String,
    pub run_status: String,
    pub source_operation_id: String,
    pub source_operation_status: String,
    pub execution_profile: String,
    pub agent_request_id: Option<String>,
    pub vm_uuid: String,
    pub machine_state: MachineStateInfo,
    pub resolution: String,
    pub terminal_agent_response: Option<Value>,
    pub consequences: Vec<String>,
    pub blockers: Vec<String>,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PayloadRunRecoveryReport {
    pub schema_version: u32,
    pub plan: PayloadRunRecoveryPlan,
    pub run: PayloadRunRecord,
    pub stdout_artifact: Option<ArtifactRecord>,
    pub stderr_artifact: Option<ArtifactRecord>,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Deserialize)]
struct ExchangeInspection {
    exchange_root: String,
    guest_path: String,
    requested_relative_path: String,
    kind: String,
    directories: Vec<String>,
    files: Vec<ExchangeInspectionFile>,
    total_size_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct ExchangeInspectionFile {
    relative_path: String,
    guest_path: String,
    size_bytes: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DestroyReport {
    pub project: String,
    pub resource_kind: String,
    pub resource_id: String,
    pub vm_uuid: String,
    pub reclaimed_bytes: u64,
    pub delete_progress: Option<ProgressReport>,
    pub cleanup_complete: bool,
    pub next_step: Option<String>,
    pub resource_directory: PathBuf,
    pub branch_instance_id: Option<String>,
    pub preserved_snapshot_records: u64,
    pub released_clone_edges: Vec<String>,
    pub plan_hash: String,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaseDestroyPlan {
    pub schema_version: u32,
    pub project: String,
    pub base_id: String,
    pub vm_uuid: String,
    pub vm_name: String,
    pub lifecycle: String,
    pub sealed: bool,
    pub machine_state: MachineStateInfo,
    pub resource_directory: PathBuf,
    pub estimated_reclaimed_bytes: u64,
    pub dependent_branches: Vec<String>,
    pub blockers: Vec<String>,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchDestroySnapshotNode {
    pub snapshot_uuid: String,
    pub parent_snapshot_uuid: Option<String>,
    pub name: String,
    pub availability: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchDestroyPreservedRows {
    pub branch_instances: u64,
    pub snapshot_records: u64,
    pub materializations: u64,
    pub verifications: u64,
    pub artifacts: u64,
    pub clone_edges: u64,
    pub test_runs: u64,
    pub backups: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchDestroyPlan {
    pub schema_version: u32,
    pub policy_version: String,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub vm_uuid: String,
    pub clone_name: String,
    pub recipe_hash: String,
    pub machine_registered: bool,
    pub machine_state: Option<MachineStateInfo>,
    pub resource_directory: PathBuf,
    pub estimated_reclaimed_bytes: u64,
    pub snapshot_tree: Vec<BranchDestroySnapshotNode>,
    pub audit: BranchDestroyAudit,
    pub expected_preserved_rows: BranchDestroyPreservedRows,
    pub blockers: Vec<String>,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchDestroyReport {
    pub schema_version: u32,
    pub plan: BranchDestroyPlan,
    pub reclaimed_bytes: u64,
    pub delete_progress: Option<ProgressReport>,
    pub cleanup_complete: bool,
    pub resource_directory: PathBuf,
    pub released_clone_edges: Vec<String>,
    pub preserved_after: BranchDestroyAudit,
    pub receipt: Option<OperationReceiptRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchAbandonPlan {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: Option<String>,
    pub vm_uuid: Option<String>,
    pub policy: String,
    pub reason: String,
    pub lifecycle_before: String,
    pub machine_state: Option<MachineStateInfo>,
    pub preserved: Vec<String>,
    pub blockers: Vec<String>,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchAbandonReport {
    pub schema_version: u32,
    pub plan: BranchAbandonPlan,
    pub lifecycle_after: String,
    pub cursor_cleared: bool,
    pub final_machine_state: Option<MachineStateInfo>,
    pub receipt: OperationReceiptRecord,
}

enum KbCandidateSelection {
    Selected(Value),
    NeedsUserAction {
        reason: String,
        candidates: Vec<Value>,
        diagnostics: Value,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct DriverInventoryReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub driver_count: usize,
    pub inventory: Value,
    pub artifact_path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriverCollectReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub service_name: String,
    pub guest_metadata: Value,
    pub artifact_path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub inf_name: String,
    pub package_files: Vec<PathBuf>,
    pub metadata_path: PathBuf,
    pub manifest_path: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactCollectReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub collected_files: usize,
    pub files: Vec<PathBuf>,
    pub manifest_path: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactCatalogEntry {
    pub record: ArtifactRecord,
    pub expected_path: PathBuf,
    pub file_present: bool,
    pub migration_guidance: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactListReport {
    pub schema_version: u32,
    pub manifest_schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub instances: Vec<BranchInstanceRecord>,
    pub artifacts: Vec<ArtifactCatalogEntry>,
    pub legacy_unscoped_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactVerifyReport {
    pub schema_version: u32,
    pub project: String,
    pub artifact: ArtifactRecord,
    pub path: PathBuf,
    pub present: bool,
    pub size_matches: bool,
    pub hash_matches: bool,
    pub actual_size_bytes: Option<u64>,
    pub actual_sha256: Option<String>,
    pub verified: bool,
    pub migration_guidance: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactExportReport {
    pub schema_version: u32,
    pub project: String,
    pub artifact: ArtifactRecord,
    pub source_path: PathBuf,
    pub export_root: PathBuf,
    pub exported_path: PathBuf,
    pub manifest_path: PathBuf,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ArtifactPruneCandidate {
    pub relative_path: String,
    pub absolute_path: PathBuf,
    pub size_bytes: u64,
    pub modified_unix_seconds: u64,
    pub sha256: String,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactPrunePlan {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub candidates: Vec<ArtifactPruneCandidate>,
    pub indexed_artifacts_preserved: usize,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactPruneReport {
    pub schema_version: u32,
    pub plan: ArtifactPrunePlan,
    pub removed_files: Vec<PathBuf>,
    pub reclaimed_bytes: u64,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchInstanceHistory {
    pub instance: BranchInstanceRecord,
    pub audit: BranchDestroyAudit,
    pub snapshots: Vec<ManagedSnapshotRecord>,
    pub materializations: Vec<MaterializationRecord>,
    pub artifacts: Vec<ArtifactCatalogEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchHistoryReport {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub instances: Vec<BranchInstanceHistory>,
}

#[derive(Debug, Clone)]
struct ArtifactWriteScope {
    branch_instance_id: String,
    snapshot_uuid: Option<String>,
    materialization_id: String,
    provenance_namespace: String,
    root: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct DebugControlReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub requested_enabled: Option<bool>,
    pub stored_guest_enabled: bool,
    pub serial_port: SerialPortState,
    pub bcd_state: Option<String>,
    pub machine_state: MachineStateInfo,
    pub host_debugger_management: &'static str,
    pub memory_policy: HostMemoryPolicyReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct DebugPrepareReport {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub lifecycle: String,
    pub materialization_id: Option<String>,
    pub materialization_state: Option<String>,
    pub guest_debug_enabled: bool,
    pub host_debugger_management: &'static str,
    pub named_pipe: Option<String>,
    pub privilege_handoff: Value,
    pub next_actions: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DebugConnectionReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub transport: &'static str,
    pub named_pipe: String,
    pub guest_debug_enabled: bool,
    pub ready_to_connect: bool,
    pub readiness_basis: &'static str,
    pub serial_debug_port: u32,
    pub serial_io_address: String,
    pub baud_rate: u32,
    pub tcp_port: Option<u16>,
    pub debugger_authentication: &'static str,
    pub guest_control_transport: &'static str,
    pub guest_username: String,
    pub credential_id: String,
    pub guest_password: Option<String>,
    pub manual_host_command: String,
    pub manual_kd_command: String,
    pub host_elevation_required: bool,
    pub host_debugger_management: &'static str,
    pub connection_verification: &'static str,
    pub next_actions: Vec<String>,
    pub warning: &'static str,
}

fn debug_pipe_name(branch_id: &str) -> String {
    format!(r"\\.\pipe\{branch_id}-kd")
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentTcpTransportReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub enabled: bool,
    pub host_endpoint: String,
    pub guest_port: u16,
    pub nat_rule_name: String,
    pub firewall_rule_name: String,
    pub token_credential_id: String,
    pub encrypted: bool,
    pub tls_server_name: String,
    pub ca_certificate_sha256: String,
    pub client_certificate_sha256: String,
    pub agent_status: Value,
    pub warning: &'static str,
    pub memory_policy: HostMemoryPolicyReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentTcpControlReport {
    pub project: String,
    pub branch_id: String,
    pub host_endpoint: String,
    pub operation: String,
    pub data: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentDiagnosticsReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub data: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgentResponse {
    schema_version: u32,
    request_id: String,
    status: String,
    changed: bool,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    reboot_required: bool,
    data: Value,
    error: Option<Value>,
}

struct GuestAuthentication<'a> {
    machine_id: &'a str,
    user: &'a str,
    password: &'a str,
}

#[derive(Debug, Clone)]
struct AgentTlsMaterial {
    directory: PathBuf,
    server_name: String,
    ca_certificate_sha256: String,
    server_certificate_sha256: String,
    server_private_key_sha256: String,
    client_certificate_sha256: String,
}

impl AgentTlsMaterial {
    fn ca_certificate(&self) -> PathBuf {
        self.directory.join("ca.der")
    }

    fn server_certificate(&self) -> PathBuf {
        self.directory.join("server-cert.der")
    }

    fn server_private_key(&self) -> PathBuf {
        self.directory.join("server-key.der")
    }

    fn client_certificate(&self) -> PathBuf {
        self.directory.join("client-cert.der")
    }

    fn client_private_key(&self) -> PathBuf {
        self.directory.join("client-key.der")
    }
}

#[derive(Debug, Clone)]
pub struct LoadedBaseSpec {
    pub spec: BaseSpec,
    pub hash: String,
    pub source_path: PathBuf,
    pub base_dir: PathBuf,
}

pub struct NativeOrchestrator {
    pub(crate) store: StateStore,
    pub(crate) workspace: PathBuf,
    pub(crate) backend_factory: fn() -> Result<Box<dyn HypervisorBackend>>,
    pub(crate) host_memory_reserve_mb: Option<u64>,
    pub(crate) active_operation_id: RefCell<Option<String>>,
}

impl NativeOrchestrator {
    pub(crate) fn resolve_branch_id(
        &self,
        project: &str,
        requested: Option<&str>,
    ) -> Result<String> {
        validate_identifier("project", project)?;
        let branch = match requested {
            Some(branch) => branch.to_owned(),
            None => self
                .store
                .cursor(project)?
                .ok_or_else(|| anyhow!("project {project:?} has no current branch cursor"))?,
        };
        validate_identifier("branch", &branch)?;
        Ok(branch)
    }

    fn resolved_host_memory_policy(
        &self,
        guest_memory_mb: u64,
        recipe_reserve_mb: u64,
    ) -> HostMemoryPolicyReport {
        let (reserve_mb, source) = match self.host_memory_reserve_mb {
            Some(reserve_mb) => (reserve_mb, "command_override"),
            None => (recipe_reserve_mb, "recipe_resolved"),
        };
        HostMemoryPolicyReport {
            guest_memory_mb,
            reserve_mb,
            minimum_available_before_start_mb: guest_memory_mb.saturating_add(reserve_mb),
            source,
        }
    }

    fn memory_policy_for_branch(
        &self,
        project: &str,
        branch: &winbranch_state::NativeBranchRecord,
    ) -> Result<HostMemoryPolicyReport> {
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let spec: BaseSpec = serde_json::from_value(base.spec)?;
        Ok(self.resolved_host_memory_policy(
            u64::from(spec.vm.memory_mb),
            spec.resources.min_host_free_after_start_mb,
        ))
    }

    fn enforce_host_memory_policy(
        &self,
        guest_memory_mb: u64,
        recipe_reserve_mb: u64,
    ) -> Result<HostMemoryPolicyReport> {
        let policy = self.resolved_host_memory_policy(guest_memory_mb, recipe_reserve_mb);
        ensure_host_memory_capacity(policy.guest_memory_mb, policy.reserve_mb)?;
        Ok(policy)
    }

    pub(crate) fn native_branch_with_project_hint(
        &self,
        project: &str,
        branch_id: &str,
    ) -> Result<winbranch_state::NativeBranchRecord> {
        if let Some(branch) = self.store.native_branch(project, branch_id)? {
            return Ok(branch);
        }
        let candidates = self.store.native_branch_projects(branch_id)?;
        if candidates.len() == 1 {
            bail!(
                "branch {project}/{branch_id} does not exist; branch {branch_id} exists in project {}; rerun with --project {}",
                candidates[0],
                candidates[0]
            );
        }
        if candidates.is_empty() {
            bail!("branch {project}/{branch_id} does not exist");
        }
        bail!(
            "branch {project}/{branch_id} does not exist; the same branch ID exists in projects: {}",
            candidates.join(", ")
        )
    }

    fn ensure_branch_running(
        &self,
        backend: &dyn HypervisorBackend,
        machine_id: &str,
        timeout_seconds: u64,
        project: &str,
        branch_id: &str,
        max_running_branches: u32,
    ) -> Result<GuestToolsInfo> {
        let state = backend.machine_state(machine_id)?;
        if state.saved {
            bail!("branch VM is in Saved state; implicit discard is forbidden");
        }
        if state.powered_off {
            self.ensure_branch_start_capacity(backend, project, branch_id, max_running_branches)?;
            let base = self
                .store
                .native_branch(project, branch_id)?
                .and_then(|branch| {
                    self.store
                        .native_base(project, &branch.base_id)
                        .ok()
                        .flatten()
                })
                .ok_or_else(|| anyhow!("branch base resource is missing"))?;
            let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
            self.enforce_host_memory_policy(
                u64::from(base_spec.vm.memory_mb),
                base_spec.resources.min_host_free_after_start_mb,
            )?;
            backend.start_machine(machine_id)?;
        } else if !state.running {
            bail!("branch VM is neither PoweredOff nor Running");
        }
        wait_for_guest_additions(backend, machine_id, Duration::from_secs(timeout_seconds))
    }

    fn artifact_write_scope(&self, project: &str, branch_id: &str) -> Result<ArtifactWriteScope> {
        let instance = self
            .store
            .active_branch_instance(project, branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no active instance"))?;
        let materialization = self
            .store
            .current_materialization(&instance.branch_instance_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no materialization"))?;
        if materialization.verification_state != winbranch_state::VerificationState::Verified {
            bail!(
                "MATERIALIZATION_PENDING: artifact writes require the current VERIFIED materialization"
            );
        }
        let operation_id = self.active_operation_id()?;
        let provenance_namespace = format!(
            "materializations/{}/operations/{operation_id}",
            materialization.materialization_id
        );
        let root = self
            .workspace
            .join("artifacts")
            .join(&instance.branch_instance_id)
            .join("materializations")
            .join(&materialization.materialization_id)
            .join("operations")
            .join(&operation_id);
        Ok(ArtifactWriteScope {
            branch_instance_id: instance.branch_instance_id,
            snapshot_uuid: materialization.snapshot_uuid,
            materialization_id: materialization.materialization_id,
            provenance_namespace,
            root,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_scoped_artifact(
        &self,
        project: &str,
        branch_id: &str,
        branch: &winbranch_state::NativeBranchRecord,
        scope: &ArtifactWriteScope,
        relative_path: &str,
        sha256: &str,
        size_bytes: u64,
    ) -> Result<winbranch_state::ArtifactRecord> {
        let vm_uuid = branch
            .vm_uuid
            .as_deref()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        Ok(self.store.record_artifact(winbranch_state::NewArtifact {
            project_id: project,
            branch_id,
            branch_instance_id: &scope.branch_instance_id,
            snapshot_uuid: scope.snapshot_uuid.as_deref(),
            materialization_id: &scope.materialization_id,
            provenance_namespace: &scope.provenance_namespace,
            relative_path,
            sha256,
            size_bytes,
            source_branch_uuid: vm_uuid,
            recipe_hash: &branch.recipe_hash,
        })?)
    }

    fn write_artifact_manifest(
        &self,
        project: &str,
        branch_id: &str,
        branch: &winbranch_state::NativeBranchRecord,
        scope: &ArtifactWriteScope,
    ) -> Result<PathBuf> {
        let vm_uuid = branch
            .vm_uuid
            .as_deref()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let files = self
            .store
            .artifacts_in_namespace(&scope.branch_instance_id, &scope.provenance_namespace)?
            .into_iter()
            .filter(|artifact| artifact.relative_path != "manifest.json")
            .collect::<Vec<_>>();
        let path = scope.root.join("manifest.json");
        write_json_artifact_atomic(
            &path,
            &json!({
                "schema_version": 2,
                "generated_at": Utc::now(),
                "project": project,
                "branch_id": branch_id,
                "branch_instance_id": scope.branch_instance_id,
                "snapshot_uuid": scope.snapshot_uuid,
                "materialization_id": scope.materialization_id,
                "provenance_namespace": scope.provenance_namespace,
                "source_branch_uuid": vm_uuid,
                "base_vm_uuid": branch.base_vm_uuid,
                "source_base_snapshot_uuid": branch.snapshot_uuid,
                "recipe_hash": branch.recipe_hash,
                "kb_state": branch.kb_state,
                "files": files,
            }),
            &format!("manifest-{}", uuid::Uuid::new_v4().simple()),
        )?;
        let sha256 = sha256_file(&path)?;
        self.record_scoped_artifact(
            project,
            branch_id,
            branch,
            scope,
            "manifest.json",
            &sha256,
            fs::metadata(&path)?.len(),
        )?;
        Ok(path)
    }

    fn find_matching_base_spec(
        &self,
        project: &str,
        base_id: &str,
        expected_hash: &str,
    ) -> Result<PathBuf> {
        let root = self.workspace.join("recipes");
        let mut candidates = Vec::new();
        collect_yaml_files(&root, &mut candidates)?;
        let mut matches = Vec::new();
        for candidate in candidates {
            let Ok(loaded) = self.load_base_spec(&candidate) else {
                continue;
            };
            if loaded.spec.project == project
                && loaded.spec.base_id == base_id
                && loaded.hash == expected_hash
            {
                matches.push(loaded.source_path);
            }
        }
        match matches.as_slice() {
            [source] => Ok(source.clone()),
            [] => bail!(
                "base {project}/{base_id} has no stored spec source; pass --spec once to register it"
            ),
            _ => bail!(
                "multiple matching base specs were found for {project}/{base_id}; pass --spec explicitly"
            ),
        }
    }

    fn resolve_iso(&self, loaded: &LoadedBaseSpec) -> Result<IsoResource> {
        let spec = &loaded.spec;
        if let Some(id) = spec.iso.id.as_deref() {
            return self.iso_resource(id);
        }
        let path = spec
            .iso
            .path
            .as_ref()
            .ok_or_else(|| anyhow!("ISO id or path is required"))?;
        let path = if path.is_absolute() {
            path.clone()
        } else {
            loaded.base_dir.join(path)
        };
        let canonical = fs::canonicalize(path)?;
        self.store
            .iso_resources()?
            .into_iter()
            .find(|iso| Path::new(&iso.canonical_path) == canonical)
            .ok_or_else(|| anyhow!("ISO path is not registered; run ISO scan first"))
    }

    fn persist_iso(&self, inspection: &IsoInspection) -> Result<IsoResource> {
        let images = serde_json::to_value(&inspection.images)?;
        let canonical_path = inspection.canonical_path.to_string_lossy();
        Ok(self.store.save_iso_fingerprint(IsoFingerprint {
            canonical_path: &canonical_path,
            size_bytes: inspection.size_bytes,
            sha256: &inspection.sha256,
            os_type_id: Some(&inspection.os_type_id),
            os_version: Some(&inspection.os_version),
            os_flavor: Some(&inspection.os_flavor),
            languages: Some(&inspection.languages),
            hints: Some(&inspection.hints),
            unattended_supported: Some(inspection.unattended_supported),
            images: &images,
            status: if inspection.unattended_supported {
                "READY"
            } else {
                "NEEDS_USER_ACTION"
            },
            last_error: None,
        })?)
    }
}

fn start_backup_drill_machine(
    backend: &dyn HypervisorBackend,
    machine_id: &str,
) -> Result<(ProgressReport, u32)> {
    for attempt in 1..=3 {
        match backend.start_machine(machine_id) {
            Ok(progress) => return Ok((progress, attempt)),
            Err(error) => {
                if attempt == 3 || !backup_drill_start_error_is_retryable(&error) {
                    return Err(error);
                }
                let state = backend.machine_state(machine_id)?;
                if !state.powered_off || state.saved {
                    return Err(error).context(
                        "backup restore-drill start returned a transient error but the VM no longer has a retry-safe cold state",
                    );
                }
                thread::sleep(Duration::from_secs(2));
            }
        }
    }
    unreachable!("bounded backup restore-drill start loop always returns")
}

fn backup_drill_start_error_is_retryable(error: &anyhow::Error) -> bool {
    hypervisor_error_kind(error) == Some(HypervisorErrorKind::SessionClosed)
}

pub(crate) fn wait_for_guest_additions(
    backend: &dyn HypervisorBackend,
    machine_id: &str,
    timeout: Duration,
) -> Result<GuestToolsInfo> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!("Guest Additions deadline overflow"))?;
    let mut last_error = None;
    while Instant::now() < deadline {
        match backend.machine_state(machine_id) {
            Ok(state) if state.running => match backend.guest_tools_info(machine_id) {
                Ok(info) if guest_additions_ready(&info) => {
                    return Ok(info);
                }
                Ok(_) => {}
                Err(error) => last_error = Some(error),
            },
            Ok(_) => {}
            Err(error) => last_error = Some(error),
        }
        thread::sleep(Duration::from_secs(2));
    }
    Err(last_error
        .unwrap_or_else(|| anyhow!("Guest Additions VBoxService did not reach Active state")))
    .context("Guest Control readiness timed out")
}

fn guest_additions_ready(info: &GuestToolsInfo) -> bool {
    info.system_active
        && !info.version.is_empty()
        && (info.guest_control_active || info.run_level >= 3)
}

fn parse_bcd_debug_enabled(output: &str) -> Result<bool> {
    output
        .lines()
        .find_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            (fields
                .first()
                .is_some_and(|field| field.eq_ignore_ascii_case("debug")))
            .then(|| fields.last().copied())
            .flatten()
        })
        .and_then(|value| match value.to_ascii_lowercase().as_str() {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        })
        .ok_or_else(|| anyhow!("debug.status did not report an unambiguous BCD debug Yes/No state"))
}

fn collect_yaml_files(directory: &Path, results: &mut Vec<PathBuf>) -> Result<()> {
    if !directory.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            collect_yaml_files(&path, results)?;
        } else if path.extension().is_some_and(|extension| {
            extension.eq_ignore_ascii_case("yaml") || extension.eq_ignore_ascii_case("yml")
        }) {
            results.push(path);
        }
    }
    results.sort();
    Ok(())
}

fn validate_owned_resource_directory(
    root: &Path,
    candidate: &Path,
    expected_leaf: &str,
) -> Result<PathBuf> {
    let root = fs::canonicalize(root)
        .with_context(|| format!("failed to canonicalize resource root {}", root.display()))?;
    let candidate = fs::canonicalize(candidate).with_context(|| {
        format!(
            "failed to canonicalize resource directory {}",
            candidate.display()
        )
    })?;
    if candidate.parent() != Some(root.as_path())
        || candidate.file_name().and_then(|value| value.to_str()) != Some(expected_leaf)
    {
        bail!(
            "resource directory escaped its exact project root: {}",
            candidate.display()
        );
    }
    Ok(candidate)
}

fn validate_owned_resource_directory_allow_missing(
    root: &Path,
    candidate: &Path,
    expected_leaf: &str,
) -> Result<PathBuf> {
    if candidate.exists() {
        return validate_owned_resource_directory(root, candidate, expected_leaf);
    }
    let root = fs::canonicalize(root)
        .with_context(|| format!("failed to canonicalize resource root {}", root.display()))?;
    let parent = candidate
        .parent()
        .ok_or_else(|| anyhow!("resource directory has no parent: {}", candidate.display()))?;
    let parent = fs::canonicalize(parent).with_context(|| {
        format!(
            "failed to canonicalize absent resource directory parent {}",
            parent.display()
        )
    })?;
    if parent != root
        || candidate.file_name().and_then(|value| value.to_str()) != Some(expected_leaf)
    {
        bail!(
            "absent resource directory escaped its exact project root: {}",
            candidate.display()
        );
    }
    Ok(root.join(expected_leaf))
}

fn branch_destroy_preserved_rows(audit: &BranchDestroyAudit) -> BranchDestroyPreservedRows {
    BranchDestroyPreservedRows {
        branch_instances: 1,
        snapshot_records: audit.snapshot_record_count,
        materializations: audit.materialization_count,
        verifications: audit.verification_count,
        artifacts: audit.artifact_count,
        clone_edges: audit.clone_edge_record_count,
        test_runs: audit.test_run_count,
        backups: audit.backup_count,
    }
}

fn materialization_assurance(materialization: &MaterializationRecord) -> &'static str {
    match materialization.verification_state {
        VerificationState::Pending => "UNVERIFIED",
        VerificationState::Drifted => "DRIFTED",
        VerificationState::Verified => materialization
            .latest_verification_evidence
            .as_ref()
            .and_then(verified_assurance_from_evidence)
            .unwrap_or(
                if materialization.origin == MaterializationOrigin::Capture {
                    "CAPTURED_CURRENT_STATE"
                } else {
                    "VERIFIED_UNSPECIFIED"
                },
            ),
    }
}

fn verified_assurance_from_evidence(evidence: &Value) -> Option<&'static str> {
    match evidence.get("assurance").and_then(Value::as_str) {
        Some("GUEST_START_AND_RETURN") => return Some("GUEST_START_AND_RETURN"),
        Some("COLD_STRUCTURAL") => return Some("COLD_STRUCTURAL"),
        _ => {}
    }
    match evidence
        .get("guest")
        .and_then(|guest| guest.get("mode"))
        .and_then(Value::as_str)
    {
        Some("start-and-return") => return Some("GUEST_START_AND_RETURN"),
        Some("cold-structural") | Some("not-requested") => return Some("COLD_STRUCTURAL"),
        Some(_) => return Some("VERIFIED_OTHER"),
        None => {}
    }
    let identity = evidence.get("identity_verification");
    if identity
        .and_then(|value| value.get("matched"))
        .and_then(Value::as_bool)
        == Some(true)
        || evidence
            .get("expected_state_verification")
            .and_then(|value| value.get("matched"))
            .and_then(Value::as_bool)
            == Some(true)
    {
        return Some("GUEST_START_AND_RETURN");
    }
    if identity
        .and_then(|value| value.get("mode"))
        .and_then(Value::as_str)
        == Some("not-requested")
    {
        return Some("COLD_STRUCTURAL");
    }
    None
}

fn materialization_next_actions(
    project: &str,
    branch_id: &str,
    materialization: &MaterializationRecord,
) -> Vec<String> {
    match materialization.verification_state {
        VerificationState::Pending => {
            let guest_verify = if materialization.origin == MaterializationOrigin::Clone {
                " --start-and-return"
            } else {
                ""
            };
            vec![format!(
                "winbranch snapshot verify --branch {branch_id}{guest_verify} --project {project}"
            )]
        }
        VerificationState::Drifted => vec![
            format!("winbranch snapshot current --branch {branch_id} --project {project} --live"),
            format!("winbranch snapshot reconcile --branch {branch_id} --project {project}"),
        ],
        VerificationState::Verified => Vec::new(),
    }
}

fn directory_size(directory: &Path) -> Result<u64> {
    let mut size = 0_u64;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            size = size
                .checked_add(directory_size(&path)?)
                .ok_or_else(|| anyhow!("resource directory size overflow"))?;
        } else {
            size = size
                .checked_add(entry.metadata()?.len())
                .ok_or_else(|| anyhow!("resource directory size overflow"))?;
        }
    }
    Ok(size)
}

fn wait_for_guest_additions_restart(
    backend: &dyn HypervisorBackend,
    machine_id: &str,
    previous_service_timestamp_ms: i64,
    timeout: Duration,
) -> Result<GuestToolsInfo> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!("Guest Additions restart deadline overflow"))?;
    let mut last_error = None;
    while Instant::now() < deadline {
        match backend.guest_tools_info(machine_id) {
            Ok(info)
                if info.system_active
                    && info.guest_control_active
                    && !info.version.is_empty()
                    && info.guest_service_timestamp_ms != previous_service_timestamp_ms =>
            {
                return Ok(info);
            }
            Ok(_) => {}
            Err(error) => last_error = Some(error),
        }
        thread::sleep(Duration::from_secs(2));
    }
    Err(last_error.unwrap_or_else(|| {
        anyhow!("Guest Additions service timestamp did not change across reboot")
    }))
    .context("Guest Control reboot readiness timed out")
}

fn verify_agent_hash(data: &Value, expected: &str) -> Result<()> {
    let actual = data
        .get("sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("agent artifact.hash response omitted sha256"))?;
    if !actual.eq_ignore_ascii_case(expected) {
        bail!("guest artifact hash mismatch: expected {expected}, got {actual}");
    }
    Ok(())
}

fn marker_predates_boot(marker: &Value, identity: &Value) -> bool {
    let Some(created_at) = marker.get("created_at").and_then(Value::as_str) else {
        return false;
    };
    let Some(last_boot) = identity.get("last_boot_up_time").and_then(Value::as_str) else {
        return false;
    };
    let Ok(created_at) = DateTime::parse_from_rfc3339(created_at) else {
        return false;
    };
    let Ok(last_boot) = DateTime::parse_from_rfc3339(last_boot) else {
        return false;
    };
    created_at < last_boot
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostMemoryInfo {
    total_mb: u64,
    available_mb: u64,
}

fn query_host_memory() -> Result<HostMemoryInfo> {
    let script = "Add-Type -AssemblyName Microsoft.VisualBasic; $info = [Microsoft.VisualBasic.Devices.ComputerInfo]::new(); '{0},{1}' -f $info.TotalPhysicalMemory,$info.AvailablePhysicalMemory";
    let mut command = Command::new("powershell.exe");
    command.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        script,
    ]);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    let output = command
        .output()
        .context("failed to query host physical memory")?;
    if !output.status.success() {
        bail!(
            "host physical-memory probe failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    parse_host_memory_probe(&String::from_utf8_lossy(&output.stdout))
}

fn parse_host_memory_probe(output: &str) -> Result<HostMemoryInfo> {
    let value = output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| anyhow!("host physical-memory probe returned no data"))?;
    let (total, available) = value
        .split_once(',')
        .ok_or_else(|| anyhow!("host physical-memory probe returned malformed data"))?;
    let total_bytes = total
        .trim()
        .parse::<u64>()
        .context("host total physical-memory value is invalid")?;
    let available_bytes = available
        .trim()
        .parse::<u64>()
        .context("host available physical-memory value is invalid")?;
    const MIB: u64 = 1_048_576;
    Ok(HostMemoryInfo {
        total_mb: total_bytes / MIB,
        available_mb: available_bytes / MIB,
    })
}

fn ensure_host_memory_capacity(guest_memory_mb: u64, reserve_mb: u64) -> Result<HostMemoryInfo> {
    let required_available_mb = guest_memory_mb
        .checked_add(reserve_mb)
        .ok_or_else(|| anyhow!("host memory requirement overflow"))?;
    let memory = query_host_memory()?;
    if memory.available_mb < required_available_mb {
        bail!(
            "ENVIRONMENT_BLOCKED: refusing to start a {guest_memory_mb} MiB VM because the host has only {} MiB available; policy requires {reserve_mb} MiB to remain free ({} MiB required before start)",
            memory.available_mb,
            required_available_mb
        );
    }
    Ok(memory)
}

pub(crate) fn wait_for_powered_off(
    backend: &dyn HypervisorBackend,
    machine_id: &str,
    timeout: Duration,
) -> Result<MachineStateInfo> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!("power-off deadline overflow"))?;
    while Instant::now() < deadline {
        let state = backend.machine_state(machine_id)?;
        if state.powered_off {
            return Ok(state);
        }
        thread::sleep(Duration::from_secs(2));
    }
    bail!("normal shutdown did not reach PoweredOff state before timeout")
}

fn finalize_base_machine_after_shutdown(
    backend: &dyn HypervisorBackend,
    machine_id: &str,
    timeout: Duration,
) -> Result<BaseFinalizeReport> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!("base finalization deadline overflow"))?;
    loop {
        let state = backend.machine_state(machine_id)?;
        if !state.powered_off || state.saved {
            bail!("base finalization requires cold PoweredOff state");
        }
        match backend.finalize_base_machine(machine_id) {
            Ok(report) => return Ok(report),
            Err(error) => {
                let transient_shutdown_lock =
                    hypervisor_error_kind(&error) == Some(HypervisorErrorKind::Busy);
                if !transient_shutdown_lock || Instant::now() >= deadline {
                    return Err(error).context("native base media/boot finalization failed");
                }
                thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

fn resolve_agent_binary(loaded: &LoadedBaseSpec) -> Result<PathBuf> {
    let configured = loaded
        .spec
        .guest_agent
        .host_binary
        .as_ref()
        .ok_or_else(|| anyhow!("guest_agent.host_binary is required for base resume"))?;
    let path = if configured.is_absolute() {
        configured.clone()
    } else {
        loaded.base_dir.join(configured)
    };
    let path = fs::canonicalize(&path)
        .with_context(|| format!("failed to canonicalize guest agent {}", path.display()))?;
    if !path.is_file() {
        bail!("guest agent is not a regular file: {}", path.display());
    }
    Ok(path)
}

fn resolve_agent_binary_from_spec(
    workspace: &Path,
    spec: &BaseSpec,
    spec_source_path: Option<&str>,
) -> Result<PathBuf> {
    let configured = spec
        .guest_agent
        .host_binary
        .as_ref()
        .ok_or_else(|| anyhow!("guest_agent.host_binary is required"))?;
    let candidates = if configured.is_absolute() {
        vec![configured.clone()]
    } else if let Some(recipe_directory) = spec_source_path.map(Path::new).and_then(Path::parent) {
        vec![recipe_directory.join(configured)]
    } else {
        // Compatibility for databases created before spec_source_path was
        // persisted. New records always resolve relative to the recipe file.
        vec![
            workspace.join("recipes").join(configured),
            workspace.join(configured),
        ]
    };
    for candidate in candidates {
        if let Ok(path) = fs::canonicalize(&candidate)
            && path.is_file()
        {
            return Ok(path);
        }
    }
    bail!(
        "guest agent binary {:?} could not be resolved relative to the recipe file{}",
        configured,
        if spec_source_path.is_some() {
            ""
        } else {
            "; this legacy base has no spec_source_path, so compatibility workspace paths were also checked"
        }
    )
}

fn host_path_for_vbox(path: &Path) -> String {
    let value = path.to_string_lossy();
    value.strip_prefix(r"\\?\").unwrap_or(&value).to_owned()
}

fn verify_update_policy_frozen(data: &Value, resource_kind: &str) -> Result<()> {
    if data
        .get("automatic_updates_disabled")
        .and_then(Value::as_bool)
        != Some(true)
        || data.get("no_auto_update").and_then(Value::as_u64) != Some(1)
        || data
            .get("updates_remain_manually_serviceable")
            .and_then(Value::as_bool)
            != Some(true)
        || data.get("service_state").and_then(Value::as_str) != Some("Stopped")
        || data.get("service_start_mode").and_then(Value::as_str) != Some("Manual")
    {
        bail!(
            "DRIFTED: {resource_kind} automatic update policy did not reach the deterministic frozen state: {data:?}"
        );
    }
    Ok(())
}

fn verify_interactive_recovery_suppressed(data: &Value, resource_kind: &str) -> Result<()> {
    if data.get("recovery_enabled").and_then(Value::as_bool) != Some(false)
        || data.get("recovery_ui_suppressed").and_then(Value::as_bool) != Some(true)
        || data.get("boot_failures_ignored").and_then(Value::as_bool) != Some(true)
        || data.get("display_boot_menu").and_then(Value::as_bool) != Some(false)
        || data
            .get("boot_menu_timeout_seconds")
            .and_then(Value::as_u64)
            != Some(0)
        || data.get("normal_boot_preferred").and_then(Value::as_bool) != Some(true)
    {
        bail!(
            "DRIFTED: {resource_kind} can still enter an unattended interactive recovery/boot UI: {data:?}"
        );
    }
    Ok(())
}

fn run_guest_process_checked(
    backend: &dyn HypervisorBackend,
    authentication: &GuestAuthentication<'_>,
    executable: &str,
    arguments: &[&str],
    timeout: Duration,
    accepted_exit_codes: &[i32],
) -> Result<GuestProcessReport> {
    let report = backend.guest_process(GuestProcessRequest {
        machine_id: authentication.machine_id,
        user: authentication.user,
        password: authentication.password,
        domain: "",
        session_name: "winbranch-host-operation",
        executable,
        working_directory: "",
        arguments,
        environment_changes: &[],
        cancel_requested: None,
        timeout,
    })?;
    if !report.terminated_normally || !accepted_exit_codes.contains(&report.exit_code) {
        bail!(
            "guest process {:?} failed: status={}, exit={}, stdout={:?}, stderr={:?}",
            executable,
            report.status_code,
            report.exit_code,
            report.stdout,
            report.stderr
        );
    }
    Ok(report)
}

fn wait_for_guest_control_probe(
    backend: &dyn HypervisorBackend,
    authentication: &GuestAuthentication<'_>,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!("Guest Control probe deadline overflow"))?;
    let mut last_error = None;
    while Instant::now() < deadline {
        match run_guest_process_checked(
            backend,
            authentication,
            r"C:\Windows\System32\cmd.exe",
            &["/d", "/c", "exit", "/b", "0"],
            Duration::from_secs(15),
            &[0],
        ) {
            Ok(_) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
        thread::sleep(Duration::from_secs(2));
    }
    Err(last_error.unwrap_or_else(|| anyhow!("Guest Control process probe timed out")))
        .context("Guest Control readiness probe failed")
}

fn copy_to_guest(
    backend: &dyn HypervisorBackend,
    authentication: &GuestAuthentication<'_>,
    host_source: &str,
    guest_destination: &str,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!("guest copy deadline overflow"))?;
    let mut attempts = 0_u32;
    loop {
        attempts += 1;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let attempt_timeout = remaining.min(Duration::from_secs(60));
        let result = backend.guest_copy_to(GuestFileCopyRequest {
            machine_id: authentication.machine_id,
            user: authentication.user,
            password: authentication.password,
            domain: "",
            session_name: "winbranch-copy-to-guest",
            source: host_source,
            destination: guest_destination,
            timeout: attempt_timeout,
        });
        match result {
            Ok(_) => return Ok(()),
            Err(error)
                if attempts < 3
                    && Instant::now() < deadline
                    && guest_copy_error_is_retryable(&error) =>
            {
                thread::sleep(Duration::from_secs(2));
            }
            Err(error) => {
                return Err(error).context(format!(
                    "host-to-guest copy failed after {attempts} attempt(s)"
                ));
            }
        }
    }
}

fn copy_from_guest(
    backend: &dyn HypervisorBackend,
    authentication: &GuestAuthentication<'_>,
    guest_source: &str,
    host_destination: &str,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!("guest copy deadline overflow"))?;
    let mut attempts = 0_u32;
    loop {
        attempts += 1;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let attempt_timeout = remaining.min(Duration::from_secs(60));
        let result = backend.guest_copy_from(GuestFileCopyRequest {
            machine_id: authentication.machine_id,
            user: authentication.user,
            password: authentication.password,
            domain: "",
            session_name: "winbranch-copy-from-guest",
            source: guest_source,
            destination: host_destination,
            timeout: attempt_timeout,
        });
        match result {
            Ok(_) => return Ok(()),
            Err(error)
                if attempts < 3
                    && Instant::now() < deadline
                    && guest_copy_error_is_retryable(&error) =>
            {
                thread::sleep(Duration::from_secs(2));
            }
            Err(error) => {
                return Err(error).context(format!(
                    "guest-to-host copy failed after {attempts} attempt(s)"
                ));
            }
        }
    }
}

fn collect_artifact_prune_candidates(
    artifact_root: &Path,
    directory: &Path,
    indexed_paths: &HashSet<PathBuf>,
    candidates: &mut Vec<ArtifactPruneCandidate>,
) -> Result<()> {
    if !directory.exists() {
        return Ok(());
    }
    let metadata = fs::symlink_metadata(directory)?;
    reject_host_reparse(directory, &metadata)?;
    if !metadata.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        reject_host_reparse(&path, &metadata)?;
        if metadata.is_dir() {
            collect_artifact_prune_candidates(artifact_root, &path, indexed_paths, candidates)?;
        } else if metadata.is_file()
            && !indexed_paths.contains(&path)
            && let Some(candidate) = artifact_prune_candidate(artifact_root, &path)?
        {
            candidates.push(candidate);
        }
    }
    Ok(())
}

fn artifact_prune_candidate(
    artifact_root: &Path,
    path: &Path,
) -> Result<Option<ArtifactPruneCandidate>> {
    artifact_prune_candidate_with_minimum_age(artifact_root, path, Duration::from_secs(60 * 60))
}

fn artifact_prune_candidate_with_minimum_age(
    artifact_root: &Path,
    path: &Path,
    minimum_age: Duration,
) -> Result<Option<ArtifactPruneCandidate>> {
    let relative = path.strip_prefix(artifact_root).map_err(|_| {
        anyhow!(
            "ARTIFACT_PRUNE_SCOPE_INVALID: {} is outside {}",
            path.display(),
            artifact_root.display()
        )
    })?;
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    if !file_name.ends_with(".partial") {
        return Ok(None);
    }
    let metadata = fs::symlink_metadata(path)?;
    reject_host_reparse(path, &metadata)?;
    if !metadata.is_file() {
        return Ok(None);
    }
    let modified = metadata.modified()?;
    let age = std::time::SystemTime::now()
        .duration_since(modified)
        .unwrap_or_default();
    if age < minimum_age {
        return Ok(None);
    }
    let modified_unix_seconds = modified
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    Ok(Some(ArtifactPruneCandidate {
        relative_path: path_to_forward_slashes(relative),
        absolute_path: path.to_path_buf(),
        size_bytes: metadata.len(),
        modified_unix_seconds,
        sha256: sha256_file(path)?,
        reason: "unindexed-stale-partial",
    }))
}

fn artifact_partial_path(destination: &Path, operation_id: &str) -> Result<PathBuf> {
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow!("artifact destination has no parent directory"))?;
    let file_name = destination
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| anyhow!("artifact destination has an invalid file name"))?;
    Ok(parent.join(format!(
        ".{file_name}.{operation_id}.{}.partial",
        uuid::Uuid::new_v4().simple()
    )))
}

fn commit_verified_artifact(partial: &Path, destination: &Path) -> Result<()> {
    match fs::rename(partial, destination) {
        Ok(()) => return Ok(()),
        Err(error) if !destination.exists() => {
            return Err(error).with_context(|| {
                format!(
                    "failed to commit verified artifact {}",
                    destination.display()
                )
            });
        }
        Err(_) => {}
    }

    // Older Windows filesystems can reject rename-over-existing. Preserve the
    // last verified file as a sibling backup until the new file is committed.
    let backup = artifact_partial_path(destination, "previous-verified")?;
    fs::rename(destination, &backup).with_context(|| {
        format!(
            "failed to preserve previous artifact {}",
            destination.display()
        )
    })?;
    if let Err(error) = fs::rename(partial, destination) {
        let _ = fs::rename(&backup, destination);
        return Err(error).with_context(|| {
            format!(
                "failed to replace verified artifact {}",
                destination.display()
            )
        });
    }
    fs::remove_file(&backup).with_context(|| {
        format!(
            "new artifact was committed but previous backup could not be removed: {}",
            backup.display()
        )
    })?;
    Ok(())
}

fn copy_verified_guest_artifact_atomic(
    backend: &dyn HypervisorBackend,
    authentication: &GuestAuthentication<'_>,
    guest_source: &str,
    destination: &Path,
    expected_sha256: &str,
    operation_id: &str,
    timeout: Duration,
) -> Result<(String, u64)> {
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow!("artifact destination has no parent directory"))?;
    fs::create_dir_all(parent)?;
    let partial = artifact_partial_path(destination, operation_id)?;
    copy_from_guest(
        backend,
        authentication,
        guest_source,
        &host_path_for_vbox(&partial),
        timeout,
    )
    .with_context(|| {
        format!(
            "artifact copy did not reach verification; partial file is quarantined at {}",
            partial.display()
        )
    })?;
    let actual_sha256 = sha256_file(&partial)?;
    if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
        bail!(
            "artifact hash mismatch; expected {expected_sha256}, got {actual_sha256}; partial file quarantined at {}",
            partial.display()
        );
    }
    let size_bytes = fs::metadata(&partial)?.len();
    commit_verified_artifact(&partial, destination)?;
    Ok((actual_sha256, size_bytes))
}

fn write_json_artifact_atomic(destination: &Path, value: &Value, operation_id: &str) -> Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow!("artifact destination has no parent directory"))?;
    fs::create_dir_all(parent)?;
    let partial = artifact_partial_path(destination, operation_id)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)
        .with_context(|| format!("failed to create artifact partial {}", partial.display()))?;
    serde_json::to_writer_pretty(&mut file, value).with_context(|| {
        format!(
            "artifact JSON serialization failed; partial file is quarantined at {}",
            partial.display()
        )
    })?;
    file.write_all(b"\n")?;
    file.flush()?;
    file.sync_all().with_context(|| {
        format!(
            "artifact flush failed; partial file is quarantined at {}",
            partial.display()
        )
    })?;
    drop(file);
    commit_verified_artifact(&partial, destination)
}

fn write_bytes_artifact_atomic(destination: &Path, value: &[u8], operation_id: &str) -> Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow!("artifact destination has no parent directory"))?;
    fs::create_dir_all(parent)?;
    let partial = artifact_partial_path(destination, operation_id)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)
        .with_context(|| format!("failed to create artifact partial {}", partial.display()))?;
    file.write_all(value)?;
    file.flush()?;
    file.sync_all().with_context(|| {
        format!(
            "artifact flush failed; partial file is quarantined at {}",
            partial.display()
        )
    })?;
    drop(file);
    commit_verified_artifact(&partial, destination)
}

fn guest_copy_error_is_retryable(error: &anyhow::Error) -> bool {
    hypervisor_error_kind(error) == Some(HypervisorErrorKind::GuestTransportNotReady)
}

fn install_agent_service(
    backend: &dyn HypervisorBackend,
    authentication: &GuestAuthentication<'_>,
    service_name: &str,
    guest_binary: &str,
) -> Result<()> {
    validate_identifier("service", service_name)?;
    let query = run_guest_process_checked(
        backend,
        authentication,
        r"C:\Windows\System32\sc.exe",
        &["query", service_name],
        Duration::from_secs(60),
        &[0, 1060],
    )?;
    if query.exit_code == 1060 {
        let binary_command = format!(r#""{guest_binary}" --service"#);
        run_guest_process_checked(
            backend,
            authentication,
            r"C:\Windows\System32\sc.exe",
            &[
                "create",
                service_name,
                "binPath=",
                &binary_command,
                "start=",
                "auto",
                "obj=",
                "LocalSystem",
                "DisplayName=",
                "WinBranch Agent",
            ],
            Duration::from_secs(60),
            &[0],
        )?;
    }
    run_guest_process_checked(
        backend,
        authentication,
        r"C:\Windows\System32\sc.exe",
        &["start", service_name],
        Duration::from_secs(60),
        &[0, 1056],
    )?;
    run_guest_process_checked(
        backend,
        authentication,
        r"C:\Windows\System32\sc.exe",
        &["query", service_name],
        Duration::from_secs(60),
        &[0],
    )?;
    Ok(())
}

fn wait_for_agent_service_running(
    backend: &dyn HypervisorBackend,
    authentication: &GuestAuthentication<'_>,
    service_name: &str,
    timeout: Duration,
) -> Result<()> {
    if service_name != "WinBranchAgent" {
        bail!("guest agent service_name must be WinBranchAgent");
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!("agent bootstrap deadline overflow"))?;
    let mut last_error = None;
    while Instant::now() < deadline {
        match run_guest_process_checked(
            backend,
            authentication,
            r"C:\Windows\System32\sc.exe",
            &["query", service_name],
            Duration::from_secs(15),
            &[0],
        ) {
            Ok(report) if report.stdout.contains("RUNNING") => return Ok(()),
            Ok(report) => {
                last_error = Some(anyhow!(
                    "service query succeeded but was not Running: {}",
                    report.stdout.trim()
                ));
            }
            Err(error) => last_error = Some(error),
        }
        thread::sleep(Duration::from_secs(2));
    }
    Err(last_error.unwrap_or_else(|| anyhow!("agent bootstrap task timed out")))
}

fn read_agent_response(path: &Path, expected_request_id: &str) -> Result<AgentResponse> {
    let body = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let response = parse_agent_response(&body, expected_request_id)?;
    if response.status != "success" {
        bail!(
            "agent operation failed: error={:?}, exit_code={:?}, stdout={:?}, stderr={:?}",
            response.error,
            response.exit_code,
            response.stdout,
            response.stderr
        );
    }
    let _execution_metadata = (response.changed, response.reboot_required);
    Ok(response)
}

fn parse_agent_response(body: &[u8], expected_request_id: &str) -> Result<AgentResponse> {
    let response: AgentResponse = serde_json::from_slice(body)?;
    if response.schema_version != 1 || response.request_id != expected_request_id {
        bail!("agent response protocol identity mismatch");
    }
    Ok(response)
}

fn ensure_agent_tls_material(
    workspace: &Path,
    project: &str,
    branch_id: &str,
) -> Result<AgentTlsMaterial> {
    let directory = workspace
        .join("state")
        .join("tls")
        .join(project)
        .join(branch_id);
    let files = [
        directory.join("ca.der"),
        directory.join("server-cert.der"),
        directory.join("server-key.der"),
        directory.join("client-cert.der"),
        directory.join("client-key.der"),
    ];
    let present = files.iter().filter(|path| path.is_file()).count();
    if present == files.len() {
        return load_agent_tls_material(&directory, "agent.winbranch.internal", None);
    }
    if present != 0 || directory.exists() && fs::read_dir(&directory)?.next().is_some() {
        bail!(
            "DRIFTED: partial agent mTLS material exists at {}; refusing to overwrite it",
            directory.display()
        );
    }
    fs::create_dir_all(&directory)?;

    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::CrlSign,
    ];
    let mut ca_name = DistinguishedName::new();
    ca_name.push(
        DnType::CommonName,
        format!("WinBranch {project}/{branch_id} agent CA"),
    );
    ca_params.distinguished_name = ca_name;
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate()?)?;

    let server_key = KeyPair::generate()?;
    let mut server_params = CertificateParams::new(vec!["agent.winbranch.internal".to_owned()])?;
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let mut server_name = DistinguishedName::new();
    server_name.push(DnType::CommonName, "WinBranch guest agent");
    server_params.distinguished_name = server_name;
    let server_certificate = server_params.signed_by(&server_key, &ca)?;

    let client_key = KeyPair::generate()?;
    let mut client_params = CertificateParams::new(Vec::<String>::new())?;
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let mut client_name = DistinguishedName::new();
    client_name.push(
        DnType::CommonName,
        format!("WinBranch host {project}/{branch_id}"),
    );
    client_params.distinguished_name = client_name;
    let client_certificate = client_params.signed_by(&client_key, &ca)?;

    write_new_file(&files[0], ca.der().as_ref())?;
    write_new_file(&files[1], server_certificate.der().as_ref())?;
    write_new_file(&files[2], &server_key.serialize_der())?;
    write_new_file(&files[3], client_certificate.der().as_ref())?;
    write_new_file(&files[4], &client_key.serialize_der())?;
    load_agent_tls_material(&directory, "agent.winbranch.internal", None)
}

fn write_new_file(path: &Path, body: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .with_context(|| format!("refusing to overwrite {}", path.display()))?;
    file.write_all(body)?;
    file.flush()?;
    Ok(())
}

fn load_agent_tls_material(
    directory: &Path,
    server_name: &str,
    expected: Option<&winbranch_state::BranchAgentTransportRecord>,
) -> Result<AgentTlsMaterial> {
    let material = AgentTlsMaterial {
        directory: directory.to_path_buf(),
        server_name: server_name.to_owned(),
        ca_certificate_sha256: sha256_file(&directory.join("ca.der"))?,
        server_certificate_sha256: sha256_file(&directory.join("server-cert.der"))?,
        server_private_key_sha256: sha256_file(&directory.join("server-key.der"))?,
        client_certificate_sha256: sha256_file(&directory.join("client-cert.der"))?,
    };
    let _client_key_sha256 = sha256_file(&directory.join("client-key.der"))?;
    if let Some(expected) = expected
        && (!expected.encrypted
            || expected.tls_server_name != material.server_name
            || !expected
                .ca_certificate_sha256
                .eq_ignore_ascii_case(&material.ca_certificate_sha256)
            || !expected
                .client_certificate_sha256
                .eq_ignore_ascii_case(&material.client_certificate_sha256))
    {
        bail!(
            "DRIFTED: host agent mTLS material does not match SQLite ownership metadata for {}/{}",
            expected.project_id,
            expected.branch_id
        );
    }
    Ok(material)
}

fn tls_material_for_transport(
    workspace: &Path,
    transport: &winbranch_state::BranchAgentTransportRecord,
) -> Result<AgentTlsMaterial> {
    let directory = workspace
        .join("state")
        .join("tls")
        .join(&transport.project_id)
        .join(&transport.branch_id);
    load_agent_tls_material(&directory, &transport.tls_server_name, Some(transport))
}

struct TcpAgentCallRequest<'a> {
    host_port: u16,
    token: &'a str,
    tls_material: &'a AgentTlsMaterial,
    operation: &'a str,
    args: Value,
    timeout: Duration,
    explicit_request_id: Option<&'a str>,
    cancel_requested: Option<&'a dyn Fn() -> Result<bool>>,
}

fn tcp_agent_call(request: TcpAgentCallRequest<'_>) -> Result<AgentResponse> {
    let TcpAgentCallRequest {
        host_port,
        token,
        tls_material,
        operation,
        args,
        timeout,
        explicit_request_id,
        cancel_requested,
    } = request;
    let request_id = explicit_request_id
        .map(str::to_owned)
        .unwrap_or_else(|| format!("tcp-{}", uuid::Uuid::new_v4().simple()));
    validate_agent_request_id(&request_id)?;
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host_port);
    let deadline = Instant::now() + timeout;
    let mut replay = false;
    let mut last_sequence = 0_u64;
    let mut cancel_sent = false;
    loop {
        if operation != "control.cancel"
            && !cancel_sent
            && cancel_requested.is_some_and(|check| check().unwrap_or(false))
        {
            let _ = tcp_agent_call(TcpAgentCallRequest {
                host_port,
                token,
                tls_material,
                operation: "control.cancel",
                args: json!({"request_id":request_id}),
                timeout: Duration::from_secs(30),
                explicit_request_id: None,
                cancel_requested: None,
            })?;
            cancel_sent = true;
        }
        if Instant::now() >= deadline {
            bail!(
                "agent mTLS operation {request_id} timed out after {} seconds",
                timeout.as_secs()
            );
        }
        let mut stream = connect_agent_tls(address, tls_material, deadline)?;
        let envelope = if replay {
            json!({
                "schema_version": 1,
                "token": token,
                "request": {
                    "schema_version": 1,
                    "request_id": format!("tcp-replay-{}", uuid::Uuid::new_v4().simple()),
                    "operation": "control.replay",
                    "args": {
                        "request_id": request_id,
                        "after_sequence": last_sequence,
                    },
                }
            })
        } else {
            json!({
                "schema_version": 1,
                "token": token,
                "request": {
                    "schema_version": 1,
                    "request_id": request_id,
                    "operation": operation,
                    "args": args,
                }
            })
        };
        stream.write_all(&serde_json::to_vec(&envelope)?)?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        let mut reader = BufReader::new(stream);
        loop {
            let mut line = String::new();
            let read = match reader.read_line(&mut line) {
                Ok(read) => read,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error.into()),
            };
            if read == 0 {
                break;
            }
            if line.len() > 1024 * 1024 {
                bail!("agent mTLS response frame exceeded 1 MiB");
            }
            let frame: Value = serde_json::from_str(&line)?;
            last_sequence =
                last_sequence.max(frame.get("sequence").and_then(Value::as_u64).unwrap_or(0));
            match frame.get("frame_type").and_then(Value::as_str) {
                Some("result") => {
                    let response: AgentResponse = serde_json::from_value(
                        frame
                            .get("response")
                            .cloned()
                            .ok_or_else(|| anyhow!("agent mTLS result omitted response"))?,
                    )?;
                    if response.schema_version != 1 || response.request_id != request_id {
                        bail!("agent mTLS response protocol identity mismatch");
                    }
                    if response.status != "success" {
                        bail!(
                            "agent mTLS operation failed: error={:?}, exit_code={:?}, stdout={:?}, stderr={:?}",
                            response.error,
                            response.exit_code,
                            response.stdout,
                            response.stderr
                        );
                    }
                    return Ok(response);
                }
                Some("replay_pending") => {
                    break;
                }
                Some("replay_missing") => {
                    bail!(
                        "agent journal for {request_id} is missing; refusing to replay or duplicate the operation"
                    );
                }
                _ => {}
            }
            if let (Some(kind), Some(message)) = (
                frame.get("kind").and_then(Value::as_str),
                frame.get("message").and_then(Value::as_str),
            ) {
                let event_request = frame
                    .get("request_id")
                    .and_then(Value::as_str)
                    .unwrap_or(&request_id);
                eprintln!("[agent:{event_request}:{kind}] {message}");
            }
        }
        replay = true;
        thread::sleep(Duration::from_millis(500));
    }
}

fn connect_agent_tls(
    address: SocketAddr,
    material: &AgentTlsMaterial,
    deadline: Instant,
) -> Result<StreamOwned<ClientConnection, TcpStream>> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let connect_timeout = remaining.min(Duration::from_secs(10));
    let stream = TcpStream::connect_timeout(&address, connect_timeout)
        .with_context(|| format!("agent mTLS endpoint {address} is unreachable"))?;
    stream.set_read_timeout(Some(remaining.min(Duration::from_secs(15))))?;
    stream.set_write_timeout(Some(remaining.min(Duration::from_secs(30))))?;
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(fs::read(material.ca_certificate())?))
        .map_err(|error| anyhow!("invalid agent CA certificate: {error}"))?;
    let tls = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(fs::read(
                material.client_certificate(),
            )?)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(fs::read(
                material.client_private_key(),
            )?)),
        )?;
    let server_name = ServerName::try_from(material.server_name.clone())?;
    let connection = ClientConnection::new(Arc::new(tls), server_name)?;
    Ok(StreamOwned::new(connection, stream))
}

fn print_new_agent_events(path: &Path, printed_bytes: usize) -> Result<usize> {
    let body = fs::read(path)?;
    let start = printed_bytes.min(body.len());
    let new = &body[start..];
    let complete = new
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |position| position + 1);
    for line in new[..complete].split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        if let Ok(event) = serde_json::from_slice::<Value>(line)
            && let (Some(kind), Some(message)) = (
                event.get("kind").and_then(Value::as_str),
                event.get("message").and_then(Value::as_str),
            )
        {
            let request_id = event
                .get("request_id")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            eprintln!("[agent:{request_id}:{kind}] {message}");
        }
    }
    Ok(start + complete)
}

fn sha256_string(value: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(value.as_bytes());
    hex::encode(digest.finalize())
}

fn validate_tcp_request_id(request_id: &str) -> Result<()> {
    if !request_id.starts_with("tcp-")
        || !request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        bail!("agent TCP request id is invalid");
    }
    Ok(())
}

fn validate_agent_request_id(request_id: &str) -> Result<()> {
    if request_id.is_empty()
        || request_id.len() > 100
        || !request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("agent request ID is not a safe bounded identifier");
    }
    Ok(())
}

fn validate_agent_binary_hash(
    response: AgentResponse,
    expected_sha256: &str,
) -> Result<AgentResponse> {
    let actual_sha256 = response
        .data
        .get("binary_sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("agent health did not report its binary_sha256"))?;
    if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
        bail!(
            "agent service binary drift: expected {}, got {}",
            expected_sha256,
            actual_sha256
        );
    }
    Ok(response)
}

fn json_values(value: &Value) -> Vec<Value> {
    match value {
        Value::Array(values) => values.clone(),
        Value::Object(_) => vec![value.clone()],
        _ => Vec::new(),
    }
}

fn inventory_driver(inventory: &Value, service_name: &str) -> Result<Value> {
    let drivers = inventory
        .get("system_drivers")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("driver inventory omitted system_drivers"))?;
    let matches = drivers
        .iter()
        .filter(|driver| {
            driver
                .get("service_name")
                .and_then(Value::as_str)
                .is_some_and(|name| name.eq_ignore_ascii_case(service_name))
        })
        .cloned()
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [driver] => Ok(driver.clone()),
        [] => bail!("driver service {service_name:?} is absent from inventory"),
        _ => bail!("driver service {service_name:?} is ambiguous in inventory"),
    }
}

fn inventory_driver_inf(driver: &Value) -> Result<String> {
    let mut names = json_values(driver.get("devices").unwrap_or(&Value::Null))
        .into_iter()
        .filter_map(|device| {
            device
                .get("inf_name")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>();
    names.sort_by_key(|name| name.to_ascii_lowercase());
    names.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
    match names.as_slice() {
        [name] => {
            validate_identifier("driver INF", name)?;
            if !name.to_ascii_lowercase().ends_with(".inf") {
                bail!("driver inventory returned a non-INF package name: {name:?}");
            }
            Ok(name.clone())
        }
        [] => bail!("driver service has no correlated Driver Store INF"),
        _ => bail!("driver service maps to multiple Driver Store INFs: {names:?}"),
    }
}

fn safe_artifact_relative_path(value: &str) -> Result<PathBuf> {
    if value.is_empty() || value.len() > 1024 {
        bail!("artifact relative path is empty or too long");
    }
    let path = Path::new(value);
    if path.is_absolute()
        || !path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        bail!("artifact path must be a normal relative path: {value:?}");
    }
    Ok(path.to_path_buf())
}

#[derive(Debug)]
struct HostExchangePlan {
    root: PathBuf,
    kind: &'static str,
    directories: Vec<String>,
    files: Vec<HostExchangeFile>,
}

#[derive(Debug)]
struct HostExchangeFile {
    relative_path: String,
    host_path: PathBuf,
    size_bytes: u64,
    sha256: String,
}

#[derive(Debug)]
struct PayloadExecutionResult {
    status: &'static str,
    termination_kind: &'static str,
    exit_code: Option<u32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    execution_identity: String,
    process_id: Option<u32>,
    transport_evidence: Value,
}

struct PayloadProcessRequest<'a, 'credential> {
    backend: &'a dyn HypervisorBackend,
    authentication: &'a GuestAuthentication<'credential>,
    plan: &'a PayloadRunPlan,
    payload_root_relative: &'a str,
    entry_relative_path: &'a str,
    operation_id: &'a str,
    agent_request_id: Option<&'a str>,
}

struct PayloadRecoveryOutcome {
    status: String,
    termination_kind: String,
    exit_code: Option<u32>,
    result: Value,
    warnings: Vec<String>,
    stdout_artifact: Option<ArtifactRecord>,
    stderr_artifact: Option<ArtifactRecord>,
}

fn payload_entry_working_directory(guest_root: &str, entry_relative_path: &str) -> Result<String> {
    let normalized = normalize_exchange_relative(entry_relative_path)?;
    let parent = normalized
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .unwrap_or_default();
    if parent.is_empty() {
        Ok(guest_root.to_owned())
    } else {
        Ok(format!(r"{guest_root}\{}", parent.replace('/', r"\")))
    }
}

fn payload_output_preview(value: &[u8]) -> String {
    const PREVIEW_BYTES: usize = 4 * 1024;
    String::from_utf8_lossy(&value[..value.len().min(PREVIEW_BYTES)]).into_owned()
}

fn payload_agent_termination(data: &Value) -> Result<(&'static str, &'static str)> {
    let termination_kind = data
        .get("termination_kind")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("agent payload result omitted termination_kind"))?;
    let timed_out = data
        .get("timed_out")
        .and_then(Value::as_bool)
        .ok_or_else(|| anyhow!("agent payload result omitted timed_out"))?;
    match (termination_kind, timed_out) {
        ("EXITED", false) => {
            if data.get("exit_code").and_then(Value::as_u64).is_none() {
                bail!("agent payload EXITED result omitted an unsigned exit_code");
            }
            Ok(("EXITED", "EXITED"))
        }
        ("TIMED_OUT", true) => Ok(("TIMED_OUT", "TIMED_OUT")),
        ("TERMINATED", false) => Ok(("FAILED", "TERMINATED")),
        _ => bail!(
            "agent payload termination evidence is inconsistent: termination_kind={termination_kind:?}, timed_out={timed_out}"
        ),
    }
}

fn write_external_bytes_atomic(root: &Path, name: &str, body: &[u8]) -> Result<PathBuf> {
    if !root.is_absolute()
        || name.is_empty()
        || name.len() > 240
        || name.contains(['\\', '/'])
        || name == "."
        || name == ".."
    {
        bail!("external payload evidence requires an absolute root and a safe file name");
    }
    let root = fs::canonicalize(root)
        .with_context(|| format!("failed to resolve result root {}", root.display()))?;
    let destination = root.join(name);
    ensure_host_existing_ancestors_no_reparse(&destination)?;
    if destination.exists() {
        bail!(
            "external payload evidence already exists: {}",
            destination.display()
        );
    }
    let temporary = root.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)?;
    file.write_all(body)?;
    file.flush()?;
    file.sync_all()?;
    fs::rename(&temporary, &destination)?;
    Ok(destination)
}

fn normalize_payload_name(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 240 {
        bail!("USAGE_ERROR: --name must contain 1 to 240 characters");
    }
    let normalized = normalize_exchange_relative(value)?;
    if normalized.contains('/') {
        bail!("USAGE_ERROR: --name must be one safe Windows filename component");
    }
    Ok(normalized)
}

fn validate_payload_argv(argv: &[String]) -> Result<()> {
    if argv.len() > 256 {
        bail!("USAGE_ERROR: no more than 256 --arg values are allowed");
    }
    if argv
        .iter()
        .any(|argument| argument.len() > 32_767 || argument.contains('\0'))
    {
        bail!("USAGE_ERROR: payload arguments must be at most 32767 bytes and contain no NUL");
    }
    Ok(())
}

fn payload_manifest_from_transfer(
    payload_root_relative: &str,
    transfer: &BranchFileTransferReport,
) -> Result<Value> {
    let root = format!("{}/", normalize_exchange_relative(payload_root_relative)?);
    let mut files = transfer
        .files
        .iter()
        .map(|file| {
            let path = normalize_exchange_relative(&file.guest_relative_path)?;
            let relative_path = path.strip_prefix(&root).ok_or_else(|| {
                anyhow!(
                    "staged payload file {:?} escaped payload root {:?}",
                    file.guest_relative_path,
                    payload_root_relative
                )
            })?;
            let relative_path = normalize_exchange_relative(relative_path)?;
            Ok(json!({
                "relative_path":relative_path,
                "size_bytes":file.size_bytes,
                "sha256":file.sha256.to_ascii_lowercase(),
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    files.sort_by(|left, right| {
        left.get("relative_path")
            .and_then(Value::as_str)
            .cmp(&right.get("relative_path").and_then(Value::as_str))
    });
    if files.is_empty() {
        bail!("PAYLOAD_EMPTY: staged payload manifest contains no files");
    }
    Ok(json!({"schema_version":1,"files":files}))
}

fn payload_manifest_from_inspection(inspection: &ExchangeInspection) -> Result<Value> {
    if inspection.kind != "directory" {
        bail!("PAYLOAD_CONTENT_DRIFT: payload root is no longer a directory");
    }
    let mut files = inspection
        .files
        .iter()
        .map(|file| {
            let relative_path = normalize_exchange_relative(&file.relative_path)?;
            Ok(json!({
                "relative_path":relative_path,
                "size_bytes":file.size_bytes,
                "sha256":file.sha256.to_ascii_lowercase(),
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    files.sort_by(|left, right| {
        left.get("relative_path")
            .and_then(Value::as_str)
            .cmp(&right.get("relative_path").and_then(Value::as_str))
    });
    if files.is_empty() {
        bail!("PAYLOAD_CONTENT_DRIFT: payload root contains no regular files");
    }
    Ok(json!({"schema_version":1,"files":files}))
}

fn signed_exit_code_to_u32(code: i32) -> u32 {
    u32::from_ne_bytes(code.to_ne_bytes())
}

fn ensure_file_exchange_branch_state(state: NativeBranchState) -> Result<()> {
    if matches!(
        state,
        NativeBranchState::Ready | NativeBranchState::Failed | NativeBranchState::NeedsUserAction
    ) {
        return Ok(());
    }
    bail!(
        "branch file exchange is allowed only for READY, FAILED, or NEEDS_USER_ACTION branches; current state is {state}"
    )
}

fn build_host_source_plan(workspace: &Path, source: &Path) -> Result<HostExchangePlan> {
    let candidate = if source.is_absolute() {
        source.to_path_buf()
    } else {
        workspace.join(source)
    };
    ensure_host_existing_ancestors_no_reparse(&candidate)?;
    let root = fs::canonicalize(&candidate)
        .with_context(|| format!("failed to canonicalize host source {}", candidate.display()))?;
    let metadata = fs::symlink_metadata(&root)?;
    reject_host_reparse(&root, &metadata)?;
    if metadata.is_file() {
        if metadata.len() > MAX_EXCHANGE_BYTES {
            bail!("host source exceeds the {MAX_EXCHANGE_BYTES} byte safety limit");
        }
        return Ok(HostExchangePlan {
            root: root.clone(),
            kind: "file",
            directories: Vec::new(),
            files: vec![HostExchangeFile {
                relative_path: String::new(),
                host_path: root.clone(),
                size_bytes: metadata.len(),
                sha256: sha256_file(&root)?,
            }],
        });
    }
    if !metadata.is_dir() {
        bail!("host source must be a regular file or directory");
    }
    let mut plan = HostExchangePlan {
        root: root.clone(),
        kind: "directory",
        directories: vec![String::new()],
        files: Vec::new(),
    };
    let mut total_size = 0_u64;
    walk_host_source(&root, &root, &mut plan, &mut total_size)?;
    Ok(plan)
}

fn walk_host_source(
    source_root: &Path,
    directory: &Path,
    plan: &mut HostExchangePlan,
    total_size: &mut u64,
) -> Result<()> {
    let mut entries = fs::read_dir(directory)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        if plan.files.len() + plan.directories.len() >= MAX_EXCHANGE_FILES {
            bail!("host source exceeds the {MAX_EXCHANGE_FILES} entry safety limit");
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        reject_host_reparse(&path, &metadata)?;
        let relative = path
            .strip_prefix(source_root)
            .context("host source path escaped its selected root")?;
        let relative = safe_exchange_manifest_relative(&path_to_forward_slashes(relative), false)?;
        let relative = path_to_forward_slashes(&relative);
        if metadata.is_dir() {
            plan.directories.push(relative);
            walk_host_source(source_root, &path, plan, total_size)?;
        } else if metadata.is_file() {
            *total_size = total_size
                .checked_add(metadata.len())
                .ok_or_else(|| anyhow!("host source byte count overflow"))?;
            if *total_size > MAX_EXCHANGE_BYTES {
                bail!("host source exceeds the {MAX_EXCHANGE_BYTES} byte safety limit");
            }
            plan.files.push(HostExchangeFile {
                relative_path: relative,
                host_path: path.clone(),
                size_bytes: metadata.len(),
                sha256: sha256_file(&path)?,
            });
        } else {
            bail!("unsupported host filesystem entry: {}", path.display());
        }
    }
    Ok(())
}

fn normalize_exchange_relative(value: &str) -> Result<String> {
    let path = safe_exchange_manifest_relative(value, false)?;
    Ok(path_to_forward_slashes(&path))
}

fn safe_exchange_manifest_relative(value: &str, allow_empty: bool) -> Result<PathBuf> {
    if value.is_empty() {
        if allow_empty {
            return Ok(PathBuf::new());
        }
        bail!("exchange path must not be empty");
    }
    if value.len() > 1024 || value.starts_with(['\\', '/']) {
        bail!("exchange path must be a relative guest path");
    }
    let parts = value.split(['\\', '/']).collect::<Vec<_>>();
    if parts.is_empty()
        || parts.len() > 32
        || parts.iter().any(|part| !valid_exchange_component(part))
    {
        bail!("exchange path contains an unsafe Windows component: {value:?}");
    }
    let mut result = PathBuf::new();
    for part in parts {
        result.push(part);
    }
    Ok(result)
}

fn valid_exchange_component(value: &str) -> bool {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.len() > 240
        || value.ends_with([' ', '.'])
        || value
            .chars()
            .any(|character| character.is_control() || r#"<>:"/\|?*"#.contains(character))
    {
        return false;
    }
    let stem = value
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !(stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0')
}

fn join_exchange_relative(parent: &str, child: &str) -> Result<String> {
    let parent = normalize_exchange_relative(parent)?;
    let child = normalize_exchange_relative(child)?;
    normalize_exchange_relative(&format!("{parent}/{child}"))
}

fn exchange_upload_temporary(destination: &str) -> String {
    let temporary_name = format!(".winbranch-upload-{}.tmp", uuid::Uuid::new_v4().simple());
    destination
        .rsplit_once('/')
        .map_or(temporary_name.clone(), |(parent, _)| {
            format!("{parent}/{temporary_name}")
        })
}

fn exchange_guest_root(project: &str, branch: &str) -> Result<String> {
    validate_identifier("project", project)?;
    validate_identifier("branch", branch)?;
    Ok(format!(
        r"C:\ProgramData\WinBranch\exchange\{project}\{branch}"
    ))
}

fn exchange_guest_path(project: &str, branch: &str, relative: &str) -> Result<String> {
    let relative = normalize_exchange_relative(relative)?.replace('/', r"\");
    Ok(format!(
        "{}\\{relative}",
        exchange_guest_root(project, branch)?
    ))
}

fn validate_exchange_inspection(
    project: &str,
    branch: &str,
    requested_relative: &str,
    inspection: &ExchangeInspection,
) -> Result<()> {
    let expected_root = exchange_guest_root(project, branch)?;
    let expected_path = exchange_guest_path(project, branch, requested_relative)?;
    if !inspection
        .exchange_root
        .eq_ignore_ascii_case(&expected_root)
        || !inspection.guest_path.eq_ignore_ascii_case(&expected_path)
        || normalize_exchange_relative(&inspection.requested_relative_path)?
            != normalize_exchange_relative(requested_relative)?
    {
        bail!("agent exchange manifest path drift was detected");
    }
    for directory in &inspection.directories {
        safe_exchange_manifest_relative(directory, true)?;
    }
    for file in &inspection.files {
        let relative =
            safe_exchange_manifest_relative(&file.relative_path, inspection.kind == "file")?;
        let expected_file = if inspection.kind == "file" {
            expected_path.clone()
        } else {
            exchange_guest_path(
                project,
                branch,
                &join_exchange_relative(requested_relative, &path_to_forward_slashes(&relative))?,
            )?
        };
        if !file.guest_path.eq_ignore_ascii_case(&expected_file)
            || file.sha256.len() != 64
            || !file.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("agent exchange file manifest failed path/hash validation");
        }
    }
    let total = inspection.files.iter().try_fold(0_u64, |total, file| {
        total
            .checked_add(file.size_bytes)
            .ok_or_else(|| anyhow!("exchange manifest byte count overflow"))
    })?;
    if total != inspection.total_size_bytes {
        bail!("agent exchange manifest total size does not match its files");
    }
    Ok(())
}

fn resolve_host_destination(workspace: &Path, destination: &Path) -> PathBuf {
    if destination.is_absolute() {
        destination.to_path_buf()
    } else {
        workspace.join(destination)
    }
}

fn prepare_host_directory_destination(path: &Path, create: bool) -> Result<()> {
    ensure_host_existing_ancestors_no_reparse(path)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            reject_host_reparse(path, &metadata)?;
            if !metadata.is_dir() {
                bail!("host destination is not a directory: {}", path.display());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound && create => {
            fs::create_dir_all(path)?;
            ensure_host_existing_ancestors_no_reparse(path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => bail!(
            "host destination directory is missing; pass --create-dirs to create it: {}",
            path.display()
        ),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn prepare_host_file_destination(path: &Path, create: bool, overwrite: bool) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("host destination file has no parent directory"))?;
    prepare_host_directory_destination(parent, create)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            reject_host_reparse(path, &metadata)?;
            if !metadata.is_file() {
                bail!("host destination is not a regular file: {}", path.display());
            }
            if !overwrite {
                bail!(
                    "host destination exists; pass --overwrite to replace it: {}",
                    path.display()
                );
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn copy_guest_file_verified(
    backend: &dyn HypervisorBackend,
    authentication: &GuestAuthentication<'_>,
    guest_source: &str,
    host_destination: &Path,
    expected: &ExchangeInspectionFile,
) -> Result<()> {
    let parent = host_destination
        .parent()
        .ok_or_else(|| anyhow!("host destination file has no parent directory"))?;
    let temporary = parent.join(format!(
        ".winbranch-download-{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    if temporary.exists() {
        bail!("temporary download path unexpectedly exists");
    }
    let copy_result = copy_from_guest(
        backend,
        authentication,
        guest_source,
        &host_path_for_vbox(&temporary),
        Duration::from_secs(300),
    );
    if let Err(error) = copy_result {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    let actual_size = fs::metadata(&temporary)?.len();
    let actual_sha256 = sha256_file(&temporary)?;
    if actual_size != expected.size_bytes || !actual_sha256.eq_ignore_ascii_case(&expected.sha256) {
        fs::remove_file(&temporary)?;
        bail!(
            "downloaded exchange file hash/size mismatch: expected {} bytes/{}, got {} bytes/{}",
            expected.size_bytes,
            expected.sha256,
            actual_size,
            actual_sha256
        );
    }
    let backup = if host_destination.exists() {
        let backup = parent.join(format!(
            ".winbranch-download-backup-{}.tmp",
            uuid::Uuid::new_v4().simple()
        ));
        fs::rename(host_destination, &backup)?;
        Some(backup)
    } else {
        None
    };
    if let Err(error) = fs::rename(&temporary, host_destination) {
        if let Some(backup) = backup.as_ref() {
            let _ = fs::rename(backup, host_destination);
        }
        return Err(error).with_context(|| {
            format!(
                "failed to commit verified download to {}",
                host_destination.display()
            )
        });
    }
    if let Some(backup) = backup {
        fs::remove_file(backup)?;
    }
    Ok(())
}

fn copy_guest_payload_output(
    workspace: &Path,
    backend: &dyn HypervisorBackend,
    authentication: &GuestAuthentication<'_>,
    request_id: &str,
    stream: &str,
    evidence: &Value,
) -> Result<Vec<u8>> {
    validate_agent_request_id(request_id)?;
    if !matches!(stream, "stdout" | "stderr") {
        bail!("payload output stream is not supported");
    }
    let path_field = format!("{stream}_guest_path");
    let size_field = format!("{stream}_size_bytes");
    let hash_field = format!("{stream}_sha256");
    let guest_path = evidence
        .get(&path_field)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("agent payload result omitted {path_field}"))?;
    let expected_guest_path = format!(r"C:\ProgramData\WinBranch\outbox\{request_id}.{stream}.bin");
    if !guest_path.eq_ignore_ascii_case(&expected_guest_path) {
        bail!("PAYLOAD_OUTPUT_PATH_DRIFT: expected {expected_guest_path:?}, got {guest_path:?}");
    }
    let expected_size = evidence
        .get(&size_field)
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("agent payload result omitted {size_field}"))?;
    if expected_size > MAX_PAYLOAD_CAPTURE_BYTES {
        bail!("payload {stream} evidence exceeded the 8 MiB capture contract");
    }
    let expected_sha256 = evidence
        .get(&hash_field)
        .and_then(Value::as_str)
        .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| anyhow!("agent payload result omitted valid {hash_field}"))?;
    let directory = workspace
        .join("state")
        .join("staging")
        .join(format!("payload-output-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&directory)?;
    let host_path = directory.join(format!("{stream}.bin"));
    let copied = copy_from_guest(
        backend,
        authentication,
        guest_path,
        &host_path_for_vbox(&host_path),
        Duration::from_secs(300),
    );
    if let Err(error) = copied {
        let _ = fs::remove_dir_all(&directory);
        return Err(error);
    }
    let bytes = fs::read(&host_path)?;
    let actual_sha256 = hex::encode(Sha256::digest(&bytes));
    let _ = fs::remove_dir_all(&directory);
    if bytes.len() as u64 != expected_size || !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
        bail!(
            "PAYLOAD_OUTPUT_HASH_MISMATCH: {stream} expected {expected_size} bytes/{expected_sha256}, got {} bytes/{actual_sha256}",
            bytes.len()
        );
    }
    Ok(bytes)
}

fn ensure_host_existing_ancestors_no_reparse(path: &Path) -> Result<()> {
    // Building a Windows path one component at a time first produces the bare
    // `C:` prefix. `symlink_metadata("C:")` is drive-current-directory syntax
    // and may return ERROR_INVALID_FUNCTION. Walking complete ancestors keeps
    // every inspected path rooted and preserves the reparse-point gate.
    for current in path
        .ancestors()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .filter(|ancestor| !ancestor.as_os_str().is_empty())
    {
        match fs::symlink_metadata(current) {
            Ok(metadata) => reject_host_reparse(current, &metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn reject_host_reparse(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    #[cfg(windows)]
    let is_reparse = metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    #[cfg(not(windows))]
    let is_reparse = metadata.file_type().is_symlink();
    if is_reparse || metadata.file_type().is_symlink() {
        bail!(
            "host symbolic links and reparse points are not allowed in file exchange: {}",
            path.display()
        );
    }
    Ok(())
}

fn path_to_forward_slashes(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn is_allowed_system_artifact(relative: &str) -> bool {
    matches!(
        relative,
        "system/windows-version.json"
            | "system/hotfixes.json"
            | "system/packages.txt"
            | "debug/bcd-state.txt"
            | "logs/setupapi.dev.log"
    )
}

fn candidate_size_bytes(candidate: &Value) -> Result<u64> {
    candidate
        .get("SizeInBytes")
        .or_else(|| candidate.get("size_bytes"))
        .and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        })
        .filter(|size| *size > 0)
        .ok_or_else(|| anyhow!("selected KB candidate has no valid SizeInBytes"))
}

fn required_kb_prerequisite(requested_kb: &str, identity: &Value) -> Option<&'static str> {
    let caption = identity
        .get("caption")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let release = identity_release(identity).unwrap_or_default();
    let build = identity
        .get("build")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<u32>().ok());
    let ubr = identity.get("ubr").and_then(Value::as_u64);
    if requested_kb.eq_ignore_ascii_case("KB5008212")
        && caption.to_ascii_lowercase().contains("windows 10")
        && release.eq_ignore_ascii_case("2004")
        && build == Some(19041)
        && ubr.is_some_and(|value| value < 985)
    {
        Some(WINDOWS_10_2004_STANDALONE_SSU)
    } else {
        None
    }
}

fn identity_release(identity: &Value) -> Option<&str> {
    identity
        .get("display_version")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            identity
                .get("release_id")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
        })
}

fn identity_string(identity: &Value, key: &str) -> Option<String> {
    identity
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn identity_u32(identity: &Value, key: &str) -> Option<u32> {
    identity.get(key).and_then(|value| {
        value
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .or_else(|| Value::as_str(value).and_then(|value| value.parse::<u32>().ok()))
    })
}

fn identity_u64(identity: &Value, key: &str) -> Option<u64> {
    identity.get(key).and_then(|value| {
        value
            .as_u64()
            .or_else(|| Value::as_str(value).and_then(|value| value.parse::<u64>().ok()))
    })
}

fn windows_family(caption: &str) -> Option<String> {
    let lower = caption.to_ascii_lowercase();
    if lower.contains("windows 11") {
        return Some("Windows 11".to_owned());
    }
    if lower.contains("windows 10") {
        return Some("Windows 10".to_owned());
    }
    if lower.contains("windows server") {
        let year = caption
            .split(|character: char| !character.is_ascii_alphanumeric())
            .find(|token| {
                token.len() == 4
                    && token
                        .parse::<u16>()
                        .is_ok_and(|year| (2010..=2099).contains(&year))
            });
        return Some(year.map_or_else(
            || "Windows Server".to_owned(),
            |year| format!("Windows Server {year}"),
        ));
    }
    None
}

fn windows_architecture(value: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    if lower.contains("arm64") || lower.contains("aarch64") {
        Some("arm64".to_owned())
    } else if lower.contains("64-bit") || lower.contains("x64") || lower.contains("amd64") {
        Some("x64".to_owned())
    } else if lower.contains("32-bit") || lower == "x86" || lower.contains("x86-based") {
        Some("x86".to_owned())
    } else {
        None
    }
}

fn expected_client_release(family: &str, build: u32) -> Option<&'static str> {
    match (family, build) {
        ("Windows 11", 22_000) => Some("21H2"),
        ("Windows 11", 22_621) => Some("22H2"),
        ("Windows 11", 22_631) => Some("23H2"),
        ("Windows 11", 26_100) => Some("24H2"),
        ("Windows 11", 26_200) => Some("25H2"),
        ("Windows 10", 19_041) => Some("2004"),
        ("Windows 10", 19_042) => Some("20H2"),
        ("Windows 10", 19_043) => Some("21H1"),
        ("Windows 10", 19_044) => Some("21H2"),
        ("Windows 10", 19_045) => Some("22H2"),
        _ => None,
    }
}

pub(crate) fn windows_identity_profile(identity: &Value) -> WindowsIdentityProfile {
    let caption = identity_string(identity, "caption");
    let family = caption.as_deref().and_then(windows_family);
    let release = identity_release(identity).map(str::to_owned);
    let build =
        identity_u32(identity, "build").or_else(|| identity_u32(identity, "current_build_number"));
    let ubr = identity_u64(identity, "ubr");
    let architecture = identity_string(identity, "architecture")
        .as_deref()
        .and_then(windows_architecture);
    let edition = identity_string(identity, "edition_id");
    let installation_type = identity_string(identity, "installation_type");
    let mut warnings = Vec::new();
    let mut inconsistent = false;
    if let (Some(family), Some(build), Some(release)) =
        (family.as_deref(), build, release.as_deref())
        && let Some(expected) = expected_client_release(family, build)
        && !expected.eq_ignore_ascii_case(release)
    {
        inconsistent = true;
        warnings.push(format!(
            "DisplayVersion {release} conflicts with the known {family} build {build} release {expected}"
        ));
    }
    if family.as_deref() == Some("Windows 11")
        && identity_string(identity, "product_name")
            .is_some_and(|value| value.to_ascii_lowercase().contains("windows 10"))
    {
        warnings.push(
            "ProductName reports the legacy Windows 10 value; Caption and build are authoritative for Windows 11"
                .to_owned(),
        );
    }
    if family.is_none() {
        warnings.push("Windows family could not be determined from Caption".to_owned());
    }
    if architecture.is_none() {
        warnings.push("architecture could not be normalized to x64, arm64, or x86".to_owned());
    }
    if build.is_none() {
        warnings.push("Windows build number is missing or malformed".to_owned());
    }
    if family
        .as_deref()
        .is_some_and(|family| family == "Windows 10" || family == "Windows 11")
        && release.is_none()
    {
        warnings.push("Windows client DisplayVersion/ReleaseId is missing".to_owned());
    }
    let incomplete = family.is_none()
        || architecture.is_none()
        || build.is_none()
        || (family
            .as_deref()
            .is_some_and(|family| family == "Windows 10" || family == "Windows 11")
            && release.is_none());
    let consistency = if inconsistent {
        "INCONSISTENT"
    } else if incomplete {
        "INCOMPLETE"
    } else {
        "CONSISTENT"
    }
    .to_owned();
    let full_build =
        build.map(|build| ubr.map_or_else(|| build.to_string(), |ubr| format!("{build}.{ubr}")));
    WindowsIdentityProfile {
        family,
        release,
        build,
        ubr,
        full_build,
        architecture,
        edition,
        installation_type,
        caption,
        consistency,
        warnings,
    }
}

fn candidate_architecture(title: &str) -> Option<&'static str> {
    let title = title.to_ascii_lowercase();
    if title.contains("arm64-based") || title.contains("arm64") {
        Some("arm64")
    } else if title.contains("x64-based") || title.contains("amd64") || title.contains(" x64") {
        Some("x64")
    } else if title.contains("x86-based") || title.contains(" x86") {
        Some("x86")
    } else {
        None
    }
}

fn candidate_windows_release(title: &str) -> Option<String> {
    let lower = title.to_ascii_lowercase();
    let rest = lower.split_once(" version ")?.1;
    rest.split(|character: char| !character.is_ascii_alphanumeric())
        .find(|token| !token.is_empty())
        .map(str::to_owned)
}

fn kb_candidate_guid(candidate: &Value) -> Option<&str> {
    candidate
        .get("Guid")
        .or_else(|| candidate.get("guid"))
        .and_then(Value::as_str)
        .filter(|guid| uuid::Uuid::parse_str(guid).is_ok())
}

fn find_kb_candidate(candidates: &[Value], requested_guid: &str) -> Option<Value> {
    let requested = uuid::Uuid::parse_str(requested_guid).ok()?;
    candidates.iter().find_map(|candidate| {
        let guid = kb_candidate_guid(candidate)?;
        (uuid::Uuid::parse_str(guid).ok()? == requested).then(|| candidate.clone())
    })
}

fn kb_approval_fingerprint(
    requested_kb: &str,
    recipe_hash: &str,
    identity: &Value,
    candidates: &[Value],
) -> Result<String> {
    let identity = json!({
        "caption": identity.get("caption"),
        "version": identity.get("version"),
        "build": identity.get("build"),
        "ubr": identity.get("ubr"),
        "architecture": identity.get("architecture"),
        "display_version": identity.get("display_version"),
        "release_id": identity.get("release_id"),
        "edition_id": identity.get("edition_id"),
        "composition_edition_id": identity.get("composition_edition_id"),
        "installation_type": identity.get("installation_type"),
        "product_name": identity.get("product_name"),
    });
    let mut candidates = candidates.to_vec();
    candidates.sort_by(|left, right| {
        let left_guid = kb_candidate_guid(left)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let right_guid = kb_candidate_guid(right)
            .unwrap_or_default()
            .to_ascii_lowercase();
        left_guid
            .cmp(&right_guid)
            .then_with(|| left.to_string().cmp(&right.to_string()))
    });
    Ok(content_hash(&json!({
        "contract": "winbranch-kb-approval-v1",
        "requested_kb": requested_kb.to_ascii_uppercase(),
        "recipe_hash": recipe_hash,
        "identity": identity,
        "candidates": candidates,
    }))?)
}

fn valid_kb_decision<'a>(kb_state: &'a Value, fingerprint: &str) -> Option<&'a Value> {
    let decision = kb_state.get("decision")?;
    decision
        .get("fingerprint")
        .and_then(Value::as_str)
        .is_some_and(|stored| stored == fingerprint)
        .then_some(decision)
}

fn valid_kb_rejections(kb_state: &Value, fingerprint: &str) -> Vec<Value> {
    valid_kb_decision(kb_state, fingerprint)
        .and_then(|decision| decision.get("rejections"))
        .map(json_values)
        .unwrap_or_default()
}

fn ensure_branch_invocation_allowed(
    invocation: BranchInvocation,
    was_registered: bool,
    state: NativeBranchState,
    project: &str,
    branch_id: &str,
) -> Result<()> {
    if invocation == BranchInvocation::Create && was_registered && state != NativeBranchState::Ready
    {
        bail!(
            "BRANCH_RESUME_REQUIRED: branch {project}/{branch_id} already exists with lifecycle {state}; branch create will not implicitly resume an incomplete branch. Run `winbranch branch resume {branch_id} --project {project}`. No VM or guest side effect was started"
        );
    }
    Ok(())
}

fn kb_candidate_next_actions(project: &str, branch_id: &str, status: &str) -> Vec<String> {
    let mut actions = vec![format!(
        "winbranch kb candidates --branch {branch_id} --project {project}"
    )];
    if matches!(status, "NEEDS_USER_ACTION" | "USER_SELECTED") {
        actions.push(format!(
            "winbranch kb select --branch {branch_id} --guid <GUID> --project {project}"
        ));
        actions.push(format!(
            "winbranch kb reject --branch {branch_id} --guid <GUID> --reason <TEXT> --project {project}"
        ));
        actions.push(format!(
            "winbranch branch resume {branch_id} --project {project}"
        ));
    }
    actions
}

fn select_kb_candidate(
    requested_kb: &str,
    identity: &Value,
    candidates: &[Value],
    servicing_stack: bool,
) -> KbCandidateSelection {
    let requested = requested_kb.to_ascii_lowercase();
    let profile = windows_identity_profile(identity);
    let mut eligible = Vec::new();
    let mut evaluations = Vec::with_capacity(candidates.len());
    let mut seen_guids = Vec::<String>::new();
    for candidate in candidates {
        let title = candidate
            .get("Title")
            .or_else(|| candidate.get("title"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let title_lower = title.to_ascii_lowercase();
        let mut reasons = Vec::new();
        if title.is_empty() {
            reasons.push("candidate title is missing".to_owned());
        }
        if servicing_stack != title_lower.contains("servicing stack update") {
            reasons.push(if servicing_stack {
                "candidate is not a Servicing Stack Update".to_owned()
            } else {
                "candidate is a Servicing Stack Update, not the requested package type".to_owned()
            });
        }
        if !title_lower.contains(&requested) {
            reasons.push(format!("title does not contain requested {requested_kb}"));
        }
        for (needle, reason) in [
            (
                "dynamic cumulative update",
                "dynamic update packages are excluded",
            ),
            ("preview", "preview packages are excluded"),
            (".net", ".NET packages are excluded"),
            (
                "enablement package",
                "enablement packages require an explicit prerequisite policy",
            ),
        ] {
            if title_lower.contains(needle) {
                reasons.push(reason.to_owned());
            }
        }
        match (
            profile.architecture.as_deref(),
            candidate_architecture(title),
        ) {
            (Some(expected), Some(actual)) if expected != actual => reasons.push(format!(
                "architecture mismatch: guest is {expected}, candidate is {actual}"
            )),
            (None, _) => reasons.push("guest architecture is unknown".to_owned()),
            (_, None) => {
                reasons.push("candidate architecture is not declared in its title".to_owned())
            }
            _ => {}
        }
        match profile.family.as_deref() {
            Some(family) => {
                let family_lower = family.to_ascii_lowercase();
                if !title_lower.contains(&family_lower) {
                    reasons.push(format!(
                        "OS family mismatch: guest is {family}, candidate title is {title:?}"
                    ));
                }
                let products = candidate
                    .get("Products")
                    .or_else(|| candidate.get("products"))
                    .map(value_search_text)
                    .unwrap_or_default();
                if !products.is_empty() && !products.contains(&family_lower) {
                    reasons.push(format!(
                        "catalog Products does not contain guest family {family}: {products:?}"
                    ));
                }
                if family == "Windows 10" || family == "Windows 11" {
                    match (profile.release.as_deref(), candidate_windows_release(title)) {
                        (Some(expected), Some(actual))
                            if !expected.eq_ignore_ascii_case(&actual) =>
                        {
                            reasons.push(format!(
                                "release mismatch: guest is {expected}, candidate is {actual}"
                            ));
                        }
                        (None, _) => reasons.push("guest Windows release is unknown".to_owned()),
                        (_, None) => reasons.push(
                            "candidate title does not declare a Windows Version release".to_owned(),
                        ),
                        _ => {}
                    }
                }
            }
            None => reasons.push("guest Windows family is unknown".to_owned()),
        }
        let guid = candidate
            .get("Guid")
            .or_else(|| candidate.get("guid"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if uuid::Uuid::parse_str(guid).is_err() {
            reasons.push("candidate GUID is missing or malformed".to_owned());
        } else if seen_guids
            .iter()
            .any(|seen| seen.eq_ignore_ascii_case(guid))
        {
            reasons.push(format!("duplicate catalog GUID {guid}"));
        } else {
            seen_guids.push(guid.to_owned());
        }
        let accepted = reasons.is_empty();
        if accepted {
            eligible.push(candidate.clone());
        }
        evaluations.push(json!({
            "candidate": candidate,
            "eligible": accepted,
            "reasons": reasons,
        }));
    }
    if eligible.len() == 1 {
        KbCandidateSelection::Selected(eligible.remove(0))
    } else {
        let eligible_count = eligible.len();
        KbCandidateSelection::NeedsUserAction {
            reason: format!(
                "deterministic KB filtering produced {eligible_count} eligible candidates from {}; inspect diagnostics.evaluations for per-candidate rejection reasons",
                candidates.len()
            ),
            candidates: candidates.to_vec(),
            diagnostics: json!({
                "requested_kb": requested_kb,
                "servicing_stack": servicing_stack,
                "identity": profile,
                "catalog_candidate_count": candidates.len(),
                "eligible_candidate_count": eligible_count,
                "eligible_candidates": eligible,
                "evaluations": evaluations,
            }),
        }
    }
}

fn value_search_text(value: &Value) -> String {
    match value {
        Value::String(value) => value.to_ascii_lowercase(),
        Value::Array(values) => values
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase(),
        _ => String::new(),
    }
}

fn kb_verification_succeeded(data: &Value, requested_kb: &str) -> Result<bool> {
    let reported_kb = data
        .get("kb")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("update.verify did not return kb"))?;
    if !reported_kb.eq_ignore_ascii_case(requested_kb) {
        bail!(
            "update.verify returned a different KB: expected {}, got {}",
            requested_kb,
            reported_kb
        );
    }
    let build = data
        .get("build")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("update.verify did not return build"))?;
    if build.parse::<u32>().is_err() || data.get("ubr").and_then(Value::as_u64).is_none() {
        bail!("update.verify returned malformed build/UBR metadata");
    }
    Ok(data
        .get("hotfix_found")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || data
            .get("package_match")
            .and_then(Value::as_bool)
            .unwrap_or(false))
}

fn normalize_unattended_locale(value: &str) -> Result<String> {
    let normalized = value.replace('-', "_");
    let valid = normalized.len() == 5
        && normalized.as_bytes()[0..2]
            .iter()
            .all(u8::is_ascii_lowercase)
        && normalized.as_bytes()[2] == b'_'
        && normalized.as_bytes()[3..5]
            .iter()
            .all(u8::is_ascii_uppercase);
    if !valid {
        bail!("IUnattended locale must use ll_CC or ll-CC form: {value:?}");
    }
    Ok(normalized)
}

fn normalize_keyboard_layout(value: &str) -> Result<String> {
    let candidate = value
        .rsplit(['-', '_'])
        .next()
        .unwrap_or(value)
        .to_ascii_lowercase();
    if candidate.len() != 2 || !candidate.bytes().all(|byte| byte.is_ascii_lowercase()) {
        bail!("IUnattended keyboard layout must identify a two-letter country: {value:?}");
    }
    Ok(candidate)
}

fn validate_iso_selection(spec: &BaseSpec, iso: &IsoResource) -> Result<()> {
    if iso.status != "READY" || iso.unattended_supported != Some(true) {
        bail!(
            "ISO is not ready for unattended installation: {}",
            iso.status
        );
    }
    if spec.vm.firmware != Firmware::Bios {
        bail!("the current Windows 10 integration path requires firmware: bios");
    }
    if let Some(edition) = spec.windows.edition.as_deref()
        && !iso
            .os_flavor
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(edition))
    {
        bail!(
            "configured edition {:?} does not match detected ISO flavor {:?}",
            edition,
            iso.os_flavor
        );
    }
    if let Some(language) = spec.windows.language.as_deref()
        && !iso.languages.as_deref().is_some_and(|value| {
            value
                .split([',', ';', ' '])
                .any(|candidate| candidate.eq_ignore_ascii_case(language))
        })
    {
        bail!(
            "configured language {:?} is not present in detected languages {:?}",
            language,
            iso.languages
        );
    }
    selected_image_index(spec, iso)?;
    Ok(())
}

fn selected_image_index(spec: &BaseSpec, iso: &IsoResource) -> Result<u32> {
    let images = iso
        .images
        .as_array()
        .ok_or_else(|| anyhow!("stored ISO image metadata is not an array"))?;
    if let Some(index) = spec.windows.image_index {
        if images
            .iter()
            .any(|image| image.get("index").and_then(Value::as_u64) == Some(index as u64))
        {
            return Ok(index);
        }
        bail!("configured image index {index} is absent from detected ISO metadata");
    }
    if images.len() != 1 {
        bail!("NEEDS_USER_ACTION: ISO has multiple image candidates and image_index is unset");
    }
    images[0]
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| anyhow!("detected image index is missing or invalid"))
}

fn validate_identifier(kind: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("{kind} id contains unsupported characters: {value:?}");
    }
    Ok(())
}

fn validate_strong_password(password: &str) -> Result<()> {
    let strong = password.chars().count() >= 15
        && password
            .chars()
            .any(|character| character.is_ascii_uppercase())
        && password
            .chars()
            .any(|character| character.is_ascii_lowercase())
        && password.chars().any(|character| character.is_ascii_digit())
        && password
            .chars()
            .any(|character| !character.is_ascii_alphanumeric());
    if !strong {
        bail!(
            "Windows administrator password must be at least 15 characters and contain uppercase, lowercase, digit, and symbol characters"
        );
    }
    Ok(())
}

fn validate_elevated_guest_control(data: &Value) -> Result<()> {
    let elevated = data
        .get("elevated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let administrator = data
        .get("is_administrator")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let sid = data.get("sid").and_then(Value::as_str).unwrap_or_default();
    let whoami_exit = data.get("whoami_groups_exit_code").and_then(Value::as_i64);
    let net_session_exit = data.get("net_session_exit_code").and_then(Value::as_i64);
    if !elevated
        || !administrator
        || sid != "S-1-5-18"
        || whoami_exit != Some(0)
        || net_session_exit != Some(0)
    {
        bail!(
            "elevated Guest Control verification failed: expected LocalSystem SID S-1-5-18 with administrator token and successful whoami/net session, got {data}"
        );
    }
    Ok(())
}

fn validate_base_spec(spec: &BaseSpec) -> Result<()> {
    spec.validate_contract().map_err(anyhow::Error::msg)
}

/// Builds the fixed Windows Setup post-install command used to bridge the
/// one-time UAC boundary without weakening guest policy. Windows Setup creates
/// a LocalSystem `/RL HIGHEST` task; it only watches the project-owned agent
/// path, installs that fixed binary as a service, and then deletes itself.
fn unattended_agent_bootstrap_command() -> String {
    let agent_script = r#"$ErrorActionPreference='Stop';$agent='C:\ProgramData\WinBranch\bin\winbranch-agent.exe';if(Test-Path -LiteralPath $agent -PathType Leaf){& $agent --install;if($LASTEXITCODE-ne 0){exit $LASTEXITCODE};Unregister-ScheduledTask -TaskName 'WinBranch-Agent-Bootstrap' -Confirm:$false}"#;
    let agent_encoded = powershell_encoded_command(agent_script);
    let setup_script = format!(
        "$ErrorActionPreference='Stop';& bcdedit.exe /set '{{current}}' recoveryenabled No;if($LASTEXITCODE-ne 0){{throw 'failed to disable automatic recovery UI'}};& bcdedit.exe /set '{{current}}' bootstatuspolicy IgnoreAllFailures;if($LASTEXITCODE-ne 0){{throw 'failed to prefer normal boot after failures'}};& bcdedit.exe /set '{{bootmgr}}' displaybootmenu No;if($LASTEXITCODE-ne 0){{throw 'failed to hide the boot menu'}};& bcdedit.exe /set '{{bootmgr}}' timeout 0;if($LASTEXITCODE-ne 0){{throw 'failed to set the boot menu timeout'}};$task='WinBranch-Agent-Bootstrap';$existing=Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue;if($existing){{Unregister-ScheduledTask -TaskName $task -Confirm:$false}};$action=New-ScheduledTaskAction -Execute 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' -Argument '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {agent_encoded}';$trigger=New-ScheduledTaskTrigger -Once -At ([DateTime]::Now.AddMinutes(1)) -RepetitionInterval ([TimeSpan]::FromMinutes(1));$principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest;$settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::FromMinutes(5));Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force|Out-Null;shutdown.exe /r /t 5"
    );
    format!(
        "powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {}",
        powershell_encoded_command(&setup_script)
    )
}

fn powershell_encoded_command(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    base64_standard(&bytes)
}

fn base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(TABLE[(first >> 2) as usize] as char);
        output.push(TABLE[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            output.push(TABLE[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[(third & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

#[cfg(test)]
pub(crate) fn native_implementation_source() -> String {
    [
        include_str!("native/identity.rs"),
        include_str!("native/artifact.rs"),
        include_str!("native/branch.rs"),
        include_str!("native/guest.rs"),
        include_str!("native/payload.rs"),
        include_str!("native/lifecycle.rs"),
        include_str!("native/agent_transport.rs"),
        include_str!("native/debug.rs"),
        include_str!("native/base.rs"),
        include_str!("native/agent_runtime.rs"),
        include_str!("native.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("native test module marker must exist"),
    ]
    .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use winbranch_state::NewOperation;

    fn typed_hypervisor_error(kind: HypervisorErrorKind) -> anyhow::Error {
        anyhow::Error::new(winbranch_hypervisor::HypervisorError::new(
            kind,
            "test.operation",
            "test-provider",
            "TEST_CODE",
            "test detail",
        ))
    }

    #[test]
    fn payload_manifest_is_root_relative_sorted_and_hash_stable() {
        let transfer = BranchFileTransferReport {
            project: "lab".to_owned(),
            branch_id: "branch".to_owned(),
            vm_uuid: "vm".to_owned(),
            direction: "host_to_guest",
            kind: "directory".to_owned(),
            guest_exchange_root: r"C:\ProgramData\WinBranch\exchange\lab\branch".to_owned(),
            guest_relative_path: "payloads/payload-1".to_owned(),
            host_path: PathBuf::from(r"C:\payload"),
            created_directories: true,
            overwrite: false,
            file_count: 2,
            total_size_bytes: 3,
            files: vec![
                BranchFileTransferEntry {
                    guest_relative_path: "payloads/payload-1/z.txt".to_owned(),
                    host_path: PathBuf::from(r"C:\payload\z.txt"),
                    size_bytes: 2,
                    sha256: "BB".to_owned(),
                },
                BranchFileTransferEntry {
                    guest_relative_path: "payloads/payload-1/a.exe".to_owned(),
                    host_path: PathBuf::from(r"C:\payload\a.exe"),
                    size_bytes: 1,
                    sha256: "AA".to_owned(),
                },
            ],
        };
        let from_transfer =
            payload_manifest_from_transfer("payloads/payload-1", &transfer).unwrap();
        assert_eq!(from_transfer["files"][0]["relative_path"], "a.exe");
        assert_eq!(from_transfer["files"][1]["sha256"], "bb");
        let inspection = ExchangeInspection {
            exchange_root: transfer.guest_exchange_root.clone(),
            guest_path: format!(r"{}\payloads\payload-1", transfer.guest_exchange_root),
            requested_relative_path: "payloads/payload-1".to_owned(),
            kind: "directory".to_owned(),
            directories: Vec::new(),
            files: vec![
                ExchangeInspectionFile {
                    relative_path: "a.exe".to_owned(),
                    guest_path: String::new(),
                    size_bytes: 1,
                    sha256: "aa".to_owned(),
                },
                ExchangeInspectionFile {
                    relative_path: "z.txt".to_owned(),
                    guest_path: String::new(),
                    size_bytes: 2,
                    sha256: "bb".to_owned(),
                },
            ],
            total_size_bytes: 3,
        };
        let from_inspection = payload_manifest_from_inspection(&inspection).unwrap();
        assert_eq!(from_transfer, from_inspection);
        assert_eq!(
            content_hash(&from_transfer).unwrap(),
            content_hash(&from_inspection).unwrap()
        );
    }

    #[test]
    fn payload_names_and_argv_keep_exact_but_bounded_values() {
        assert_eq!(
            normalize_payload_name("race-test.exe").unwrap(),
            "race-test.exe"
        );
        assert!(normalize_payload_name("../race-test.exe").is_err());
        assert!(normalize_payload_name("dir/race-test.exe").is_err());
        assert!(validate_payload_argv(&["--flag".to_owned(), "a b".to_owned()]).is_ok());
        assert!(validate_payload_argv(&vec![String::new(); 257]).is_err());
        assert_eq!(signed_exit_code_to_u32(-1), 0xffff_ffff);
    }

    #[test]
    fn payload_agent_termination_requires_consistent_terminal_evidence() {
        assert_eq!(
            payload_agent_termination(&json!({
                "termination_kind":"EXITED",
                "timed_out":false,
                "exit_code":0
            }))
            .unwrap(),
            ("EXITED", "EXITED")
        );
        assert_eq!(
            payload_agent_termination(&json!({
                "termination_kind":"TIMED_OUT",
                "timed_out":true,
                "exit_code":1
            }))
            .unwrap(),
            ("TIMED_OUT", "TIMED_OUT")
        );
        assert_eq!(
            payload_agent_termination(&json!({
                "termination_kind":"TERMINATED",
                "timed_out":false,
                "exit_code":null
            }))
            .unwrap(),
            ("FAILED", "TERMINATED")
        );
        assert!(
            payload_agent_termination(&json!({
                "termination_kind":"EXITED",
                "timed_out":true,
                "exit_code":0
            }))
            .is_err()
        );
        assert!(
            payload_agent_termination(&json!({
                "termination_kind":"EXITED",
                "timed_out":false
            }))
            .is_err()
        );
    }

    fn test_materialization(
        origin: MaterializationOrigin,
        verification_state: VerificationState,
        evidence: Option<Value>,
    ) -> MaterializationRecord {
        MaterializationRecord {
            materialization_id: "materialization-1".to_owned(),
            branch_instance_id: "instance-1".to_owned(),
            snapshot_uuid: Some("snapshot-1".to_owned()),
            source_snapshot_uuid: None,
            origin,
            initial_verification_state: verification_state,
            verification_state,
            captured_lifecycle: Some("READY".to_owned()),
            restored_by_operation_id: Some("operation-1".to_owned()),
            working_fingerprint: "working-1".to_owned(),
            created_at: Utc::now(),
            latest_verification_evidence: evidence,
        }
    }

    #[test]
    fn status_materialization_assurance_and_actions_are_explicit() {
        let pending = test_materialization(
            MaterializationOrigin::Clone,
            VerificationState::Pending,
            None,
        );
        assert_eq!(materialization_assurance(&pending), "UNVERIFIED");
        assert_eq!(
            materialization_next_actions("lab", "branch", &pending),
            vec!["winbranch snapshot verify --branch branch --start-and-return --project lab"]
        );

        let structural = test_materialization(
            MaterializationOrigin::Checkout,
            VerificationState::Verified,
            Some(json!({"guest":{"mode":"cold-structural"}})),
        );
        assert_eq!(materialization_assurance(&structural), "COLD_STRUCTURAL");
        assert!(materialization_next_actions("lab", "branch", &structural).is_empty());

        let legacy_delete = test_materialization(
            MaterializationOrigin::Checkout,
            VerificationState::Verified,
            Some(json!({
                "kind":"MANAGED_NON_CURRENT_LEAF_DELETE",
                "identity_verification":{"mode":"not-requested"},
                "expected_state_verification":{"mode":"not-requested"}
            })),
        );
        assert_eq!(materialization_assurance(&legacy_delete), "COLD_STRUCTURAL");

        let guest = test_materialization(
            MaterializationOrigin::Clone,
            VerificationState::Verified,
            Some(json!({"guest":{"mode":"start-and-return"}})),
        );
        assert_eq!(materialization_assurance(&guest), "GUEST_START_AND_RETURN");
        let legacy_guest_delete = test_materialization(
            MaterializationOrigin::Checkout,
            VerificationState::Verified,
            Some(json!({
                "kind":"MANAGED_NON_CURRENT_LEAF_DELETE",
                "identity_verification":{"matched":true}
            })),
        );
        assert_eq!(
            materialization_assurance(&legacy_guest_delete),
            "GUEST_START_AND_RETURN"
        );
    }

    #[test]
    fn backup_drill_start_retry_is_limited_to_pre_power_on_session_failures() {
        assert!(backup_drill_start_error_is_retryable(
            &typed_hypervisor_error(HypervisorErrorKind::SessionClosed)
        ));
        assert!(!backup_drill_start_error_is_retryable(
            &typed_hypervisor_error(HypervisorErrorKind::ResourceExhausted)
        ));
        assert!(!backup_drill_start_error_is_retryable(&anyhow!(
            "the VM may already be running"
        )));
    }

    #[test]
    fn unattended_bootstrap_is_encoded_and_fixed_to_local_system_agent() {
        assert_eq!(base64_standard(b"f"), "Zg==");
        assert_eq!(base64_standard(b"fo"), "Zm8=");
        assert_eq!(base64_standard(b"foo"), "Zm9v");
        let command = unattended_agent_bootstrap_command();
        assert!(command.starts_with("powershell.exe -NoLogo -NoProfile -NonInteractive"));
        assert!(command.contains("-EncodedCommand "));
        assert!(!command.contains("WINBRANCH_ADMIN_PASSWORD"));
        assert!(!command.contains("shutdown.exe"));
        let source = native_implementation_source();
        let bootstrap = source
            .find("fn unattended_agent_bootstrap_command")
            .unwrap();
        let end = source[bootstrap..]
            .find("fn powershell_encoded_command")
            .unwrap()
            + bootstrap;
        let implementation = &source[bootstrap..end];
        assert!(implementation.contains("recoveryenabled No"));
        assert!(implementation.contains("bootstatuspolicy IgnoreAllFailures"));
        assert!(implementation.contains("displaybootmenu No"));
        assert!(implementation.contains("timeout 0"));
    }

    #[test]
    fn identifiers_reject_shell_metacharacters() {
        assert!(validate_identifier("branch", "ok-1").is_ok());
        assert!(validate_identifier("branch", "bad;stop").is_err());
    }

    #[test]
    fn branch_create_requires_explicit_resume_for_existing_incomplete_branch() {
        let error = ensure_branch_invocation_allowed(
            BranchInvocation::Create,
            true,
            NativeBranchState::NeedsUserAction,
            "lab",
            "kb5073455",
        )
        .unwrap_err()
        .to_string();
        assert!(error.starts_with("BRANCH_RESUME_REQUIRED:"));
        assert!(error.contains("winbranch branch resume kb5073455 --project lab"));
        assert!(error.contains("No VM or guest side effect was started"));

        assert!(
            ensure_branch_invocation_allowed(
                BranchInvocation::Resume,
                true,
                NativeBranchState::NeedsUserAction,
                "lab",
                "kb5073455",
            )
            .is_ok()
        );
        assert!(
            ensure_branch_invocation_allowed(
                BranchInvocation::Create,
                true,
                NativeBranchState::Ready,
                "lab",
                "kb5073455",
            )
            .is_ok()
        );
        assert!(
            ensure_branch_invocation_allowed(
                BranchInvocation::Create,
                false,
                NativeBranchState::Planned,
                "lab",
                "new-branch",
            )
            .is_ok()
        );
    }

    #[test]
    fn host_memory_probe_parses_owned_numeric_values() {
        let parsed = parse_host_memory_probe("16487870464,10014404608\r\n").unwrap();
        assert_eq!(parsed.total_mb, 15_724);
        assert_eq!(parsed.available_mb, 9_550);
    }

    #[test]
    fn userland_run_level_allows_real_guest_control_probe_after_unknown_facility() {
        let mut info = GuestToolsInfo {
            machine: winbranch_hypervisor::MachineSummary {
                id: "vm".to_owned(),
                name: "vm".to_owned(),
            },
            version: "7.2.6".to_owned(),
            run_level: 3,
            system_active: true,
            guest_service_status: 999,
            guest_service_timestamp_ms: 0,
            guest_control_active: false,
        };
        assert!(guest_additions_ready(&info));
        info.run_level = 1;
        assert!(!guest_additions_ready(&info));
    }

    #[test]
    fn unresolved_guest_copy_errors_are_retryable_but_policy_errors_are_not() {
        assert!(guest_copy_error_is_retryable(&typed_hypervisor_error(
            HypervisorErrorKind::GuestTransportNotReady
        )));
        assert!(!guest_copy_error_is_retryable(&anyhow!(
            "guest copy requires a running VM"
        )));
    }

    #[test]
    fn unattended_locale_and_keyboard_follow_sdk_formats() {
        assert_eq!(normalize_unattended_locale("en-US").unwrap(), "en_US");
        assert_eq!(normalize_keyboard_layout("en-US").unwrap(), "us");
        assert!(normalize_unattended_locale("English").is_err());
    }

    #[test]
    fn persisted_marker_must_predate_guest_boot() {
        let marker = json!({"created_at":"2026-08-01T10:00:00Z"});
        let identity = json!({"last_boot_up_time":"2026-08-01T10:01:00Z"});
        assert!(marker_predates_boot(&marker, &identity));
        let stale_identity = json!({"last_boot_up_time":"2026-08-01T09:59:00Z"});
        assert!(!marker_predates_boot(&marker, &stale_identity));
    }

    #[test]
    fn kb_approval_fingerprint_is_order_independent_but_identity_and_catalog_bound() {
        let identity = json!({
            "caption":"Microsoft Windows 11 Pro",
            "version":"10.0.22631",
            "build":"22631",
            "ubr":6276,
            "architecture":"64-bit",
            "display_version":"23H2",
            "edition_id":"Professional",
            "computer_name":"ignored-host-name",
            "last_boot_up_time":"2026-08-04T00:00:00Z"
        });
        let first = json!({"Title":"Candidate A (KB5073455)","Guid":"7dfdd366-8a81-486b-9775-b2a119f40cd9"});
        let second = json!({"Title":"Candidate B (KB5073455)","Guid":"973bc97f-8215-4d9a-b488-129df47e7a6d"});
        let fingerprint = kb_approval_fingerprint(
            "KB5073455",
            "recipe-a",
            &identity,
            &[first.clone(), second.clone()],
        )
        .unwrap();
        assert_eq!(
            fingerprint,
            kb_approval_fingerprint(
                "kb5073455",
                "recipe-a",
                &identity,
                &[second.clone(), first.clone()],
            )
            .unwrap()
        );
        let mut rebooted = identity.clone();
        rebooted["computer_name"] = json!("new-ignored-name");
        rebooted["last_boot_up_time"] = json!("2026-08-05T00:00:00Z");
        assert_eq!(
            fingerprint,
            kb_approval_fingerprint(
                "KB5073455",
                "recipe-a",
                &rebooted,
                &[first.clone(), second.clone()],
            )
            .unwrap()
        );
        let mut changed_build = identity.clone();
        changed_build["ubr"] = json!(7000);
        assert_ne!(
            fingerprint,
            kb_approval_fingerprint(
                "KB5073455",
                "recipe-a",
                &changed_build,
                &[first.clone(), second.clone()],
            )
            .unwrap()
        );
        assert_ne!(
            fingerprint,
            kb_approval_fingerprint("KB5073455", "recipe-a", &identity, &[first]).unwrap()
        );
        assert_ne!(
            fingerprint,
            kb_approval_fingerprint("KB5073455", "recipe-b", &identity, &[second],).unwrap()
        );
    }

    #[test]
    fn kb_decisions_accept_only_persisted_candidate_guids_and_keep_rejection_reasons() {
        fn unavailable_backend() -> Result<Box<dyn HypervisorBackend>> {
            bail!("backend is not used by this test")
        }
        let store = StateStore::open_memory().unwrap();
        store
            .save_project("lab", "spec", &json!({"base":"base"}))
            .unwrap();
        let iso = store
            .save_iso_fingerprint(IsoFingerprint {
                canonical_path: "C:\\windows.iso",
                size_bytes: 1,
                sha256: "aa",
                os_type_id: Some("Windows11_64"),
                os_version: None,
                os_flavor: None,
                languages: None,
                hints: None,
                unattended_supported: Some(true),
                images: &json!([]),
                status: "READY",
                last_error: None,
            })
            .unwrap();
        store
            .ensure_native_base(NewNativeBase {
                project_id: "lab",
                base_id: "base",
                spec_hash: "spec",
                spec: &json!({"project":"lab","base_id":"base"}),
                spec_source_path: "C:\\recipes\\base.yaml",
                vm_name: "[SEALED] base",
                snapshot_name: "frozen-base",
                iso_id: &iso.iso_id,
                iso_sha256: &iso.sha256,
                ownership_marker: "winbranch/lab/base/spec",
            })
            .unwrap();
        store
            .ensure_native_branch(NewNativeBranch {
                project_id: "lab",
                branch_id: "kb-branch",
                base_id: "base",
                clone_name: "kb-branch",
                recipe_hash: "recipe",
                kb_number: Some("KB5073455"),
            })
            .unwrap();
        for state in [
            NativeBranchState::Cloning,
            NativeBranchState::GuestControlReady,
            NativeBranchState::AgentReady,
            NativeBranchState::NeedsUserAction,
        ] {
            store
                .update_native_branch_state(
                    "lab",
                    "kb-branch",
                    state,
                    Some("test_checkpoint"),
                    None,
                    true,
                )
                .unwrap();
        }
        store
            .set_native_branch_kb_state(
                "lab",
                "kb-branch",
                &json!({
                    "requested_kb":"KB5073455",
                    "status":"NEEDS_USER_ACTION",
                    "approval_fingerprint":"fingerprint",
                    "candidates":[
                        {"Title":"Candidate A","Guid":"7dfdd366-8a81-486b-9775-b2a119f40cd9"},
                        {"Title":"Candidate B","Guid":"973bc97f-8215-4d9a-b488-129df47e7a6d"}
                    ],
                    "diagnostics":{},
                }),
            )
            .unwrap();
        let orchestrator = NativeOrchestrator::new(store, ".", unavailable_backend);
        assert!(
            orchestrator
                .kb_select(
                    "lab",
                    Some("kb-branch"),
                    "12345678-1234-1234-1234-1234567890ab",
                )
                .unwrap_err()
                .to_string()
                .contains("KB_CANDIDATE_NOT_FOUND")
        );
        let rejected = orchestrator
            .kb_reject(
                "lab",
                Some("kb-branch"),
                "7DFDD366-8A81-486B-9775-B2A119F40CD9",
                "superseded package",
            )
            .unwrap();
        assert_eq!(
            rejected
                .pointer("/rejections/0/reason")
                .and_then(Value::as_str),
            Some("superseded package")
        );
        assert_eq!(
            rejected.get("safe_state").and_then(Value::as_str),
            Some("NO_PACKAGE_DOWNLOADED_OR_INSTALLED")
        );
        let rejected_state = orchestrator
            .store()
            .native_branch("lab", "kb-branch")
            .unwrap()
            .unwrap()
            .kb_state
            .unwrap();
        assert_eq!(valid_kb_rejections(&rejected_state, "fingerprint").len(), 1);
        assert!(valid_kb_rejections(&rejected_state, "changed-fingerprint").is_empty());
        let selected = orchestrator
            .kb_select(
                "lab",
                Some("kb-branch"),
                "973bc97f-8215-4d9a-b488-129df47e7a6d",
            )
            .unwrap();
        assert_eq!(
            selected
                .pointer("/selected_candidate/Guid")
                .and_then(Value::as_str),
            Some("973bc97f-8215-4d9a-b488-129df47e7a6d")
        );
        assert_eq!(
            selected.pointer("/next_actions/0").and_then(Value::as_str),
            Some("winbranch branch resume kb-branch --project lab")
        );
        let stored = orchestrator
            .store()
            .native_branch("lab", "kb-branch")
            .unwrap()
            .unwrap()
            .kb_state
            .unwrap();
        assert_eq!(
            stored.get("status").and_then(Value::as_str),
            Some("USER_SELECTED")
        );
        assert_eq!(
            stored
                .pointer("/decision/fingerprint")
                .and_then(Value::as_str),
            Some("fingerprint")
        );
    }

    #[test]
    fn kb_selector_uses_family_release_architecture_and_guid() {
        let identity = json!({
            "caption":"Microsoft Windows 10 Pro",
            "display_version":"2004",
            "architecture":"64-bit"
        });
        let candidates = vec![
            json!({"Title":"Cumulative Update for Windows 10 Version 2004 for x64-based Systems (KB5012345)","Products":"Windows 10, version 1903 and later","Guid":"12345678-1234-1234-1234-1234567890ab"}),
            json!({"Title":"Cumulative Update for Windows 10 Version 22H2 for x64-based Systems (KB5012345)","Products":"Windows 10","Guid":"22345678-1234-1234-1234-1234567890ab"}),
            json!({"Title":"Cumulative Update for Windows 10 Version 2004 for ARM64-based Systems (KB5012345)","Products":"Windows 10","Guid":"32345678-1234-1234-1234-1234567890ab"}),
            json!({"Title":"Cumulative Update for Windows Server 2016 for x64-based Systems (KB5012345)","Products":"Windows Server 2016","Guid":"42345678-1234-1234-1234-1234567890ab"}),
        ];
        match select_kb_candidate("KB5012345", &identity, &candidates, false) {
            KbCandidateSelection::Selected(selected) => assert_eq!(
                selected.get("Guid").and_then(Value::as_str),
                Some("12345678-1234-1234-1234-1234567890ab")
            ),
            KbCandidateSelection::NeedsUserAction { reason, .. } => {
                panic!("unexpected ambiguity: {reason}")
            }
        }
    }

    #[test]
    fn windows_11_identity_profile_uses_caption_over_legacy_product_name() {
        let profile = windows_identity_profile(&json!({
            "caption":"Microsoft Windows 11 Pro",
            "product_name":"Windows 10 Pro",
            "display_version":"23H2",
            "build":"22631",
            "ubr":5413,
            "architecture":"64-bit",
            "edition_id":"Professional",
            "installation_type":"Client"
        }));
        assert_eq!(profile.family.as_deref(), Some("Windows 11"));
        assert_eq!(profile.release.as_deref(), Some("23H2"));
        assert_eq!(profile.full_build.as_deref(), Some("22631.5413"));
        assert_eq!(profile.architecture.as_deref(), Some("x64"));
        assert_eq!(profile.consistency, "CONSISTENT");
        assert!(
            profile
                .warnings
                .iter()
                .any(|warning| warning.contains("legacy Windows 10"))
        );
    }

    #[test]
    fn windows_identity_profile_marks_release_build_conflicts() {
        let profile = windows_identity_profile(&json!({
            "caption":"Microsoft Windows 11 Pro",
            "display_version":"23H2",
            "build":"22621",
            "ubr":1,
            "architecture":"64-bit"
        }));
        assert_eq!(profile.consistency, "INCONSISTENT");
        assert!(
            profile
                .warnings
                .iter()
                .any(|warning| warning.contains("known Windows 11 build 22621 release 22H2"))
        );
    }

    #[test]
    fn kb_selector_accepts_exact_windows_11_release_and_architecture() {
        let identity = json!({
            "caption":"Microsoft Windows 11 Pro",
            "display_version":"23H2",
            "build":"22631",
            "architecture":"64-bit"
        });
        let candidates = vec![
            json!({"Title":"2026-01 Cumulative Update for Windows 11 Version 23H2 for x64-based Systems (KB5073455)","Products":"Windows 11","Guid":"7dfdd366-8a81-486b-9775-b2a119f40cd9"}),
            json!({"Title":"2026-01 Cumulative Update for Windows 11 Version 23H2 for arm64-based Systems (KB5073455)","Products":"Windows 11","Guid":"973bc97f-8215-4d9a-b488-129df47e7a6d"}),
        ];
        match select_kb_candidate("KB5073455", &identity, &candidates, false) {
            KbCandidateSelection::Selected(selected) => assert_eq!(
                selected.get("Guid").and_then(Value::as_str),
                Some("7dfdd366-8a81-486b-9775-b2a119f40cd9")
            ),
            KbCandidateSelection::NeedsUserAction { reason, .. } => panic!("{reason}"),
        }
    }

    #[test]
    fn kb_selector_explains_windows_11_release_rejection() {
        let identity = json!({
            "caption":"Microsoft Windows 11 Pro",
            "display_version":"22H2",
            "build":"22621",
            "architecture":"64-bit"
        });
        let candidates = vec![json!({
            "Title":"2026-01 Cumulative Update for Windows 11 Version 23H2 for x64-based Systems (KB5073455)",
            "Products":"Windows 11",
            "Guid":"7dfdd366-8a81-486b-9775-b2a119f40cd9"
        })];
        match select_kb_candidate("KB5073455", &identity, &candidates, false) {
            KbCandidateSelection::NeedsUserAction {
                candidates,
                diagnostics,
                ..
            } => {
                assert_eq!(candidates.len(), 1, "catalog evidence must be retained");
                assert_eq!(
                    diagnostics
                        .pointer("/eligible_candidate_count")
                        .and_then(Value::as_u64),
                    Some(0)
                );
                let reasons = diagnostics
                    .pointer("/evaluations/0/reasons")
                    .and_then(Value::as_array)
                    .unwrap();
                assert!(reasons.iter().any(|reason| {
                    reason
                        .as_str()
                        .is_some_and(|reason| reason.contains("guest is 22H2, candidate is 23h2"))
                }));
            }
            KbCandidateSelection::Selected(_) => panic!("mismatched release was selected"),
        }
    }

    #[test]
    fn kb_selector_does_not_assume_x64_when_guest_is_arm64() {
        let identity = json!({
            "caption":"Microsoft Windows 11 Pro",
            "display_version":"23H2",
            "build":"22631",
            "architecture":"ARM64"
        });
        let candidates = vec![
            json!({"Title":"Cumulative Update for Windows 11 Version 23H2 for x64-based Systems (KB5073455)","Products":"Windows 11","Guid":"7dfdd366-8a81-486b-9775-b2a119f40cd9"}),
            json!({"Title":"Cumulative Update for Windows 11 Version 23H2 for arm64-based Systems (KB5073455)","Products":"Windows 11","Guid":"973bc97f-8215-4d9a-b488-129df47e7a6d"}),
        ];
        match select_kb_candidate("KB5073455", &identity, &candidates, false) {
            KbCandidateSelection::Selected(selected) => assert_eq!(
                selected.get("Guid").and_then(Value::as_str),
                Some("973bc97f-8215-4d9a-b488-129df47e7a6d")
            ),
            KbCandidateSelection::NeedsUserAction { reason, .. } => panic!("{reason}"),
        }
    }

    #[test]
    fn kb_selector_supports_versioned_windows_server_families() {
        let identity = json!({
            "caption":"Microsoft Windows Server 2022 Datacenter",
            "build":"20348",
            "architecture":"64-bit",
            "installation_type":"Server Core"
        });
        let candidates = vec![
            json!({"Title":"Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5099999)","Products":"Windows Server 2022","Guid":"12345678-1234-1234-1234-1234567890ab"}),
            json!({"Title":"Cumulative Update for Windows Server 2022 for x64-based Systems (KB5099999)","Products":"Windows Server 2022","Guid":"22345678-1234-1234-1234-1234567890ab"}),
        ];
        match select_kb_candidate("KB5099999", &identity, &candidates, false) {
            KbCandidateSelection::Selected(selected) => assert_eq!(
                selected.get("Guid").and_then(Value::as_str),
                Some("22345678-1234-1234-1234-1234567890ab")
            ),
            KbCandidateSelection::NeedsUserAction { reason, .. } => panic!("{reason}"),
        }
    }

    #[test]
    fn kb_selector_preserves_catalog_evidence_for_unknown_guests() {
        let candidates = vec![json!({
            "Title":"Cumulative Update for Windows 11 Version 23H2 for x64-based Systems (KB5073455)",
            "Products":"Windows 11",
            "Guid":"7dfdd366-8a81-486b-9775-b2a119f40cd9"
        })];
        match select_kb_candidate(
            "KB5073455",
            &json!({"caption":"Unknown OS"}),
            &candidates,
            false,
        ) {
            KbCandidateSelection::NeedsUserAction {
                candidates,
                diagnostics,
                ..
            } => {
                assert_eq!(candidates.len(), 1);
                assert_eq!(
                    diagnostics
                        .pointer("/identity/consistency")
                        .and_then(Value::as_str),
                    Some("INCOMPLETE")
                );
            }
            KbCandidateSelection::Selected(_) => panic!("unknown guest was accepted"),
        }
    }

    #[test]
    fn kb_selector_never_chooses_first_ambiguous_result() {
        let identity = json!({
            "caption":"Microsoft Windows Server 2016 Standard",
            "architecture":"64-bit"
        });
        let candidates = vec![
            json!({"Title":"Security Update for Windows Server 2016 for x64-based Systems (KB5012345)","Products":"Windows Server 2016","Guid":"12345678-1234-1234-1234-1234567890ab"}),
            json!({"Title":"Cumulative Update for Windows Server 2016 for x64-based Systems (KB5012345)","Products":"Windows Server 2016","Guid":"22345678-1234-1234-1234-1234567890ab"}),
        ];
        match select_kb_candidate("KB5012345", &identity, &candidates, false) {
            KbCandidateSelection::NeedsUserAction { candidates, .. } => {
                assert_eq!(candidates.len(), 2)
            }
            KbCandidateSelection::Selected(_) => panic!("ambiguous result was selected"),
        }
    }

    #[test]
    fn kb_selector_excludes_dynamic_and_preview_packages() {
        let identity = json!({
            "caption":"Microsoft Windows 10 Pro",
            "display_version":"2004",
            "architecture":"64-bit"
        });
        let candidates = vec![
            json!({"Title":"2021-12 Cumulative Update for Windows 10 Version 2004 for x64-based Systems (KB5008212)","Products":"Windows 10, version 1903 and later","Guid":"12345678-1234-1234-1234-1234567890ab"}),
            json!({"Title":"2021-12 Dynamic Cumulative Update for Windows 10 Version 2004 for x64-based Systems (KB5008212)","Products":"Windows 10 GDR-DU","Guid":"22345678-1234-1234-1234-1234567890ab"}),
            json!({"Title":"2021-12 Cumulative Update Preview for Windows 10 Version 2004 for x64-based Systems (KB5008212)","Products":"Windows 10, version 1903 and later","Guid":"32345678-1234-1234-1234-1234567890ab"}),
        ];
        match select_kb_candidate("KB5008212", &identity, &candidates, false) {
            KbCandidateSelection::Selected(selected) => assert_eq!(
                selected.get("Guid").and_then(Value::as_str),
                Some("12345678-1234-1234-1234-1234567890ab")
            ),
            KbCandidateSelection::NeedsUserAction { reason, .. } => {
                panic!("unexpected ambiguity: {reason}")
            }
        }
    }

    #[test]
    fn artifact_paths_cannot_escape_the_branch_root() {
        assert_eq!(
            path_to_forward_slashes(&safe_artifact_relative_path(r"system\packages.txt").unwrap()),
            "system/packages.txt"
        );
        assert!(safe_artifact_relative_path(r"..\outside.txt").is_err());
        assert!(safe_artifact_relative_path(r"C:\outside.txt").is_err());
    }

    #[test]
    fn driver_inf_requires_one_correlated_package() {
        let driver = json!({"devices":[
            {"inf_name":"acpi.inf"},
            {"inf_name":"ACPI.INF"}
        ]});
        assert_eq!(inventory_driver_inf(&driver).unwrap(), "acpi.inf");
        assert!(inventory_driver_inf(&json!({"devices":[]})).is_err());
    }

    #[test]
    fn windows_10_2004_rtm_requires_documented_standalone_ssu() {
        let rtm = json!({
            "caption":"Microsoft Windows 10 Pro",
            "display_version":null,
            "release_id":"2004",
            "build":"19041",
            "ubr":1
        });
        assert_eq!(
            required_kb_prerequisite("KB5008212", &rtm),
            Some("KB5005260")
        );
        let serviced = json!({"caption":"Microsoft Windows 10 Pro","release_id":"2004","build":"19041","ubr":985});
        assert_eq!(required_kb_prerequisite("KB5008212", &serviced), None);
    }

    #[test]
    fn servicing_stack_selector_only_accepts_ssu() {
        let identity = json!({
            "caption":"Microsoft Windows 10 Pro",
            "release_id":"2004",
            "architecture":"64-bit"
        });
        let candidates = vec![
            json!({"Title":"2021-08 Servicing Stack Update for Windows 10 Version 2004 for x64-based Systems (KB5005260)","Products":"Windows 10, version 1903 and later","SizeInBytes":"15505341","Guid":"12345678-1234-1234-1234-1234567890ab"}),
            json!({"Title":"2021-08 Cumulative Update for Windows 10 Version 2004 for x64-based Systems (KB5005260)","Products":"Windows 10, version 1903 and later","SizeInBytes":"1","Guid":"22345678-1234-1234-1234-1234567890ab"}),
        ];
        match select_kb_candidate("KB5005260", &identity, &candidates, true) {
            KbCandidateSelection::Selected(selected) => {
                assert_eq!(candidate_size_bytes(&selected).unwrap(), 15_505_341)
            }
            KbCandidateSelection::NeedsUserAction { reason, .. } => panic!("{reason}"),
        }
    }

    #[test]
    fn operational_tools_do_not_write_branch_lifecycle() {
        let source = native_implementation_source();
        for (start_marker, end_marker) in [
            ("pub fn driver_inventory", "pub fn driver_collect"),
            ("pub fn driver_collect", "pub fn collect"),
            ("pub fn collect", "pub fn debug_status"),
            ("pub fn debug_set_enabled", "pub fn create_base"),
        ] {
            let start = source.find(start_marker).unwrap();
            let end = source[start..].find(end_marker).unwrap() + start;
            let implementation = &source[start..end];
            assert!(
                !implementation.contains("update_native_branch_state"),
                "{start_marker} must update operation/artifact/capability state, not branch lifecycle"
            );
        }
    }

    #[test]
    fn branch_freezes_automatic_updates_before_any_kb_search() {
        let source = native_implementation_source();
        let freeze = source
            .find("\"update.policy.freeze\"")
            .expect("automatic update freeze operation");
        let verify = source
            .find("Some(\"checking_existing_kb_state\")")
            .expect("KB verification checkpoint");
        assert!(freeze < verify);
        assert!(source.contains("verify_update_policy_frozen(&update_policy.data, \"branch\")"));
    }

    #[test]
    fn branch_suppresses_interactive_recovery_before_any_kb_search() {
        let source = native_implementation_source();
        let suppress = source
            .find("\"boot.recovery.suppress\"")
            .expect("branch recovery suppression operation");
        let verify = source
            .find("Some(\"checking_existing_kb_state\")")
            .expect("KB verification checkpoint");
        assert!(suppress < verify);
        assert!(source.contains("interactive_boot_recovery_suppressed"));
    }

    #[test]
    fn agent_tcp_disable_uses_a_normal_cold_nat_transition_and_restarts() {
        let source = native_implementation_source();
        let start = source
            .find("pub fn agent_tcp_disable")
            .expect("agent TCP disable implementation");
        let end = source[start..]
            .find("pub fn agent_tcp_active")
            .map(|offset| start + offset)
            .expect("next agent TCP method");
        let implementation = &source[start..end];
        let disable = implementation
            .find("\"control.tcp.disable\"")
            .expect("guest TCP disable");
        let shutdown = implementation[disable..]
            .find("\"shutdown\"")
            .map(|offset| disable + offset)
            .expect("normal guest shutdown");
        let powered_off = implementation[shutdown..]
            .find("wait_for_powered_off")
            .map(|offset| shutdown + offset)
            .expect("PoweredOff wait");
        let nat = implementation[powered_off..]
            .find("configure_nat_redirect")
            .map(|offset| powered_off + offset)
            .expect("powered-off NAT removal");
        let restart = implementation[nat..]
            .find("start_machine")
            .map(|offset| nat + offset)
            .expect("branch restart");
        assert!(disable < shutdown && shutdown < powered_off);
        assert!(powered_off < nat && nat < restart);
    }

    #[test]
    fn branch_owned_mtls_material_is_complete_and_idempotently_reused() {
        let workspace = tempfile::tempdir().unwrap();
        let first = ensure_agent_tls_material(workspace.path(), "lab", "branch-1").unwrap();
        let second = ensure_agent_tls_material(workspace.path(), "lab", "branch-1").unwrap();
        assert_eq!(first.server_name, "agent.winbranch.internal");
        assert_eq!(first.ca_certificate_sha256, second.ca_certificate_sha256);
        assert_eq!(
            first.client_certificate_sha256,
            second.client_certificate_sha256
        );
        for path in [
            first.ca_certificate(),
            first.server_certificate(),
            first.server_private_key(),
            first.client_certificate(),
            first.client_private_key(),
        ] {
            assert!(path.is_file());
            assert!(fs::metadata(path).unwrap().len() > 0);
        }
    }

    #[test]
    fn agent_transport_reconnects_by_replaying_journal_without_resending_work() {
        let source = native_implementation_source();
        let start = source.find("fn tcp_agent_call").unwrap();
        let end = source[start..].find("fn connect_agent_tls").unwrap() + start;
        let implementation = &source[start..end];
        assert!(implementation.contains("control.replay"));
        assert!(implementation.contains("after_sequence"));
        assert!(implementation.contains("replay_missing"));
        assert!(implementation.contains("refusing to replay or duplicate"));
        assert!(!implementation.contains("operation.clone()"));
    }

    #[test]
    fn branch_start_is_idempotent_and_checks_capacity_and_agent_readiness() {
        let source = native_implementation_source();
        let start = source
            .find("pub fn start_branch")
            .expect("branch start implementation");
        let end = source[start..]
            .find("pub fn branch_powershell")
            .map(|offset| start + offset)
            .expect("next branch method");
        let implementation = &source[start..end];
        assert!(implementation.contains("native_branch_with_project_hint"));
        assert!(implementation.contains("initial_state.saved"));
        assert!(implementation.contains("initial_state.powered_off"));
        assert!(implementation.contains("initial_state.running"));
        assert!(implementation.contains("ensure_branch_start_capacity"));
        assert!(implementation.contains("enforce_host_memory_policy"));
        assert!(implementation.contains("start_machine"));
        assert!(implementation.contains("wait_for_guest_additions"));
        assert!(implementation.contains("\"health\""));
        assert!(implementation.contains("already_running"));
        assert!(source.contains("rerun with --project"));
    }

    #[test]
    fn host_memory_admission_is_mandatory_for_every_vm_start_path() {
        let source = native_implementation_source();
        let production = source.split("#[cfg(test)]").next().unwrap();
        assert_eq!(
            production.matches("ensure_host_memory_capacity(").count(),
            2,
            "only the policy wrapper and capacity function definition may call the probe"
        );
        assert!(
            production.matches("enforce_host_memory_policy(").count() >= 10,
            "every existing VM start path must enforce the resolved policy"
        );
        let wrapper_start = production.find("fn enforce_host_memory_policy").unwrap();
        let wrapper_end = production[wrapper_start..]
            .find("fn native_branch_with_project_hint")
            .unwrap()
            + wrapper_start;
        let wrapper = &production[wrapper_start..wrapper_end];
        assert!(wrapper.contains("ensure_host_memory_capacity"));
        assert!(!wrapper.contains(".map(|reserve_mb|"));
    }

    #[test]
    fn provider_error_strings_do_not_drive_orchestrator_retry_policy() {
        let native = native_implementation_source();
        let snapshot = include_str!("snapshot.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        for forbidden in [
            "0x80BB0007",
            "VBOX_E_INVALID_VM_STATE",
            "VERR_UNRESOLVED_ERROR",
            "Waiting for guest process failed",
            "guest session did not reach Started",
        ] {
            assert!(
                !native.contains(forbidden) && !snapshot.contains(forbidden),
                "provider error detail must be classified by the adapter: {forbidden}"
            );
        }
    }

    #[test]
    fn memory_policy_uses_recipe_by_default_and_command_override_when_present() {
        fn unavailable_backend() -> Result<Box<dyn HypervisorBackend>> {
            bail!("backend is not used by this test")
        }

        let orchestrator =
            NativeOrchestrator::new(StateStore::open_memory().unwrap(), ".", unavailable_backend);
        assert_eq!(
            orchestrator.resolved_host_memory_policy(4096, 3072),
            HostMemoryPolicyReport {
                guest_memory_mb: 4096,
                reserve_mb: 3072,
                minimum_available_before_start_mb: 7168,
                source: "recipe_resolved",
            }
        );

        let overridden = orchestrator
            .with_host_memory_reserve(Some(2048))
            .resolved_host_memory_policy(4096, 3072);
        assert_eq!(overridden.reserve_mb, 2048);
        assert_eq!(overridden.minimum_available_before_start_mb, 6144);
        assert_eq!(overridden.source, "command_override");
    }

    #[test]
    fn artifact_json_commit_replaces_only_after_complete_write() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("inventory.json");
        fs::write(&destination, b"previous verified bytes").unwrap();

        write_json_artifact_atomic(
            &destination,
            &json!({"status": "verified", "count": 2}),
            "test-write",
        )
        .unwrap();

        let value: Value = serde_json::from_slice(&fs::read(&destination).unwrap()).unwrap();
        assert_eq!(value, json!({"status": "verified", "count": 2}));
        assert!(fs::read_dir(directory.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("partial")
        }));
    }

    #[test]
    fn stored_agent_path_is_resolved_from_recipe_directory() {
        let directory = tempfile::tempdir().unwrap();
        let recipe_directory = directory.path().join("recipes");
        let binary_directory = directory.path().join("bin");
        fs::create_dir_all(&recipe_directory).unwrap();
        fs::create_dir_all(&binary_directory).unwrap();
        let binary = binary_directory.join("agent.exe");
        fs::write(&binary, b"agent").unwrap();
        let recipe = recipe_directory.join("base.yaml");
        fs::write(&recipe, b"recipe").unwrap();
        let spec: BaseSpec = serde_yaml::from_str(
            r#"
schema_version: 2
project: lab
base_id: base
iso: { path: ../windows.iso }
vm: { name: "[SEALED] base" }
windows: { username: vmadmin, credential_id: lab-admin }
guest_agent: { host_binary: ../bin/agent.exe }
"#,
        )
        .unwrap();

        let resolved =
            resolve_agent_binary_from_spec(directory.path(), &spec, recipe.to_str()).unwrap();
        assert_eq!(resolved, fs::canonicalize(binary).unwrap());
    }

    #[test]
    fn iso_path_is_resolved_from_recipe_directory() {
        fn unavailable_backend() -> Result<Box<dyn HypervisorBackend>> {
            bail!("backend is not used by this test")
        }

        let directory = tempfile::tempdir().unwrap();
        let recipe_directory = directory.path().join("recipes");
        fs::create_dir_all(&recipe_directory).unwrap();
        let iso_path = directory.path().join("windows.iso");
        fs::write(&iso_path, b"iso").unwrap();
        let canonical_iso = fs::canonicalize(&iso_path).unwrap();
        let images = json!([]);
        let store = StateStore::open_memory().unwrap();
        store
            .save_iso_fingerprint(IsoFingerprint {
                canonical_path: canonical_iso.to_str().unwrap(),
                size_bytes: 3,
                sha256: "hash",
                os_type_id: Some("Windows10_64"),
                os_version: Some("10.0"),
                os_flavor: Some("Professional"),
                languages: Some("en-US"),
                hints: None,
                unattended_supported: Some(true),
                images: &images,
                status: "READY",
                last_error: None,
            })
            .unwrap();
        let orchestrator = NativeOrchestrator::new(store, directory.path(), unavailable_backend);
        let loaded = LoadedBaseSpec {
            spec: serde_yaml::from_str(
                r#"
schema_version: 2
project: lab
base_id: base
iso: { path: ../windows.iso }
vm: { name: "[SEALED] base" }
windows: { username: vmadmin, credential_id: lab-admin }
"#,
            )
            .unwrap(),
            hash: "hash".to_owned(),
            source_path: recipe_directory.join("base.yaml"),
            base_dir: recipe_directory,
        };

        let resolved = orchestrator.resolve_iso(&loaded).unwrap();
        assert_eq!(Path::new(&resolved.canonical_path), canonical_iso);
    }

    #[test]
    fn host_debugger_process_lifecycle_is_external_and_connection_guidance_is_product_owned() {
        let source = native_implementation_source();
        for forbidden in [
            concat!("pub fn debug_", "start"),
            concat!("pub fn debug_", "stop"),
            concat!("taskkill", ".exe"),
            concat!("tasklist", ".exe"),
            concat!("set_native_branch_", "host_debugger"),
        ] {
            assert!(
                !source.contains(forbidden),
                "forbidden host control: {forbidden}"
            );
        }
        let start = source.find("pub fn debug_connection").unwrap();
        let end = source[start..]
            .find("pub fn debug_set_enabled")
            .map(|offset| start + offset)
            .unwrap();
        let implementation = &source[start..end];
        assert!(implementation.contains("EXTERNAL_USER_MANAGED"));
        assert!(implementation.contains("manual_host_command"));
        assert!(implementation.contains("manual_kd_command"));
        assert!(implementation.contains("ready_to_connect"));
        assert!(implementation.contains("debug guest enable"));
        assert!(!implementation.contains("backend_factory"));
        assert!(!implementation.contains("start_machine"));
        assert!(!implementation.contains("Command::new"));
    }

    #[test]
    fn branch_force_stop_is_explicit_and_ownership_checked() {
        let source = native_implementation_source();
        let start = source
            .find("pub fn stop_branch")
            .expect("branch stop implementation");
        let end = source[start..]
            .find("pub fn start_branch")
            .map(|offset| start + offset)
            .expect("next branch method");
        let implementation = &source[start..end];
        assert!(implementation.contains("if force"));
        assert!(implementation.contains("force_power_off_owned_machine"));
        assert!(implementation.contains("WinBranch/Ownership"));
        assert!(implementation.contains("branch/{branch_id}"));
        assert!(implementation.contains("initial_state.saved"));
        assert!(implementation.contains("owned_force_power_off"));
    }

    #[test]
    fn bcd_debug_parser_requires_an_explicit_yes_or_no_value() {
        assert!(parse_bcd_debug_enabled("debug                  Yes\r\n").unwrap());
        assert!(!parse_bcd_debug_enabled("debug                  No\r\n").unwrap());
        assert!(parse_bcd_debug_enabled("debug                  Maybe\r\n").is_err());
        assert!(parse_bcd_debug_enabled("identifier {current}\r\n").is_err());
    }

    #[test]
    fn branch_screenshot_uses_native_capture_and_never_overwrites() {
        let source = native_implementation_source();
        let start = source
            .find("pub fn screenshot_branch")
            .expect("branch screenshot implementation");
        let end = source[start..]
            .find("pub fn branch_powershell")
            .map(|offset| start + offset)
            .expect("next branch method");
        let implementation = &source[start..end];
        assert!(implementation.contains("capture_primary_screen_png"));
        assert!(implementation.contains("create_new(true)"));
        assert!(implementation.contains("sha256_file"));
        assert!(implementation.contains("branch screenshot requires a Running VM"));
    }

    #[test]
    fn branch_powershell_upgrades_the_agent_before_applying_current_policy() {
        let source = native_implementation_source();
        let start = source.find("pub fn branch_powershell").unwrap();
        let end = source[start..]
            .find("pub fn branch_file_root")
            .map(|offset| start + offset)
            .unwrap();
        let implementation = &source[start..end];
        assert!(implementation.contains("stage_current_agent"));
        assert!(implementation.contains("ensure_current_agent_service"));
        assert!(implementation.contains("powershell.branch.execute"));
        assert!(
            implementation.find("ensure_current_agent_service").unwrap()
                < implementation.find("powershell.branch.execute").unwrap()
        );
    }

    #[test]
    fn kb_branch_allows_ubr_to_change_but_keeps_base_build_identity() {
        let source = native_implementation_source();
        let immutable = source
            .find("let mut immutable_identity_fields")
            .expect("branch identity drift policy");
        let end = source[immutable..]
            .find("let _initial_agent_health")
            .map(|offset| immutable + offset)
            .expect("agent health follows identity validation");
        let policy = &source[immutable..end];
        assert!(policy.contains("\"build\""));
        assert!(policy.contains("if kb.is_none()"));
        assert!(policy.contains("push(\"ubr\")"));
    }

    #[test]
    fn base_freezes_automatic_updates_before_shutdown_and_cold_snapshot() {
        let source = native_implementation_source();
        let freeze = source
            .rfind("\"update.policy.freeze\"")
            .expect("base automatic update freeze operation");
        let shutdown = source[freeze..]
            .find("\"shutdown\"")
            .map(|offset| freeze + offset)
            .expect("base shutdown operation");
        let snapshot = source[shutdown..]
            .find("take_offline_snapshot")
            .map(|offset| shutdown + offset)
            .expect("base cold snapshot");
        assert!(freeze < shutdown);
        assert!(shutdown < snapshot);
        verify_update_policy_frozen(
            &json!({
                "automatic_updates_disabled": true,
                "updates_remain_manually_serviceable": true,
                "no_auto_update": 1,
                "service_state": "Stopped",
                "service_start_mode": "Manual"
            }),
            "base",
        )
        .unwrap();
        assert!(verify_update_policy_frozen(&json!({}), "base").is_err());
    }

    #[test]
    fn base_enables_kernel_debugging_before_shutdown_and_cold_snapshot() {
        let source = native_implementation_source();
        let enable = source
            .rfind("\"debug.enable\"")
            .expect("base kernel-debug enable operation");
        let status = source[enable..]
            .find("\"debug.status\"")
            .map(|offset| enable + offset)
            .expect("base kernel-debug status operation");
        let checkpoint = source[status..]
            .find("base_kernel_debug_enabled_verified")
            .map(|offset| status + offset)
            .expect("base kernel-debug verification checkpoint");
        let shutdown = source[checkpoint..]
            .find("\"shutdown\"")
            .map(|offset| checkpoint + offset)
            .expect("base shutdown operation");
        let snapshot = source[shutdown..]
            .find("take_offline_snapshot")
            .map(|offset| shutdown + offset)
            .expect("base cold snapshot");
        assert!(enable < status && status < checkpoint);
        assert!(checkpoint < shutdown && shutdown < snapshot);
    }

    #[test]
    fn base_suppresses_interactive_recovery_before_shutdown_and_cold_snapshot() {
        let source = native_implementation_source();
        let suppress = source
            .rfind("\"boot.recovery.suppress\"")
            .expect("base recovery suppression operation");
        let checkpoint = source[suppress..]
            .find("interactive_boot_recovery_suppressed")
            .map(|offset| suppress + offset)
            .expect("base recovery checkpoint");
        let shutdown = source[checkpoint..]
            .find("\"shutdown\"")
            .map(|offset| checkpoint + offset)
            .expect("base shutdown operation");
        let snapshot = source[shutdown..]
            .find("take_offline_snapshot")
            .map(|offset| shutdown + offset)
            .expect("base cold snapshot");
        assert!(suppress < checkpoint && checkpoint < shutdown && shutdown < snapshot);
        verify_interactive_recovery_suppressed(
            &json!({
                "recovery_enabled": false,
                "recovery_ui_suppressed": true,
                "boot_failures_ignored": true,
                "display_boot_menu": false,
                "boot_menu_timeout_seconds": 0,
                "normal_boot_preferred": true
            }),
            "base",
        )
        .unwrap();
        assert!(verify_interactive_recovery_suppressed(&json!({}), "base").is_err());
    }

    #[test]
    fn agent_drift_uses_local_system_self_upgrade_not_a_user_highest_task() {
        let source = native_implementation_source();
        let production = source.split("#[cfg(test)]").next().unwrap();
        assert!(production.contains("\"agent.upgrade\""));
        assert!(!production.contains("run_highest_guest_task"));
        assert!(!production.contains("WinBranch-Agent-Repair"));
    }

    #[test]
    fn exchange_paths_cannot_escape_or_address_reserved_windows_names() {
        assert_eq!(
            normalize_exchange_relative(r"fixtures\nested\sample.sys").unwrap(),
            "fixtures/nested/sample.sys"
        );
        for rejected in [
            r"C:\Windows\System32\drivers\disk.sys",
            r"..\escape",
            r"fixtures\..\escape",
            r"fixtures\NUL.log",
            r"fixtures\bad:name",
            r"\\server\share\file",
        ] {
            assert!(normalize_exchange_relative(rejected).is_err(), "{rejected}");
        }
        let root = exchange_guest_root("project-1", "branch-1").unwrap();
        assert_eq!(
            root,
            r"C:\ProgramData\WinBranch\exchange\project-1\branch-1"
        );
    }

    #[test]
    fn host_exchange_plan_is_recursive_and_content_hashed() {
        let temporary = tempfile::tempdir().unwrap();
        let source = temporary.path().join("fixture");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("one.txt"), b"one").unwrap();
        fs::write(source.join("nested").join("two.bin"), b"two").unwrap();
        let plan = build_host_source_plan(temporary.path(), Path::new("fixture")).unwrap();
        assert_eq!(plan.kind, "directory");
        assert_eq!(plan.files.len(), 2);
        assert!(plan.directories.contains(&"nested".to_owned()));
        assert!(plan.files.iter().all(|file| file.sha256.len() == 64));
    }

    #[test]
    fn user_exchange_is_separate_from_agent_control_and_internal_artifacts() {
        let source = native_implementation_source();
        let start = source
            .find("pub fn branch_file_root")
            .expect("file exchange methods");
        let end = source[start..]
            .find("pub fn destroy_branch")
            .map(|offset| start + offset)
            .expect("end of file exchange methods");
        let implementation = &source[start..end];
        assert!(implementation.contains("file.exchange.prepare"));
        assert!(implementation.contains("file.exchange.inspect"));
        assert!(implementation.contains("stage_current_agent"));
        assert!(implementation.contains("copy_to_guest"));
        assert!(implementation.contains("copy_guest_file_verified"));
        assert!(!implementation.contains(r"C:\ProgramData\WinBranch\inbox"));
        assert!(!implementation.contains(r"C:\ProgramData\WinBranch\artifacts"));
        assert!(!implementation.contains("remove_dir_all"));
    }

    #[test]
    fn cancellation_is_consumed_before_the_next_mutation_side_effect() {
        fn unavailable_backend() -> Result<Box<dyn HypervisorBackend>> {
            bail!("backend must not be reached after cancellation")
        }
        let store = StateStore::open_memory().unwrap();
        let request = json!({});
        let operation = store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch"),
                    operation: "branch.start",
                    request: &request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: 1,
                    owner_process_started_at: Some(1),
                    owner_user_sid: Some("S-1-5-21-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &["project/lab/branch/branch".to_owned()],
            )
            .unwrap();
        store
            .request_operation_cancel(&operation.operation_id)
            .unwrap();
        let orchestrator = NativeOrchestrator::new(store, ".", unavailable_backend);
        orchestrator.set_active_operation(Some(operation.operation_id.clone()));

        let error = orchestrator
            .start_branch("lab", Some("branch"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("OPERATION_CANCELLED"));
        let checkpoint = orchestrator
            .store()
            .operation(&operation.operation_id)
            .unwrap()
            .unwrap();
        assert_eq!(checkpoint.checkpoint, "branch_start_preflight");
        assert_eq!(
            checkpoint.status,
            winbranch_state::OperationStatus::CancelRequested
        );
        orchestrator
            .store()
            .interrupt_operation(
                &operation.operation_id,
                "test cancellation",
                "STOPPED_AT_PERSISTED_CHECKPOINT",
                &json!([]),
            )
            .unwrap();
    }

    #[test]
    fn artifact_catalog_paths_are_instance_scoped_and_legacy_is_read_only() {
        fn unavailable_backend() -> Result<Box<dyn HypervisorBackend>> {
            bail!("artifact catalog must not initialize VirtualBox")
        }
        let directory = tempfile::tempdir().unwrap();
        let orchestrator = NativeOrchestrator::new(
            StateStore::open_memory().unwrap(),
            directory.path(),
            unavailable_backend,
        );
        let scoped = ArtifactRecord {
            artifact_id: "artifact-1".to_owned(),
            project_id: "lab".to_owned(),
            branch_id: "branch".to_owned(),
            branch_instance_id: Some("instance-1".to_owned()),
            snapshot_uuid: None,
            materialization_id: Some("materialization-1".to_owned()),
            provenance_namespace: Some(
                "materializations/materialization-1/operations/op-1".to_owned(),
            ),
            legacy_unscoped: false,
            relative_path: "system/inventory.json".to_owned(),
            sha256: "a".repeat(64),
            size_bytes: 1,
            source_branch_uuid: "vm-1".to_owned(),
            recipe_hash: "recipe".to_owned(),
            created_at: Utc::now(),
        };
        assert_eq!(
            orchestrator.artifact_record_path(&scoped).unwrap(),
            directory
                .path()
                .join("artifacts")
                .join("instance-1")
                .join("materializations")
                .join("materialization-1")
                .join("operations")
                .join("op-1")
                .join("system")
                .join("inventory.json")
        );
        let legacy = ArtifactRecord {
            legacy_unscoped: true,
            branch_instance_id: None,
            materialization_id: None,
            provenance_namespace: None,
            ..scoped
        };
        let entry = orchestrator.artifact_catalog_entry(legacy).unwrap();
        assert!(entry.migration_guidance.unwrap().contains("read-only"));
        assert!(
            entry
                .expected_path
                .ends_with("artifacts/branch/system/inventory.json")
        );
    }

    #[test]
    fn artifact_prune_candidate_is_partial_only_age_bound_and_scope_bound() {
        let directory = tempfile::tempdir().unwrap();
        let artifact_root = directory.path().join("artifacts");
        let instance = artifact_root.join("instance-1");
        fs::create_dir_all(&instance).unwrap();
        let partial = instance.join(".inventory.op-1.partial");
        fs::write(&partial, b"partial evidence").unwrap();
        assert!(
            artifact_prune_candidate(&artifact_root, &partial)
                .unwrap()
                .is_none()
        );
        let candidate =
            artifact_prune_candidate_with_minimum_age(&artifact_root, &partial, Duration::ZERO)
                .unwrap()
                .unwrap();
        assert_eq!(candidate.reason, "unindexed-stale-partial");
        assert_eq!(candidate.sha256.len(), 64);

        let final_file = instance.join("inventory.json");
        fs::write(&final_file, b"verified").unwrap();
        assert!(
            artifact_prune_candidate_with_minimum_age(&artifact_root, &final_file, Duration::ZERO)
                .unwrap()
                .is_none()
        );
        let outside = directory.path().join("outside.partial");
        fs::write(&outside, b"outside").unwrap();
        assert!(
            artifact_prune_candidate_with_minimum_age(&artifact_root, &outside, Duration::ZERO)
                .is_err()
        );
    }

    #[test]
    fn artifact_catalog_verify_and_export_preserve_immutable_source() {
        fn unavailable_backend() -> Result<Box<dyn HypervisorBackend>> {
            bail!("artifact operations must not initialize VirtualBox")
        }
        let directory = tempfile::tempdir().unwrap();
        let store = StateStore::open_memory().unwrap();
        store.save_project("lab", "recipe", &json!({})).unwrap();
        let iso = store
            .save_iso_fingerprint(IsoFingerprint {
                canonical_path: "C:\\fixture.iso",
                size_bytes: 1,
                sha256: "aa",
                os_type_id: Some("Windows11_64"),
                os_version: None,
                os_flavor: None,
                languages: None,
                hints: None,
                unattended_supported: Some(true),
                images: &json!([]),
                status: "READY",
                last_error: None,
            })
            .unwrap();
        store
            .ensure_native_base(NewNativeBase {
                project_id: "lab",
                base_id: "base",
                spec_hash: "base-spec",
                spec: &json!({}),
                spec_source_path: "base.yaml",
                vm_name: "base",
                snapshot_name: "frozen-base",
                iso_id: &iso.iso_id,
                iso_sha256: &iso.sha256,
                ownership_marker: "owned",
            })
            .unwrap();
        store
            .ensure_native_branch(NewNativeBranch {
                project_id: "lab",
                branch_id: "branch",
                base_id: "base",
                clone_name: "branch",
                recipe_hash: "recipe",
                kb_number: None,
            })
            .unwrap();
        let instance = store
            .ensure_active_branch_instance("lab", "branch", None)
            .unwrap();
        let source_operation = store
            .begin_operation(
                winbranch_state::NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch"),
                    operation: "collect",
                    request: &json!({}),
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: 1,
                    owner_process_started_at: Some(1),
                    owner_user_sid: Some("sid"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &["project/lab/branch/branch".to_owned()],
            )
            .unwrap();
        let materialization = store
            .append_materialization(winbranch_state::NewMaterialization {
                branch_instance_id: &instance.branch_instance_id,
                snapshot_uuid: None,
                source_snapshot_uuid: None,
                origin: MaterializationOrigin::ExternalReconcile,
                verification_state: VerificationState::Verified,
                captured_lifecycle: Some("READY"),
                restored_by_operation_id: Some(&source_operation.operation_id),
                working_fingerprint: "artifact-export-fixture",
            })
            .unwrap();
        let namespace = format!(
            "materializations/{}/operations/{}",
            materialization.materialization_id, source_operation.operation_id
        );
        let source_path = directory
            .path()
            .join("artifacts")
            .join(&instance.branch_instance_id)
            .join(&namespace)
            .join("system")
            .join("inventory.json");
        fs::create_dir_all(source_path.parent().unwrap()).unwrap();
        fs::write(&source_path, br#"{"status":"verified"}"#).unwrap();
        let source_hash = sha256_file(&source_path).unwrap();
        let artifact = store
            .record_artifact(winbranch_state::NewArtifact {
                project_id: "lab",
                branch_id: "branch",
                branch_instance_id: &instance.branch_instance_id,
                snapshot_uuid: None,
                materialization_id: &materialization.materialization_id,
                provenance_namespace: &namespace,
                relative_path: "system/inventory.json",
                sha256: &source_hash,
                size_bytes: fs::metadata(&source_path).unwrap().len(),
                source_branch_uuid: "vm-fixture",
                recipe_hash: "recipe",
            })
            .unwrap();
        store
            .complete_operation(&source_operation.operation_id, None)
            .unwrap();
        let export_operation = store
            .begin_operation(
                winbranch_state::NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch"),
                    operation: "artifact.export",
                    request: &json!({"artifact_id":artifact.artifact_id}),
                    previous_lifecycle: None,
                    checkpoint: "accepted",
                    owner_pid: 1,
                    owner_process_started_at: Some(1),
                    owner_user_sid: Some("sid"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &[format!("artifact/{}", artifact.artifact_id)],
            )
            .unwrap();
        let orchestrator = NativeOrchestrator::new(store, directory.path(), unavailable_backend);
        orchestrator.set_active_operation(Some(export_operation.operation_id.clone()));
        let catalog = orchestrator.artifact_list("lab", Some("branch")).unwrap();
        assert_eq!(catalog.artifacts.len(), 1);
        assert!(catalog.artifacts[0].file_present);
        assert!(
            orchestrator
                .artifact_verify("lab", &artifact.artifact_id)
                .unwrap()
                .verified
        );
        let destination = directory.path().join("exports");
        let exported = orchestrator
            .artifact_export("lab", &artifact.artifact_id, &destination)
            .unwrap();
        assert!(exported.exported_path.is_file());
        assert!(exported.manifest_path.is_file());
        assert_eq!(sha256_file(&exported.exported_path).unwrap(), source_hash);
        assert!(source_path.is_file());
        assert_eq!(
            orchestrator
                .store()
                .artifact(&artifact.artifact_id)
                .unwrap()
                .unwrap(),
            artifact
        );
    }
}
