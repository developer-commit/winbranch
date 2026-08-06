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
    BaseFinalizeReport, BaseMachineResources, BaseMachineSpec, GuestAdditionsInfo,
    GuestFileCopyRequest, GuestProcessReport, GuestProcessRequest, HostEnvironment,
    HypervisorBackend, IsoInspection, LinkedCloneResult, LinkedCloneSpec, MachineStateInfo,
    NatRedirectRule, OwnedMachineDeleteSpec, ProgressReport, SerialPortState, SnapshotResult,
    UnattendedInstallRequest, discover_isos,
};
use winbranch_state::{
    ArtifactRecord, BranchDestroyAudit, BranchInstanceRecord, IsoFingerprint, IsoResource,
    ManagedSnapshotRecord, MaterializationOrigin, MaterializationRecord, NewNativeBase,
    NewNativeBranch, NewOperationReceipt, NewPayload, NewPayloadRun, OperationReceiptRecord,
    PayloadRecord, PayloadRunRecord, StateStore, VerificationState,
};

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
    pub guest_additions: Option<GuestAdditionsInfo>,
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
    pub guest_additions: GuestAdditionsInfo,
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
    pub guest_additions: GuestAdditionsInfo,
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
    store: StateStore,
    workspace: PathBuf,
    backend_factory: fn() -> Result<Box<dyn HypervisorBackend>>,
    host_memory_reserve_mb: Option<u64>,
    active_operation_id: RefCell<Option<String>>,
}

impl NativeOrchestrator {
    pub fn new(
        store: StateStore,
        workspace: impl Into<PathBuf>,
        backend_factory: fn() -> Result<Box<dyn HypervisorBackend>>,
    ) -> Self {
        Self {
            store,
            workspace: workspace.into(),
            backend_factory,
            host_memory_reserve_mb: None,
            active_operation_id: RefCell::new(None),
        }
    }

    pub fn with_host_memory_reserve(mut self, reserve_mb: Option<u64>) -> Self {
        self.host_memory_reserve_mb = reserve_mb;
        self
    }

    pub fn store(&self) -> &StateStore {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut StateStore {
        &mut self.store
    }

    pub(crate) fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn set_active_operation(&self, operation_id: Option<String>) {
        *self.active_operation_id.borrow_mut() = operation_id;
    }

    pub(crate) fn active_operation_id(&self) -> Result<String> {
        self.active_operation_id
            .borrow()
            .clone()
            .ok_or_else(|| anyhow!("snapshot mutation requires a tracked operation"))
    }

    pub(crate) fn connect_backend(&self) -> Result<Box<dyn HypervisorBackend>> {
        (self.backend_factory)()
    }

    fn operation_checkpoint(&self, checkpoint: &str) -> Result<()> {
        let Some(operation_id) = self.active_operation_id.borrow().clone() else {
            return Ok(());
        };
        self.store
            .heartbeat_operation(&operation_id, Some(checkpoint))?;
        if self.store.operation_cancel_requested(&operation_id)? {
            bail!(
                "OPERATION_CANCELLED: operation {operation_id} stopped at safe checkpoint {checkpoint}"
            );
        }
        Ok(())
    }

    pub fn scan_isos(&self) -> Result<IsoScanReport> {
        self.operation_checkpoint("iso_scan_started")?;
        let operation_id = self.active_operation_id()?;
        let backend = (self.backend_factory)()?;
        let environment = backend.host_environment();
        if environment.architecture != "x86_64" {
            bail!("ENVIRONMENT_BLOCKED: Windows x64 ISOs require an x86_64 host");
        }
        let paths = discover_isos(&self.workspace)?;
        self.store.append_operation_event(
            &operation_id,
            "INTENT",
            "iso_scan_scope_discovered",
            &json!({"scope":self.workspace,"discovered":paths.len()}),
            None,
            Some("iso-scan-scope"),
        )?;
        let mut resources = Vec::new();
        let mut failures = Vec::new();
        let mut inspected = Vec::new();
        for (offset, path) in paths.iter().enumerate() {
            let index = offset + 1;
            self.operation_checkpoint(&format!("iso_inspection_{index}_of_{}", paths.len()))?;
            let requested_key = format!("iso-inspection-{index}-requested");
            self.store.append_operation_event(
                &operation_id,
                "SIDE_EFFECT_REQUESTED",
                "iso_inspection_requested",
                &json!({"index":index,"total":paths.len(),"path":path}),
                None,
                Some(&requested_key),
            )?;
            match backend.inspect_iso(path) {
                Ok(inspection) => {
                    resources.push(self.persist_iso(&inspection)?);
                    inspected.push(json!({"index":index,"path":path,"status":"REGISTERED"}));
                }
                Err(error) => {
                    let failure = json!({
                        "path": path,
                        "code": "ISO_INSPECTION_FAILED",
                        "message": format!("{error:#}"),
                    });
                    inspected.push(json!({"index":index,"path":path,"status":"FAILED"}));
                    failures.push(failure);
                }
            }
            let observed_key = format!("iso-inspection-{index}-observed");
            self.store.append_operation_event(
                &operation_id,
                "SIDE_EFFECT_OBSERVED",
                "iso_inspection_observed",
                inspected.last().expect("inspection result was recorded"),
                None,
                Some(&observed_key),
            )?;
        }
        Ok(IsoScanReport {
            schema_version: 1,
            scan_scope: self.workspace.clone(),
            environment,
            discovered: paths.len(),
            inspected,
            resources,
            failures,
        })
    }

    pub fn register_iso(&self, source: &Path) -> Result<IsoResource> {
        self.operation_checkpoint("iso_registration_started")?;
        let path = if source.is_absolute() {
            source.to_path_buf()
        } else {
            self.workspace.join(source)
        };
        let backend = (self.backend_factory)()?;
        let environment = backend.host_environment();
        if environment.architecture != "x86_64" {
            bail!("ENVIRONMENT_BLOCKED: Windows x64 ISOs require an x86_64 host");
        }
        let inspection = backend.inspect_iso(&path)?;
        self.persist_iso(&inspection)
    }

    pub fn iso_resources(&self) -> Result<Vec<IsoResource>> {
        Ok(self.store.iso_resources()?)
    }

    pub fn iso_resource(&self, iso_id: &str) -> Result<IsoResource> {
        self.store
            .iso_resource(iso_id)?
            .ok_or_else(|| anyhow!("ISO resource {iso_id:?} does not exist"))
    }

    pub fn set_credential(
        &self,
        credential_id: &str,
        username: Option<&str>,
        password: &str,
    ) -> Result<CredentialReport> {
        self.operation_checkpoint("credential_write_started")?;
        validate_identifier("credential", credential_id)?;
        validate_strong_password(password)?;
        self.store.save_plaintext_credential(
            GUEST_CREDENTIAL_KIND,
            credential_id,
            username,
            password,
        )?;
        let store_target =
            format!("sqlite:plaintext_credentials/{GUEST_CREDENTIAL_KIND}/{credential_id}");
        Ok(CredentialReport {
            credential_id: credential_id.to_owned(),
            username: username.map(str::to_owned),
            store_target,
            generated: false,
        })
    }

    pub fn show_credential(&self, credential_id: &str) -> Result<CredentialView> {
        validate_identifier("credential", credential_id)?;
        let password = self.credential_password(credential_id)?;
        let credential = self
            .store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, credential_id)?;
        Ok(CredentialView {
            credential_id: credential_id.to_owned(),
            username: credential.and_then(|credential| credential.username),
            password,
            store_target: format!(
                "sqlite:plaintext_credentials/{GUEST_CREDENTIAL_KIND}/{credential_id}"
            ),
            warning: "This command intentionally reveals a VM administrator password. The password is stored as plaintext in the project SQLite database by explicit product policy; protect the database and do not redirect this output to logs, CI artifacts, or shell history.",
        })
    }

    pub fn credential_status(&self, credential_id: &str) -> Result<CredentialStatusReport> {
        validate_identifier("credential", credential_id)?;
        let credential = self
            .store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, credential_id)?;
        Ok(CredentialStatusReport {
            credential_id: credential_id.to_owned(),
            present: credential.is_some(),
            username: credential.and_then(|value| value.username),
            scope: "global guest-admin credential; not project- or branch-scoped",
            store_target: format!(
                "sqlite:plaintext_credentials/{GUEST_CREDENTIAL_KIND}/{credential_id}"
            ),
            secret_revealed: false,
        })
    }

    pub fn ensure_credential(
        &self,
        credential_id: &str,
        username: &str,
    ) -> Result<CredentialReport> {
        validate_identifier("credential", credential_id)?;
        if let Some(existing) = self
            .store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, credential_id)?
        {
            let store_target =
                format!("sqlite:plaintext_credentials/{GUEST_CREDENTIAL_KIND}/{credential_id}");
            if existing.username.as_deref() != Some(username) {
                self.store.save_plaintext_credential(
                    GUEST_CREDENTIAL_KIND,
                    credential_id,
                    Some(username),
                    &existing.secret,
                )?;
            }
            return Ok(CredentialReport {
                credential_id: credential_id.to_owned(),
                username: Some(username.to_owned()),
                store_target,
                generated: false,
            });
        }
        let password = format!(
            "Wb!{}-{}a9Z#",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        self.store.save_plaintext_credential(
            GUEST_CREDENTIAL_KIND,
            credential_id,
            Some(username),
            &password,
        )?;
        let store_target =
            format!("sqlite:plaintext_credentials/{GUEST_CREDENTIAL_KIND}/{credential_id}");
        Ok(CredentialReport {
            credential_id: credential_id.to_owned(),
            username: Some(username.to_owned()),
            store_target,
            generated: true,
        })
    }

    pub(crate) fn credential_password(&self, credential_id: &str) -> Result<String> {
        self.store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, credential_id)?
            .map(|credential| credential.secret)
            .ok_or_else(|| {
                anyhow!("credential {credential_id:?} is missing from the project SQLite database")
            })
    }

    fn ensure_agent_tcp_token(&self, credential_id: &str) -> Result<String> {
        if let Some(credential) = self
            .store
            .plaintext_credential(AGENT_TCP_CREDENTIAL_KIND, credential_id)?
        {
            return Ok(credential.secret);
        }
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        self.store.save_plaintext_credential(
            AGENT_TCP_CREDENTIAL_KIND,
            credential_id,
            None,
            &token,
        )?;
        Ok(token)
    }

    fn agent_tcp_token(&self, credential_id: &str) -> Result<String> {
        self.store
            .plaintext_credential(AGENT_TCP_CREDENTIAL_KIND, credential_id)?
            .map(|credential| credential.secret)
            .ok_or_else(|| {
                anyhow!(
                    "agent TCP token {credential_id:?} is missing from the project SQLite database"
                )
            })
    }

    pub fn load_base_spec(&self, source: &Path) -> Result<LoadedBaseSpec> {
        let source_path = if source.is_absolute() {
            source.to_path_buf()
        } else {
            self.workspace.join(source)
        };
        let source_path = fs::canonicalize(&source_path).with_context(|| {
            format!("failed to canonicalize base spec {}", source_path.display())
        })?;
        let text = fs::read_to_string(&source_path)
            .with_context(|| format!("failed to read base spec {}", source_path.display()))?;
        let spec: BaseSpec = serde_yaml::from_str(&text)
            .with_context(|| format!("invalid base spec {}", source_path.display()))?;
        validate_base_spec(&spec)?;
        let hash = content_hash(&spec)?;
        let base_dir = source_path
            .parent()
            .unwrap_or(&self.workspace)
            .to_path_buf();
        Ok(LoadedBaseSpec {
            spec,
            hash,
            source_path,
            base_dir,
        })
    }

    pub fn set_cursor(&self, project: &str, branch: &str) -> Result<Value> {
        self.operation_checkpoint("cursor_update_started")?;
        validate_identifier("project", project)?;
        validate_identifier("branch", branch)?;
        if self.store.native_branch(project, branch)?.is_none() {
            bail!("branch {project}/{branch} does not exist");
        }
        self.store.set_cursor(project, branch)?;
        Ok(json!({"project":project,"current_branch":branch}))
    }

    pub fn current(&self, project: &str) -> Result<Value> {
        Ok(json!({"project": project, "current_branch": self.store.cursor(project)?}))
    }

    pub fn branch_history(&self, project: &str, branch_id: &str) -> Result<BranchHistoryReport> {
        validate_identifier("project", project)?;
        validate_identifier("branch", branch_id)?;
        let instances = self.store.branch_instances(project, branch_id)?;
        if instances.is_empty() {
            bail!("BRANCH_HISTORY_NOT_FOUND: branch {project}/{branch_id} has no instance history");
        }
        let mut history = Vec::with_capacity(instances.len());
        for instance in instances {
            let artifacts = self
                .store
                .artifacts_for_instance(&instance.branch_instance_id)?
                .into_iter()
                .map(|artifact| self.artifact_catalog_entry(artifact))
                .collect::<Result<Vec<_>>>()?;
            history.push(BranchInstanceHistory {
                audit: self
                    .store
                    .branch_destroy_audit(&instance.branch_instance_id)?,
                snapshots: self.store.managed_snapshots(&instance.branch_instance_id)?,
                materializations: self
                    .store
                    .materializations_for_instance(&instance.branch_instance_id)?,
                artifacts,
                instance,
            });
        }
        Ok(BranchHistoryReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: branch_id.to_owned(),
            instances: history,
        })
    }

    pub fn branch_abandon_plan(
        &self,
        project: &str,
        branch_id: &str,
        policy: &str,
        reason: &str,
    ) -> Result<BranchAbandonPlan> {
        validate_identifier("project", project)?;
        validate_identifier("branch", branch_id)?;
        if !matches!(policy, "keep" | "archive") {
            bail!("USAGE_ERROR: abandon policy must be keep or archive for this plan");
        }
        let reason = reason.trim();
        if reason.is_empty() {
            bail!("USAGE_ERROR: branch abandon requires a non-empty --reason");
        }
        let branch = self
            .store
            .native_branch(project, branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let machine_state = branch
            .vm_uuid
            .as_deref()
            .map(|vm_uuid| (self.backend_factory)()?.machine_state(vm_uuid))
            .transpose()?;
        let mut blockers = Vec::new();
        if policy == "archive"
            && machine_state
                .as_ref()
                .is_some_and(|state| !state.powered_off || state.saved)
        {
            blockers.push(
                "BRANCH_ARCHIVE_REQUIRES_COLD: stop the branch normally before archive".to_owned(),
            );
        }
        let branch_instance_id = self
            .store
            .active_branch_instance(project, branch_id)?
            .map(|instance| instance.branch_instance_id);
        let mut plan = BranchAbandonPlan {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: branch_id.to_owned(),
            branch_instance_id,
            vm_uuid: branch.vm_uuid,
            policy: policy.to_owned(),
            reason: reason.to_owned(),
            lifecycle_before: branch.state.to_string(),
            machine_state,
            preserved: vec![
                "owned VM and media".to_owned(),
                "branch instance and snapshot audit".to_owned(),
                "materialization, operation receipts and artifacts".to_owned(),
            ],
            blockers,
            plan_hash: String::new(),
        };
        plan.plan_hash = content_hash(&json!({
            "policy_version":"branch-abandon-v1",
            "project":plan.project,
            "branch_id":plan.branch_id,
            "branch_instance_id":plan.branch_instance_id,
            "vm_uuid":plan.vm_uuid,
            "policy":plan.policy,
            "reason":plan.reason,
            "lifecycle_before":plan.lifecycle_before,
            "machine_state":plan.machine_state,
            "blockers":plan.blockers,
        }))?;
        Ok(plan)
    }

    pub fn branch_abandon(
        &self,
        project: &str,
        branch_id: &str,
        policy: &str,
        reason: &str,
        confirm_plan: &str,
    ) -> Result<BranchAbandonReport> {
        self.operation_checkpoint("branch_abandon_preflight")?;
        let operation_id = self.active_operation_id()?;
        let plan = self.branch_abandon_plan(project, branch_id, policy, reason)?;
        if plan.plan_hash != confirm_plan {
            bail!("PLAN_STALE: expected --confirm-plan {}", plan.plan_hash);
        }
        if !plan.blockers.is_empty() {
            bail!("BRANCH_ABANDON_BLOCKED: {}", plan.blockers.join("; "));
        }
        self.store.append_operation_event(
            &operation_id,
            "INTENT",
            "branch_abandon_plan_verified",
            &serde_json::to_value(&plan)?,
            Some(&plan.plan_hash),
            Some("branch-abandon-intent"),
        )?;
        let error = format!(
            "BRANCH_ABANDONED_{}: {}",
            policy.to_ascii_uppercase(),
            reason.trim()
        );
        self.store.update_native_branch_state(
            project,
            branch_id,
            NativeBranchState::Failed,
            Some("branch_abandoned"),
            Some(&error),
            false,
        )?;
        let cursor_cleared = self.store.clear_cursor_if(project, branch_id)?;
        let final_machine_state = plan
            .vm_uuid
            .as_deref()
            .map(|vm_uuid| (self.backend_factory)()?.machine_state(vm_uuid))
            .transpose()?;
        let after = json!({
            "lifecycle":"FAILED",
            "abandon_policy":policy,
            "cursor_cleared":cursor_cleared,
            "machine_state":final_machine_state,
        });
        let request_hash = content_hash(&json!({"policy":policy,"reason":reason}))?;
        let receipt = self.store.create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "ABANDONED",
            request_hash: &request_hash,
            plan_hash: Some(&plan.plan_hash),
            before: &serde_json::to_value(&plan)?,
            after: &after,
            changes: &json!({"lifecycle":"FAILED","cursor_cleared":cursor_cleared}),
            warnings: &json!([
                "VM and durable evidence were preserved; use branch destroy --dry-run for deletion"
            ]),
            next_actions: &json!([
                format!("winbranch branch history {branch_id} --project {project}"),
                format!("winbranch branch destroy {branch_id} --dry-run --project {project}"),
            ]),
        })?;
        Ok(BranchAbandonReport {
            schema_version: 1,
            plan,
            lifecycle_after: "FAILED".to_owned(),
            cursor_cleared,
            final_machine_state,
            receipt,
        })
    }

    pub fn artifact_list(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<ArtifactListReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let instances = self.store.branch_instances(project, &branch_id)?;
        let artifacts = self
            .store
            .artifacts(project, &branch_id)?
            .into_iter()
            .map(|artifact| self.artifact_catalog_entry(artifact))
            .collect::<Result<Vec<_>>>()?;
        if instances.is_empty() && artifacts.is_empty() {
            bail!(
                "ARTIFACT_BRANCH_NOT_FOUND: branch {project}/{branch_id} has no instance or legacy artifact history"
            );
        }
        let legacy_unscoped_count = artifacts
            .iter()
            .filter(|entry| entry.record.legacy_unscoped)
            .count();
        Ok(ArtifactListReport {
            schema_version: 1,
            manifest_schema_version: 1,
            project: project.to_owned(),
            branch_id,
            instances,
            artifacts,
            legacy_unscoped_count,
        })
    }

    pub fn artifact_verify(
        &self,
        project: &str,
        artifact_id: &str,
    ) -> Result<ArtifactVerifyReport> {
        let artifact = self.store.artifact(artifact_id)?.ok_or_else(|| {
            anyhow!("ARTIFACT_NOT_FOUND: artifact {artifact_id:?} does not exist")
        })?;
        if artifact.project_id != project {
            bail!(
                "ARTIFACT_PROJECT_MISMATCH: artifact {artifact_id} belongs to project {}",
                artifact.project_id
            );
        }
        let path = self.artifact_record_path(&artifact)?;
        let metadata = fs::metadata(&path).ok();
        let actual_size_bytes = metadata.as_ref().map(fs::Metadata::len);
        let actual_sha256 = metadata
            .as_ref()
            .filter(|metadata| metadata.is_file())
            .map(|_| sha256_file(&path))
            .transpose()?;
        let size_matches = actual_size_bytes == Some(artifact.size_bytes);
        let hash_matches = actual_sha256.as_deref() == Some(artifact.sha256.as_str());
        Ok(ArtifactVerifyReport {
            schema_version: 1,
            project: project.to_owned(),
            artifact: artifact.clone(),
            path,
            present: metadata.is_some(),
            size_matches,
            hash_matches,
            actual_size_bytes,
            actual_sha256,
            verified: size_matches && hash_matches,
            migration_guidance: artifact.legacy_unscoped.then_some(
                "legacy unscoped artifact is read-only; export it to a scoped manifest instead of mutating its catalog row",
            ),
        })
    }

    pub fn artifact_export(
        &self,
        project: &str,
        artifact_id: &str,
        destination: &Path,
    ) -> Result<ArtifactExportReport> {
        let operation_id = self.active_operation_id()?;
        if !destination.is_absolute() {
            bail!("ARTIFACT_EXPORT_PATH_INVALID: --destination must be an absolute directory");
        }
        let verified = self.artifact_verify(project, artifact_id)?;
        if !verified.verified {
            bail!(
                "ARTIFACT_VERIFY_FAILED: artifact {artifact_id} must pass size and SHA-256 verification before export"
            );
        }
        ensure_host_existing_ancestors_no_reparse(destination)?;
        let export_root = destination.join(artifact_id);
        if export_root.exists() {
            bail!(
                "ARTIFACT_EXPORT_CONFLICT: export directory already exists: {}",
                export_root.display()
            );
        }
        fs::create_dir_all(destination)?;
        ensure_host_existing_ancestors_no_reparse(destination)?;
        let partial_root = destination.join(format!(
            ".{artifact_id}.{operation_id}.{}.partial",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir(&partial_root)?;
        let relative = safe_artifact_relative_path(&verified.artifact.relative_path)?;
        let exported_path = export_root.join(&relative);
        let partial_exported_path = partial_root.join(&relative);
        if let Some(parent) = partial_exported_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let partial = artifact_partial_path(&partial_exported_path, &operation_id)?;
        let mut source = fs::File::open(&verified.path)?;
        let mut target = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&partial)?;
        io::copy(&mut source, &mut target)?;
        target.flush()?;
        target.sync_all()?;
        drop(target);
        let copied_hash = sha256_file(&partial)?;
        if copied_hash != verified.artifact.sha256 {
            bail!(
                "ARTIFACT_EXPORT_HASH_MISMATCH: copied payload is quarantined at {}",
                partial.display()
            );
        }
        fs::rename(&partial, &partial_exported_path)?;
        let manifest_path = export_root.join("manifest.json");
        let partial_manifest_path = partial_root.join("manifest.json");
        let manifest = json!({
            "schema_version":1,
            "kind":"winbranch-artifact-export",
            "artifact":verified.artifact,
            "exported_relative_path":path_to_forward_slashes(&relative),
            "sha256":copied_hash,
            "size_bytes":verified.artifact.size_bytes,
            "exported_at":Utc::now(),
        });
        write_json_artifact_atomic(&partial_manifest_path, &manifest, &operation_id)?;
        ensure_host_existing_ancestors_no_reparse(&partial_root)?;
        ensure_host_existing_ancestors_no_reparse(destination)?;
        fs::rename(&partial_root, &export_root)?;
        let receipt = self.store.create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "EXPORTED",
            request_hash: &content_hash(&json!({
                "artifact_id":artifact_id,
                "destination":destination,
            }))?,
            plan_hash: None,
            before: &serde_json::to_value(&verified)?,
            after: &manifest,
            changes: &json!({
                "export_root":export_root,
                "exported_path":exported_path,
                "manifest_path":manifest_path,
            }),
            warnings: &json!([]),
            next_actions: &json!([format!(
                "winbranch artifact verify {artifact_id} --project {project}"
            )]),
        })?;
        Ok(ArtifactExportReport {
            schema_version: 1,
            project: project.to_owned(),
            artifact: verified.artifact,
            source_path: verified.path,
            export_root,
            exported_path,
            manifest_path,
            receipt,
        })
    }

    pub fn artifact_prune_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<ArtifactPrunePlan> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let instances = self.store.branch_instances(project, &branch_id)?;
        let artifact_root = self.workspace.join("artifacts");
        let mut roots = instances
            .iter()
            .map(|instance| artifact_root.join(&instance.branch_instance_id))
            .collect::<Vec<_>>();
        roots.push(artifact_root.join(&branch_id));
        roots.sort();
        roots.dedup();
        let indexed_artifacts = self.store.artifacts(project, &branch_id)?;
        if instances.is_empty() && indexed_artifacts.is_empty() {
            bail!(
                "ARTIFACT_BRANCH_NOT_FOUND: branch {project}/{branch_id} has no instance or legacy artifact history"
            );
        }
        let indexed_paths = indexed_artifacts
            .iter()
            .map(|artifact| self.artifact_record_path(artifact))
            .collect::<Result<HashSet<_>>>()?;
        let mut candidates = Vec::new();
        for root in roots {
            collect_artifact_prune_candidates(
                &artifact_root,
                &root,
                &indexed_paths,
                &mut candidates,
            )?;
        }
        candidates.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
        candidates.dedup_by(|left, right| left.absolute_path == right.absolute_path);
        let indexed_artifacts_preserved = indexed_artifacts.len();
        let plan_hash = content_hash(&json!({
            "policy":"artifact-partial-prune-v1",
            "project":project,
            "branch_id":branch_id,
            "candidates":candidates,
            "indexed_artifacts_preserved":indexed_artifacts_preserved,
        }))?;
        Ok(ArtifactPrunePlan {
            schema_version: 1,
            project: project.to_owned(),
            branch_id,
            candidates,
            indexed_artifacts_preserved,
            plan_hash,
        })
    }

    pub fn artifact_prune(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        confirm_plan: &str,
    ) -> Result<ArtifactPruneReport> {
        let operation_id = self.active_operation_id()?;
        let plan = self.artifact_prune_plan(project, requested_branch)?;
        if plan.plan_hash != confirm_plan {
            bail!("PLAN_STALE: expected --confirm-plan {}", plan.plan_hash);
        }
        self.store.append_operation_event(
            &operation_id,
            "INTENT",
            "artifact_prune_plan_verified",
            &serde_json::to_value(&plan)?,
            Some(&plan.plan_hash),
            Some("artifact-prune-intent"),
        )?;
        let artifact_root = self.workspace.join("artifacts");
        let mut removed_files = Vec::new();
        let mut reclaimed_bytes = 0_u64;
        for candidate in &plan.candidates {
            ensure_host_existing_ancestors_no_reparse(&candidate.absolute_path)?;
            let current = artifact_prune_candidate(&artifact_root, &candidate.absolute_path)?
                .ok_or_else(|| anyhow!("PLAN_STALE: prune candidate disappeared"))?;
            if &current != candidate {
                bail!(
                    "PLAN_STALE: prune candidate changed: {}",
                    candidate.absolute_path.display()
                );
            }
            let candidate_hash = content_hash(&serde_json::to_value(candidate)?)?;
            let requested_key = format!("artifact-prune-{candidate_hash}-requested");
            self.store.append_operation_event(
                &operation_id,
                "SIDE_EFFECT_REQUESTED",
                "artifact_prune_file_requested",
                &serde_json::to_value(candidate)?,
                Some(&candidate_hash),
                Some(&requested_key),
            )?;
            fs::remove_file(&candidate.absolute_path)?;
            let observed_key = format!("artifact-prune-{candidate_hash}-observed");
            self.store.append_operation_event(
                &operation_id,
                "SIDE_EFFECT_OBSERVED",
                "artifact_prune_file_observed",
                &json!({
                    "absolute_path":candidate.absolute_path,
                    "removed":!candidate.absolute_path.exists(),
                    "size_bytes":candidate.size_bytes,
                }),
                Some(&candidate_hash),
                Some(&observed_key),
            )?;
            reclaimed_bytes = reclaimed_bytes.saturating_add(candidate.size_bytes);
            removed_files.push(candidate.absolute_path.clone());
        }
        let receipt = self.store.create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "PARTIALS_PRUNED",
            request_hash: &content_hash(&serde_json::to_value(&plan)?)?,
            plan_hash: Some(&plan.plan_hash),
            before: &serde_json::to_value(&plan.candidates)?,
            after: &json!({"removed_files":removed_files,"reclaimed_bytes":reclaimed_bytes}),
            changes: &json!({
                "removed_unindexed_partials":removed_files.len(),
                "reclaimed_bytes":reclaimed_bytes,
                "indexed_artifacts_removed":0,
            }),
            warnings: &json!(["indexed artifacts and immutable catalog rows were preserved"]),
            next_actions: &json!([format!(
                "winbranch artifact list --branch {} --project {project}",
                plan.branch_id
            )]),
        })?;
        Ok(ArtifactPruneReport {
            schema_version: 1,
            plan,
            removed_files,
            reclaimed_bytes,
            receipt,
        })
    }

    fn artifact_catalog_entry(&self, artifact: ArtifactRecord) -> Result<ArtifactCatalogEntry> {
        let expected_path = self.artifact_record_path(&artifact)?;
        Ok(ArtifactCatalogEntry {
            file_present: expected_path.is_file(),
            migration_guidance: artifact.legacy_unscoped.then_some(
                "read-only legacy scope; verify/export is allowed, in-place catalog migration and prune are not",
            ),
            record: artifact,
            expected_path,
        })
    }

    fn artifact_record_path(&self, artifact: &ArtifactRecord) -> Result<PathBuf> {
        let relative = safe_artifact_relative_path(&artifact.relative_path)?;
        if artifact.legacy_unscoped {
            return Ok(self
                .workspace
                .join("artifacts")
                .join(&artifact.branch_id)
                .join(relative));
        }
        let instance = artifact.branch_instance_id.as_deref().ok_or_else(|| {
            anyhow!("ARTIFACT_SCOPE_INVALID: scoped artifact omitted branch_instance_id")
        })?;
        let namespace = artifact.provenance_namespace.as_deref().ok_or_else(|| {
            anyhow!("ARTIFACT_SCOPE_INVALID: scoped artifact omitted provenance_namespace")
        })?;
        Ok(self
            .workspace
            .join("artifacts")
            .join(safe_artifact_relative_path(instance)?)
            .join(safe_artifact_relative_path(namespace)?)
            .join(relative))
    }

    pub fn status(&self, project: &str, requested_branch: Option<&str>) -> Result<Value> {
        validate_identifier("project", project)?;
        let backend = (self.backend_factory)()?;
        let machines = backend.list_machines()?;
        let bases = self.store.native_bases(project)?;
        let mut base_status = Vec::with_capacity(bases.len());
        for base in bases {
            let base_spec: BaseSpec = serde_json::from_value(base.spec.clone())
                .context("stored base specification is invalid")?;
            let memory_policy = self.resolved_host_memory_policy(
                u64::from(base_spec.vm.memory_mb),
                base_spec.resources.min_host_free_after_start_mb,
            );
            let lifecycle = json!({
                "state": base.state,
                "last_verified_step": base.last_verified_step,
                "last_error": base.last_error,
                "retryable": base.retryable,
            });
            let live = match base.vm_uuid.as_deref() {
                Some(vm_uuid) if machines.iter().any(|machine| machine.id == vm_uuid) => {
                    Some(backend.machine_state(vm_uuid)?)
                }
                _ => None,
            };
            let mut drift = Vec::new();
            if base.vm_uuid.is_some() && live.is_none() {
                drift.push("stored VM UUID is not registered");
            }
            if let Some(state) = &live {
                if state.machine.name != base.vm_name {
                    drift.push("registered VM name differs from stored base name");
                }
                if base.sealed && (!state.powered_off || state.saved) {
                    drift.push("sealed base is not cold PoweredOff");
                }
            }
            base_status.push(json!({
                "record": base,
                "lifecycle": lifecycle,
                "memory_policy": memory_policy,
                "live": live,
                "drift": drift,
            }));
        }

        let branches = match requested_branch {
            Some(branch_id) => vec![
                self.store
                    .native_branch(project, branch_id)?
                    .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?,
            ],
            None => self.store.native_branches(project)?,
        };
        let mut branch_status = Vec::with_capacity(branches.len());
        for branch in branches {
            let legacy_transient_state = matches!(
                branch.state,
                NativeBranchState::Collecting | NativeBranchState::ConfiguringDebug
            );
            let lifecycle = json!({
                "state": branch.state,
                "last_verified_step": branch.last_verified_step,
                "last_error": branch.last_error,
                "retryable": branch.retryable,
                "legacy_transient_state": legacy_transient_state,
                "warning": legacy_transient_state.then_some(
                    "This record was written by a legacy build that stored an operation as lifecycle. WinBranch will not guess the prior lifecycle; preserve the database and resolve it with the forthcoming operation recovery migration."
                ),
            });
            let capabilities = json!({
                "guest_debug": {
                    "enabled": branch.guest_debug_enabled,
                    "pipe": branch.debug_pipe,
                },
                "host_debugger": {
                    "management": "EXTERNAL_USER_MANAGED",
                    "observed": false,
                    "pid": Value::Null,
                },
            });
            let memory_policy = self.memory_policy_for_branch(project, &branch)?;
            let live = match branch.vm_uuid.as_deref() {
                Some(vm_uuid) if machines.iter().any(|machine| machine.id == vm_uuid) => {
                    Some(backend.machine_state(vm_uuid)?)
                }
                _ => None,
            };
            let mut drift = Vec::new();
            if branch.vm_uuid.is_some() && live.is_none() {
                drift.push("stored VM UUID is not registered");
            }
            if let Some(state) = &live
                && state.machine.name != branch.clone_name
            {
                drift.push("registered VM name differs from stored branch name");
            }
            let materialization = self
                .store
                .active_branch_instance(project, &branch.branch_id)?
                .map(|instance| {
                    self.store
                        .current_materialization(&instance.branch_instance_id)
                })
                .transpose()?
                .flatten()
                .map(|record| {
                    let assurance = materialization_assurance(&record);
                    let next_actions =
                        materialization_next_actions(project, &branch.branch_id, &record);
                    json!({
                        "record": record,
                        "assurance": assurance,
                        "next_actions": next_actions,
                    })
                });
            branch_status.push(json!({
                "record": branch,
                "lifecycle": lifecycle,
                "capabilities": capabilities,
                "materialization": materialization,
                "memory_policy": memory_policy,
                "live": live,
                "drift": drift,
            }));
        }
        let recent_operations = self.store.recent_operations(project, 20)?;
        let resource_locks = self.store.active_resource_locks(project)?;
        Ok(json!({
            "project": project,
            "current_branch": self.store.cursor(project)?,
            "bases": base_status,
            "branches": branch_status,
            "operations": recent_operations,
            "resource_locks": resource_locks,
        }))
    }

    pub fn kb_candidates(&self, project: &str, requested_branch: Option<&str>) -> Result<Value> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self.native_branch_with_project_hint(project, &branch_id)?;
        let requested_kb = branch
            .kb_number
            .as_deref()
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no requested KB"))?;
        let kb_state = branch.kb_state.as_ref().ok_or_else(|| {
            anyhow!("branch {project}/{branch_id} has no persisted KB candidate state")
        })?;
        let candidates = json_values(kb_state.get("candidates").unwrap_or(&Value::Null));
        let status = kb_state
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN");
        Ok(json!({
            "project": project,
            "branch_id": branch_id,
            "requested_kb": requested_kb,
            "lifecycle": branch.state,
            "status": status,
            "approval_fingerprint": kb_state.get("approval_fingerprint"),
            "candidates": candidates,
            "diagnostics": kb_state.get("diagnostics"),
            "decision": kb_state.get("decision"),
            "next_actions": kb_candidate_next_actions(project, &branch_id, status),
        }))
    }

    pub fn kb_select(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        requested_guid: &str,
    ) -> Result<Value> {
        self.operation_checkpoint("kb_candidate_select")?;
        let (branch_id, branch, mut kb_state, fingerprint, candidates) =
            self.kb_decision_context(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let candidate = find_kb_candidate(&candidates, requested_guid).ok_or_else(|| {
            anyhow!(
                "KB_CANDIDATE_NOT_FOUND: GUID {requested_guid:?} is not in the persisted candidate set"
            )
        })?;
        let guid = kb_candidate_guid(&candidate)
            .expect("candidate lookup only returns entries with a valid GUID")
            .to_ascii_lowercase();
        kb_state["status"] = json!("USER_SELECTED");
        kb_state["decision"] = json!({
            "fingerprint": fingerprint,
            "selected_guid": guid,
            "rejections": [],
            "decided_at": Utc::now(),
        });
        self.store
            .set_native_branch_kb_state(project, &branch_id, &kb_state)?;
        Ok(json!({
            "project": project,
            "branch_id": branch_id,
            "requested_kb": branch.kb_number,
            "lifecycle": branch.state,
            "status": "USER_SELECTED",
            "approval_fingerprint": fingerprint,
            "selected_candidate": candidate,
            "safe_state": "NO_PACKAGE_DOWNLOADED_OR_INSTALLED",
            "next_actions": [format!("winbranch branch resume {branch_id} --project {project}")],
        }))
    }

    pub fn kb_reject(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        requested_guid: &str,
        reason: &str,
    ) -> Result<Value> {
        self.operation_checkpoint("kb_candidate_reject")?;
        let reason = reason.trim();
        if reason.is_empty() {
            bail!("KB candidate rejection requires a non-empty reason");
        }
        let (branch_id, branch, mut kb_state, fingerprint, candidates) =
            self.kb_decision_context(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let candidate = find_kb_candidate(&candidates, requested_guid).ok_or_else(|| {
            anyhow!(
                "KB_CANDIDATE_NOT_FOUND: GUID {requested_guid:?} is not in the persisted candidate set"
            )
        })?;
        let guid = kb_candidate_guid(&candidate)
            .expect("candidate lookup only returns entries with a valid GUID")
            .to_ascii_lowercase();
        let mut rejections = valid_kb_rejections(&kb_state, &fingerprint);
        rejections.retain(|rejection| {
            !rejection
                .get("guid")
                .and_then(Value::as_str)
                .is_some_and(|value| value.eq_ignore_ascii_case(&guid))
        });
        rejections.push(json!({
            "guid": guid,
            "reason": reason,
            "rejected_at": Utc::now(),
        }));
        kb_state["status"] = json!("NEEDS_USER_ACTION");
        kb_state["decision"] = json!({
            "fingerprint": fingerprint,
            "selected_guid": Value::Null,
            "rejections": rejections,
            "decided_at": Utc::now(),
        });
        self.store
            .set_native_branch_kb_state(project, &branch_id, &kb_state)?;
        Ok(json!({
            "project": project,
            "branch_id": branch_id,
            "requested_kb": branch.kb_number,
            "lifecycle": branch.state,
            "status": "NEEDS_USER_ACTION",
            "approval_fingerprint": fingerprint,
            "rejected_candidate": candidate,
            "rejections": rejections,
            "safe_state": "NO_PACKAGE_DOWNLOADED_OR_INSTALLED",
            "next_actions": [
                format!("winbranch kb candidates --branch {branch_id} --project {project}"),
                format!("winbranch branch resume {branch_id} --project {project}"),
            ],
        }))
    }

    fn kb_decision_context(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<(
        String,
        winbranch_state::NativeBranchRecord,
        Value,
        String,
        Vec<Value>,
    )> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self.native_branch_with_project_hint(project, &branch_id)?;
        if branch.state != NativeBranchState::NeedsUserAction {
            bail!(
                "KB_DECISION_NOT_ALLOWED: branch {project}/{branch_id} lifecycle is {}, not NEEDS_USER_ACTION",
                branch.state
            );
        }
        if branch.kb_number.is_none() {
            bail!("branch {project}/{branch_id} has no requested KB");
        }
        let kb_state = branch.kb_state.clone().ok_or_else(|| {
            anyhow!("branch {project}/{branch_id} has no persisted KB candidate state")
        })?;
        let fingerprint = kb_state
            .get("approval_fingerprint")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                anyhow!(
                    "KB_APPROVAL_CONTEXT_MISSING: rerun branch resume to persist a candidate fingerprint"
                )
            })?
            .to_owned();
        let candidates = json_values(kb_state.get("candidates").unwrap_or(&Value::Null));
        if candidates.is_empty() {
            bail!("KB candidate set is empty; there is no catalog GUID to approve or reject");
        }
        Ok((branch_id, branch, kb_state, fingerprint, candidates))
    }

    pub fn create_branch(
        &self,
        project: &str,
        base_id: &str,
        requested_kb: Option<&str>,
        requested_name: Option<&str>,
    ) -> Result<BranchCreateReport> {
        self.create_branch_for_invocation(
            project,
            base_id,
            requested_kb,
            requested_name,
            BranchInvocation::Create,
        )
    }

    fn create_branch_for_invocation(
        &self,
        project: &str,
        base_id: &str,
        requested_kb: Option<&str>,
        requested_name: Option<&str>,
        invocation: BranchInvocation,
    ) -> Result<BranchCreateReport> {
        self.operation_checkpoint("branch_preflight")?;
        validate_identifier("project", project)?;
        validate_identifier("base", base_id)?;
        let kb = requested_kb.map(str::to_ascii_uppercase);
        if let Some(kb) = kb.as_deref()
            && !kb.strip_prefix("KB").is_some_and(|digits| {
                !digits.is_empty() && digits.chars().all(|value| value.is_ascii_digit())
            })
        {
            bail!("KB must use the form KB followed by decimal digits");
        }
        let branch_id = requested_name
            .map(str::to_owned)
            .unwrap_or_else(|| match kb.as_deref() {
                Some(kb) => format!("{base_id}-{}", kb.to_ascii_lowercase()),
                None => format!("{base_id}-control"),
            });
        validate_identifier("branch", &branch_id)?;

        let base = self
            .store
            .native_base(project, base_id)?
            .ok_or_else(|| anyhow!("base {project}/{base_id} does not exist"))?;
        if !base.sealed || base.state != BaseState::Sealed {
            bail!("base {project}/{base_id} is not sealed");
        }
        let vm_uuid = base
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("sealed base VM UUID is missing"))?;
        let snapshot_uuid = base
            .snapshot_uuid
            .clone()
            .ok_or_else(|| anyhow!("sealed base snapshot UUID is missing"))?;
        let root_medium_uuid = base
            .medium_uuid
            .clone()
            .ok_or_else(|| anyhow!("sealed base medium UUID is missing"))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec.clone())
            .context("stored base specification is invalid")?;
        let recipe = json!({
            "schema_version": 1,
            "project": project,
            "branch_id": branch_id,
            "base_id": base_id,
            "base_spec_hash": base.spec_hash,
            "base_vm_uuid": vm_uuid,
            "snapshot_uuid": snapshot_uuid,
            "root_medium_uuid": root_medium_uuid,
            "kb": kb,
        });
        let recipe_hash = content_hash(&recipe)?;
        let was_registered = self.store.native_branch(project, &branch_id)?.is_some();
        let existing = self.store.ensure_native_branch(NewNativeBranch {
            project_id: project,
            branch_id: &branch_id,
            base_id,
            clone_name: &branch_id,
            recipe_hash: &recipe_hash,
            kb_number: kb.as_deref(),
        })?;
        if existing.recipe_hash != recipe_hash
            || existing.base_id != base_id
            || existing.kb_number.as_deref() != kb.as_deref()
        {
            self.store.update_native_branch_state(
                project,
                &branch_id,
                NativeBranchState::Drifted,
                existing.last_verified_step.as_deref(),
                Some("branch recipe differs from the registered immutable recipe"),
                false,
            )?;
            bail!("DRIFTED: branch recipe differs; implicit recreation is forbidden");
        }
        ensure_branch_invocation_allowed(
            invocation,
            was_registered,
            existing.state,
            project,
            &branch_id,
        )?;

        let result = self.create_branch_inner(
            project,
            &branch_id,
            kb.as_deref(),
            &recipe_hash,
            &base,
            &base_spec,
            &vm_uuid,
            &snapshot_uuid,
            &root_medium_uuid,
            &existing,
            invocation,
            was_registered,
        );
        if let Err(error) = &result {
            let _ = self.store.update_native_branch_state(
                project,
                &branch_id,
                NativeBranchState::Failed,
                None,
                Some(&format!("{error:#}")),
                true,
            );
        }
        result
    }

    pub fn resume_branch(&self, project: &str, branch_id: &str) -> Result<BranchCreateReport> {
        self.operation_checkpoint("branch_resume_preflight")?;
        self.ensure_branch_materialization_verified(project, branch_id)?;
        let branch = self
            .store
            .native_branch(project, branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        self.create_branch_for_invocation(
            project,
            &branch.base_id,
            branch.kb_number.as_deref(),
            Some(branch_id),
            BranchInvocation::Resume,
        )
    }

    pub fn stop_branch(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        force: bool,
    ) -> Result<BranchStopReport> {
        self.operation_checkpoint("branch_stop_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self.native_branch_with_project_hint(project, &branch_id)?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let backend = (self.backend_factory)()?;
        let initial_state = backend.machine_state(&vm_uuid)?;
        if initial_state.saved {
            bail!("branch is in Saved state; implicit discard is forbidden");
        }
        if initial_state.powered_off {
            return Ok(BranchStopReport {
                project: project.to_owned(),
                branch_id,
                vm_uuid,
                already_powered_off: true,
                forced: false,
                method: "already_powered_off".to_owned(),
                force_progress: None,
                machine_state: initial_state,
                force_plan_hash: None,
                receipt: None,
            });
        }
        if !initial_state.running {
            bail!("branch must be Running or PoweredOff for a normal stop");
        }
        if force {
            let progress = backend.force_power_off_owned_machine(&OwnedMachineDeleteSpec {
                machine_id: vm_uuid.clone(),
                expected_name: branch.clone_name.clone(),
                allowed_groups: vec![
                    "/WinBranch/Branches".to_owned(),
                    "/WinBranch/Templates".to_owned(),
                    "/WinBranch/Tests".to_owned(),
                ],
                ownership_key: "WinBranch/Ownership".to_owned(),
                expected_ownership_value: format!(
                    "winbranch/{project}/branch/{branch_id}/{}",
                    branch.recipe_hash
                ),
            })?;
            let machine_state =
                wait_for_powered_off(backend.as_ref(), &vm_uuid, Duration::from_secs(60))?;
            return Ok(BranchStopReport {
                project: project.to_owned(),
                branch_id,
                vm_uuid,
                already_powered_off: false,
                forced: true,
                method: "owned_force_power_off".to_owned(),
                force_progress: Some(progress),
                machine_state,
                force_plan_hash: None,
                receipt: None,
            });
        }
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {project}/{} does not exist", branch.base_id))?;
        let base_spec: BaseSpec =
            serde_json::from_value(base.spec).context("stored base specification is invalid")?;
        wait_for_guest_additions(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let agent_shutdown = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "shutdown",
            Value::Null,
            Duration::from_secs(60),
        );
        drop(password);
        let method = match agent_shutdown {
            Ok(shutdown) if shutdown.changed => "agent_service",
            Ok(_) | Err(_) => match backend.request_guest_shutdown(&vm_uuid) {
                Ok(_) => "guest_additions",
                Err(_) => {
                    let acpi = backend.request_acpi_shutdown(&vm_uuid)?;
                    if !acpi.guest_entered_acpi_mode || !acpi.handled {
                        bail!(
                            "normal shutdown fallback was not handled by the guest; force power-off is forbidden"
                        );
                    }
                    "acpi_power_button"
                }
            },
        };
        let machine_state =
            wait_for_powered_off(backend.as_ref(), &vm_uuid, Duration::from_secs(300))?;
        Ok(BranchStopReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            already_powered_off: false,
            forced: false,
            method: method.to_owned(),
            force_progress: None,
            machine_state,
            force_plan_hash: None,
            receipt: None,
        })
    }

    pub fn branch_force_stop_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<BranchForceStopPlan> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self.native_branch_with_project_hint(project, &branch_id)?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let machine_state = (self.backend_factory)()?.machine_state(&vm_uuid)?;
        let mut blockers = Vec::new();
        if machine_state.saved {
            blockers
                .push("SAVED_STATE_PRESERVED: force stop never discards a Saved state".to_owned());
        } else if !machine_state.running && !machine_state.powered_off {
            blockers.push(
                "BRANCH_FORCE_STOP_STATE_INVALID: branch must be Running or PoweredOff".to_owned(),
            );
        }
        let mut plan = BranchForceStopPlan {
            schema_version: 1,
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            machine_state,
            consequences: vec![
                "guest applications do not receive a normal shutdown".to_owned(),
                "branch lifecycle, materialization and artifacts are preserved".to_owned(),
                "final state must be cold PoweredOff".to_owned(),
            ],
            blockers,
            plan_hash: String::new(),
        };
        plan.plan_hash = content_hash(&json!({
            "policy_version":"branch-force-stop-v1",
            "project":plan.project,
            "branch_id":plan.branch_id,
            "vm_uuid":plan.vm_uuid,
            "machine_state":plan.machine_state,
            "blockers":plan.blockers,
        }))?;
        Ok(plan)
    }

    pub fn stop_branch_with_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        confirm_plan: &str,
    ) -> Result<BranchStopReport> {
        self.operation_checkpoint("branch_force_stop_preflight")?;
        let plan = self.branch_force_stop_plan(project, requested_branch)?;
        if plan.plan_hash != confirm_plan {
            bail!("PLAN_STALE: expected --confirm-plan {}", plan.plan_hash);
        }
        if !plan.blockers.is_empty() {
            bail!("BRANCH_FORCE_STOP_BLOCKED: {}", plan.blockers.join("; "));
        }
        let mut report = if plan.machine_state.powered_off {
            self.stop_branch(project, Some(&plan.branch_id), false)?
        } else {
            self.stop_branch(project, Some(&plan.branch_id), true)?
        };
        let operation_id = self.active_operation_id()?;
        let request_hash = content_hash(&json!({
            "project":project,
            "branch_id":plan.branch_id,
            "force":true,
        }))?;
        let receipt = self.store.create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "POWERED_OFF",
            request_hash: &request_hash,
            plan_hash: Some(&plan.plan_hash),
            before: &serde_json::to_value(&plan.machine_state)?,
            after: &serde_json::to_value(&report.machine_state)?,
            changes: &json!({"forced":report.forced,"method":report.method}),
            warnings: &json!(["forced power-off may lose unflushed guest state"]),
            next_actions: &json!([format!(
                "winbranch status --branch {} --project {project}",
                plan.branch_id
            )]),
        })?;
        report.force_plan_hash = Some(plan.plan_hash);
        report.receipt = Some(receipt);
        Ok(report)
    }

    pub fn start_branch(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<BranchStartReport> {
        // Cancellation must be observed before opening a backend connection.
        // The shared-backend helper checkpoints again so nested snapshot
        // verification retains the same preflight boundary.
        self.operation_checkpoint("branch_start_preflight")?;
        let backend = (self.backend_factory)()?;
        self.start_branch_with_backend(backend.as_ref(), project, requested_branch)
    }

    pub(crate) fn start_branch_with_backend(
        &self,
        backend: &dyn HypervisorBackend,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<BranchStartReport> {
        self.start_branch_with_backend_materialization_policy(
            backend,
            project,
            requested_branch,
            false,
        )
    }

    pub(crate) fn start_pending_snapshot_test_branch_with_backend(
        &self,
        backend: &dyn HypervisorBackend,
        project: &str,
        branch_id: &str,
    ) -> Result<BranchStartReport> {
        self.start_branch_with_backend_materialization_policy(
            backend,
            project,
            Some(branch_id),
            true,
        )
    }

    fn ensure_snapshot_test_materialization_pending(
        &self,
        project: &str,
        branch_id: &str,
    ) -> Result<()> {
        let instance = self
            .store
            .active_branch_instance(project, branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no active instance"))?;
        let materialization = self
            .store
            .current_materialization(&instance.branch_instance_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no materialization"))?;
        if materialization.verification_state != VerificationState::Pending {
            bail!(
                "SNAPSHOT_TEST_VERIFICATION_SCOPE_MISMATCH: expected PENDING materialization, got {}",
                materialization.verification_state
            );
        }
        Ok(())
    }

    fn start_branch_with_backend_materialization_policy(
        &self,
        backend: &dyn HypervisorBackend,
        project: &str,
        requested_branch: Option<&str>,
        allow_snapshot_test_pending: bool,
    ) -> Result<BranchStartReport> {
        self.operation_checkpoint("branch_start_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        if allow_snapshot_test_pending {
            self.ensure_snapshot_test_materialization_pending(project, &branch_id)?;
        } else {
            self.ensure_branch_materialization_verified(project, &branch_id)?;
        }
        let branch = self.native_branch_with_project_hint(project, &branch_id)?;
        if branch.state == NativeBranchState::Drifted {
            bail!("DRIFTED: refusing to start branch {branch_id}");
        }
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {project}/{} does not exist", branch.base_id))?;
        let base_spec: BaseSpec =
            serde_json::from_value(base.spec).context("stored base specification is invalid")?;
        let initial_state = backend.machine_state(&vm_uuid)?;
        if initial_state.machine.name != branch.clone_name {
            bail!("DRIFTED: stored branch VM name differs from VirtualBox");
        }
        if initial_state.saved {
            bail!("branch VM is in Saved state; implicit discard is forbidden");
        }
        let memory_policy = self.resolved_host_memory_policy(
            u64::from(base_spec.vm.memory_mb),
            base_spec.resources.min_host_free_after_start_mb,
        );
        let (already_running, start_progress) = if initial_state.powered_off {
            self.ensure_branch_start_capacity(
                backend,
                project,
                &branch_id,
                base_spec.resources.max_running_branches,
            )?;
            self.enforce_host_memory_policy(
                u64::from(base_spec.vm.memory_mb),
                base_spec.resources.min_host_free_after_start_mb,
            )?;
            (false, Some(backend.start_machine(&vm_uuid)?))
        } else if initial_state.running {
            (true, None)
        } else {
            bail!("branch VM is neither PoweredOff nor Running");
        };
        let guest_additions = wait_for_guest_additions(
            backend,
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let agent_health = self
            .agent_service_call(
                backend,
                &authentication,
                "health",
                Value::Null,
                Duration::from_secs(60),
            )?
            .data;
        drop(password);
        let machine_state = backend.machine_state(&vm_uuid)?;
        if !machine_state.running {
            bail!("branch did not remain Running after startup readiness verification");
        }
        Ok(BranchStartReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            already_running,
            start_progress,
            machine_state,
            guest_additions,
            agent_health,
            memory_policy,
        })
    }

    pub(crate) fn snapshot_guest_state_with_backend(
        &self,
        backend: &dyn HypervisorBackend,
        project: &str,
        branch_id: &str,
    ) -> Result<SnapshotGuestStateReport> {
        let branch = self
            .store
            .native_branch(project, branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .as_deref()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let machine_state = backend.machine_state(vm_uuid)?;
        if !machine_state.running || machine_state.saved {
            bail!("snapshot guest expected-state verification requires a Running non-Saved VM");
        }
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let identity = self
            .agent_service_call(
                backend,
                &authentication,
                "identity",
                Value::Null,
                Duration::from_secs(120),
            )?
            .data;
        let kb_verification = branch
            .kb_number
            .as_deref()
            .map(|kb| -> Result<Value> {
                let verification = self
                    .agent_service_call(
                        backend,
                        &authentication,
                        "update.verify",
                        json!({"kb":kb}),
                        Duration::from_secs(600),
                    )?
                    .data;
                if !kb_verification_succeeded(&verification, kb)? {
                    bail!("MATERIALIZATION_DRIFT: live guest no longer verifies {kb}");
                }
                Ok(verification)
            })
            .transpose()?;
        let debug_status = self.agent_service_call(
            backend,
            &authentication,
            "debug.status",
            Value::Null,
            Duration::from_secs(120),
        )?;
        let guest_debug_enabled = parse_bcd_debug_enabled(&debug_status.stdout)?;
        let agent_transport_status = self
            .agent_service_call(
                backend,
                &authentication,
                "control.tcp.status",
                Value::Null,
                Duration::from_secs(120),
            )?
            .data;
        drop(password);
        Ok(SnapshotGuestStateReport {
            windows: windows_identity_profile(&identity),
            identity,
            kb_verification,
            guest_debug_enabled,
            debug_status: debug_status.stdout,
            agent_transport_status,
        })
    }

    /// Reports the branch guest Windows identity without changing VM power
    /// state. Running branches are queried through the LocalSystem agent;
    /// stopped branches return the newest persisted identity with an explicit
    /// stale-data warning.
    pub fn branch_identity(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<BranchIdentityReport> {
        let backend = (self.backend_factory)()?;
        self.branch_identity_with_backend(backend.as_ref(), project, requested_branch)
    }

    pub(crate) fn branch_identity_with_backend(
        &self,
        backend: &dyn HypervisorBackend,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<BranchIdentityReport> {
        self.branch_identity_with_backend_materialization_policy(
            backend,
            project,
            requested_branch,
            false,
        )
    }

    pub(crate) fn pending_snapshot_test_branch_identity_with_backend(
        &self,
        backend: &dyn HypervisorBackend,
        project: &str,
        branch_id: &str,
    ) -> Result<BranchIdentityReport> {
        self.branch_identity_with_backend_materialization_policy(
            backend,
            project,
            Some(branch_id),
            true,
        )
    }

    fn branch_identity_with_backend_materialization_policy(
        &self,
        backend: &dyn HypervisorBackend,
        project: &str,
        requested_branch: Option<&str>,
        allow_snapshot_test_pending: bool,
    ) -> Result<BranchIdentityReport> {
        self.operation_checkpoint("branch_identity_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        if allow_snapshot_test_pending {
            self.ensure_snapshot_test_materialization_pending(project, &branch_id)?;
        } else {
            self.ensure_branch_materialization_verified(project, &branch_id)?;
        }
        let branch = self.native_branch_with_project_hint(project, &branch_id)?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {project}/{} does not exist", branch.base_id))?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        if machine_state.machine.name != branch.clone_name {
            bail!("DRIFTED: stored branch VM name differs from VirtualBox");
        }

        let (identity, live, source, warning) = if machine_state.running {
            let base_spec: BaseSpec = serde_json::from_value(base.spec.clone())
                .context("stored base specification is invalid")?;
            wait_for_guest_additions(
                backend,
                &vm_uuid,
                Duration::from_secs(base_spec.timeouts.guest_control_seconds),
            )?;
            let credential = self.ensure_credential(
                &base_spec.windows.credential_id,
                &base_spec.windows.username,
            )?;
            let password = self.credential_password(&base_spec.windows.credential_id)?;
            let authentication = GuestAuthentication {
                machine_id: &vm_uuid,
                user: credential
                    .username
                    .as_deref()
                    .unwrap_or(&base_spec.windows.username),
                password: &password,
            };
            let identity = self
                .agent_service_call(
                    backend,
                    &authentication,
                    "identity",
                    Value::Null,
                    Duration::from_secs(120),
                )?
                .data;
            drop(password);
            self.store
                .set_native_branch_agent_identity(project, &branch_id, &identity)?;
            (identity, true, "live_agent".to_owned(), None)
        } else {
            let (identity, source) = if let Some(identity) = branch.agent_identity {
                (identity, "stored_branch")
            } else if let Some(identity) = base.os_identity {
                (identity, "stored_sealed_base")
            } else {
                bail!(
                    "branch {project}/{branch_id} is not Running and has no persisted Windows identity"
                );
            };
            (
                identity,
                false,
                source.to_owned(),
                Some(
                    "The branch guest is not Running. This is persisted identity metadata, not a live guest query. Start the branch and rerun `branch identity` for current values."
                        .to_owned(),
                ),
            )
        };
        let windows = windows_identity_profile(&identity);
        Ok(BranchIdentityReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            live,
            source,
            machine_state,
            windows,
            identity,
            warning,
        })
    }

    pub(crate) fn verify_detached_backup_guest(
        &self,
        backend: &dyn HypervisorBackend,
        project: &str,
        base_id: &str,
        machine_id: &str,
    ) -> Result<Value> {
        self.operation_checkpoint("snapshot_backup_restore_drill_preflight")?;
        let base = self
            .store
            .native_base(project, base_id)?
            .ok_or_else(|| anyhow!("backup source base {project}/{base_id} does not exist"))?;
        let base_spec: BaseSpec =
            serde_json::from_value(base.spec).context("stored base specification is invalid")?;
        let before = backend.machine_state(machine_id)?;
        if !before.powered_off || before.saved {
            bail!("BACKUP_NOT_COLD: restore drill requires PoweredOff/non-Saved backup VM");
        }
        let serial_before = backend.serial_port_state(machine_id)?;
        let redirects_before = backend.nat_redirects(machine_id)?;
        if serial_before.enabled || !redirects_before.is_empty() {
            bail!("BACKUP_NOT_ISOLATED: UART or NAT redirect is enabled on backup VM");
        }
        self.ensure_branch_start_capacity(
            backend,
            project,
            "__snapshot_backup_restore_drill__",
            base_spec.resources.max_running_branches,
        )?;
        let memory_policy = self.enforce_host_memory_policy(
            u64::from(base_spec.vm.memory_mb),
            base_spec.resources.min_host_free_after_start_mb,
        )?;
        let (start_progress, start_attempts) = start_backup_drill_machine(backend, machine_id)?;
        let guest_additions = wait_for_guest_additions(
            backend,
            machine_id,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let identity = self
            .agent_service_call(
                backend,
                &authentication,
                "identity",
                Value::Null,
                Duration::from_secs(120),
            )?
            .data;
        drop(password);
        backend.request_guest_shutdown(machine_id)?;
        let returned_state = wait_for_powered_off(backend, machine_id, Duration::from_secs(300))?;
        if returned_state.saved {
            bail!("backup restore drill returned to Saved state");
        }
        Ok(json!({
            "machine_id":machine_id,
            "start_progress":start_progress,
            "start_attempts":start_attempts,
            "guest_additions":guest_additions,
            "identity":identity,
            "windows":windows_identity_profile(&identity),
            "serial_before":serial_before,
            "nat_redirects_before":redirects_before,
            "returned_state":returned_state,
            "memory_policy":memory_policy,
        }))
    }

    pub fn screenshot_branch(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        requested_output: Option<&Path>,
    ) -> Result<BranchScreenshotReport> {
        self.operation_checkpoint("branch_screenshot_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let backend = (self.backend_factory)()?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        if machine_state.machine.name != branch.clone_name {
            bail!("DRIFTED: stored branch VM name differs from VirtualBox");
        }
        if !machine_state.running {
            bail!("branch screenshot requires a Running VM");
        }
        let artifact_scope = self.artifact_write_scope(project, &branch_id)?;
        let captured_at = Utc::now();
        let requested_output = requested_output.map(|path| {
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                self.workspace.join(path)
            }
        });
        let file_name = requested_output
            .as_ref()
            .and_then(|path| path.file_name())
            .and_then(|value| value.to_str())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("{}-primary.png", captured_at.format("%Y%m%dT%H%M%S%.3fZ")));
        let artifact_output = artifact_scope.root.join("screenshots").join(&file_name);
        let response_output = requested_output.as_ref().unwrap_or(&artifact_output);
        if !response_output
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|value| value.eq_ignore_ascii_case("png"))
        {
            bail!("branch screenshot output must use a .png extension");
        }
        if response_output.exists() {
            bail!(
                "refusing to overwrite existing screenshot {}",
                response_output.display()
            );
        }
        let capture = backend.capture_primary_screen_png(&vm_uuid)?;
        let write_new = |path: &Path| -> Result<()> {
            let parent = path
                .parent()
                .ok_or_else(|| anyhow!("screenshot output has no parent directory"))?;
            fs::create_dir_all(parent)?;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .with_context(|| format!("failed to create screenshot {}", path.display()))?;
            file.write_all(&capture.png)?;
            file.flush()?;
            Ok(())
        };
        write_new(&artifact_output)?;
        if response_output != &artifact_output {
            write_new(response_output)?;
        }
        let size_bytes = fs::metadata(&artifact_output)?.len();
        let sha256 = sha256_file(&artifact_output)?;
        self.record_scoped_artifact(
            project,
            &branch_id,
            &branch,
            &artifact_scope,
            &format!("screenshots/{file_name}"),
            &sha256,
            size_bytes,
        )?;
        self.write_artifact_manifest(project, &branch_id, &branch, &artifact_scope)?;
        let path = fs::canonicalize(response_output)?;
        Ok(BranchScreenshotReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            captured_at,
            path,
            width: capture.width,
            height: capture.height,
            size_bytes,
            sha256,
            machine_state,
        })
    }

    /// Executes a user-supplied PowerShell script in a branch through the
    /// LocalSystem WinBranch agent.  The agent performs the authoritative AST
    /// allowlist check; this host side only stages a content-addressed file and
    /// never constructs a shell command from its contents.
    pub fn branch_powershell(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        script: &Path,
        timeout: Duration,
    ) -> Result<BranchPowershellReport> {
        self.operation_checkpoint("branch_powershell_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        if !matches!(
            branch.state,
            NativeBranchState::Ready
                | NativeBranchState::Failed
                | NativeBranchState::NeedsUserAction
        ) {
            bail!(
                "branch PowerShell is allowed only for READY, FAILED, or NEEDS_USER_ACTION branches; {} is {}",
                branch_id,
                branch.state
            );
        }
        if timeout.is_zero() || timeout > Duration::from_secs(3600) {
            bail!("branch PowerShell timeout must be between 1 and 3600 seconds");
        }
        let script_path = if script.is_absolute() {
            script.to_path_buf()
        } else {
            self.workspace.join(script)
        };
        let script_path = fs::canonicalize(&script_path).with_context(|| {
            format!(
                "failed to canonicalize branch PowerShell script {}",
                script_path.display()
            )
        })?;
        if !script_path.is_file()
            || !script_path
                .extension()
                .and_then(|value| value.to_str())
                .is_some_and(|value| value.eq_ignore_ascii_case("ps1"))
        {
            bail!("branch PowerShell input must be a regular .ps1 file");
        }
        let script_size = fs::metadata(&script_path)?.len();
        if script_size == 0 || script_size > 1024 * 1024 {
            bail!("branch PowerShell script size must be between 1 byte and 1 MiB");
        }
        let script_sha256 = sha256_file(&script_path)?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {project}/{} does not exist", branch.base_id))?;
        let base_spec: BaseSpec =
            serde_json::from_value(base.spec).context("stored base specification is invalid")?;
        let backend = (self.backend_factory)()?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        if !machine_state.running {
            bail!("branch PowerShell requires a running branch guest VM");
        }
        wait_for_guest_additions(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let (one_shot_agent, expected_agent_hash) = self.stage_current_agent(
            backend.as_ref(),
            &authentication,
            &base_spec,
            base.spec_source_path.as_deref(),
            Duration::from_secs(300),
        )?;
        self.ensure_current_agent_service(
            backend.as_ref(),
            &authentication,
            &vm_uuid,
            &base_spec.guest_agent.service_name,
            &one_shot_agent,
            &expected_agent_hash,
        )?;
        let privilege = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "privilege.verify",
            Value::Null,
            Duration::from_secs(60),
        )?;
        validate_elevated_guest_control(&privilege.data)?;
        const GUEST_SCRIPT_ROOT: &str = r"C:\ProgramData\WinBranch\scripts";
        run_guest_process_checked(
            backend.as_ref(),
            &authentication,
            r"C:\Windows\System32\cmd.exe",
            &[
                "/d",
                "/c",
                "if",
                "not",
                "exist",
                GUEST_SCRIPT_ROOT,
                "mkdir",
                GUEST_SCRIPT_ROOT,
            ],
            Duration::from_secs(30),
            &[0],
        )?;
        let guest_script = format!(r"{}\{}.ps1", GUEST_SCRIPT_ROOT, script_sha256);
        copy_to_guest(
            backend.as_ref(),
            &authentication,
            &host_path_for_vbox(&script_path),
            &guest_script,
            timeout.min(Duration::from_secs(300)),
        )?;
        let response = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "powershell.branch.execute",
            json!({
                "script_path": guest_script,
                "sha256": script_sha256,
                "timeout_seconds": timeout.as_secs(),
            }),
            timeout,
        )?;
        drop(password);
        let stdout = response
            .data
            .get("stdout")
            .and_then(Value::as_str)
            .unwrap_or(&response.stdout)
            .to_owned();
        Ok(BranchPowershellReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            script_path,
            script_sha256,
            changed: response.changed,
            exit_code: response.exit_code,
            stdout,
            stderr: response.stderr,
            execution_identity: response.data,
        })
    }

    pub fn branch_file_root(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<BranchFileRootReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        Ok(BranchFileRootReport {
            project: project.to_owned(),
            branch_id: branch_id.clone(),
            vm_uuid,
            guest_exchange_root: exchange_guest_root(project, &branch_id)?,
            directory_creation_policy: "--create-dirs may create directories only below this branch exchange root",
            prohibited_scope: "absolute guest paths, parent traversal, reparse points, and every path outside the exchange root are always rejected",
        })
    }

    /// Collects read-only, content-bound evidence for guest exchange paths.
    /// The VM must already be running; this method never starts it, upgrades the
    /// agent, creates a directory, or persists state.
    pub fn branch_file_guest_evidence(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        relative_paths: &[String],
    ) -> Result<Value> {
        if relative_paths.is_empty() || relative_paths.len() > MAX_EXCHANGE_FILES {
            bail!("guest overwrite evidence requires 1..={MAX_EXCHANGE_FILES} relative paths");
        }
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let relative_paths = relative_paths
            .iter()
            .map(|path| normalize_exchange_relative(path))
            .collect::<Result<Vec<_>>>()?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        ensure_file_exchange_branch_state(branch.state)?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {project}/{} does not exist", branch.base_id))?;
        let base_spec: BaseSpec =
            serde_json::from_value(base.spec).context("stored base specification is invalid")?;
        let backend = (self.backend_factory)()?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        if !machine_state.running || machine_state.saved {
            bail!(
                "FILE_OVERWRITE_PLAN_REQUIRES_RUNNING: branch {project}/{branch_id} must already be Running and non-Saved so the dry-run can bind guest file hashes without changing VM power; run `winbranch branch start --branch {branch_id} --project {project}` and repeat --dry-run"
            );
        }
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let mut evidence = self
            .agent_service_call(
                backend.as_ref(),
                &authentication,
                "file.exchange.evidence",
                json!({
                    "project":project,
                    "branch":branch_id,
                    "relative_paths":relative_paths,
                }),
                Duration::from_secs(300),
            )?
            .data;
        drop(password);
        let paths = evidence
            .get("paths")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("agent file evidence response omitted paths"))?;
        if paths.len() != relative_paths.len() {
            bail!("agent file evidence response count drifted from the request");
        }
        let expected_root = exchange_guest_root(project, &branch_id)?;
        for (entry, requested) in paths.iter().zip(&relative_paths) {
            let actual_root = entry
                .get("exchange_root")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("agent file evidence omitted exchange_root"))?;
            let actual_path = entry
                .get("guest_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("agent file evidence omitted guest_path"))?;
            let echoed = entry
                .get("requested_relative_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("agent file evidence omitted requested_relative_path"))?;
            let expected_path = exchange_guest_path(project, &branch_id, requested)?;
            if !actual_root.eq_ignore_ascii_case(&expected_root)
                || !actual_path.eq_ignore_ascii_case(&expected_path)
                || normalize_exchange_relative(echoed)? != *requested
            {
                bail!("agent file evidence escaped or drifted from the requested exchange path");
            }
        }
        let evidence_object = evidence
            .as_object_mut()
            .ok_or_else(|| anyhow!("agent file evidence response is not an object"))?;
        evidence_object.insert("project".to_owned(), json!(project));
        evidence_object.insert("branch_id".to_owned(), json!(branch_id));
        evidence_object.insert("vm_uuid".to_owned(), json!(vm_uuid));
        evidence_object.insert("machine_state".to_owned(), json!(machine_state));
        evidence_object.insert("read_semantics".to_owned(), json!("live-probe-no-persist"));
        Ok(evidence)
    }

    pub fn branch_file_put(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        host_source: &Path,
        guest_relative_path: &str,
        create_directories: bool,
        overwrite: bool,
    ) -> Result<BranchFileTransferReport> {
        self.operation_checkpoint("file_put_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let guest_relative_path = normalize_exchange_relative(guest_relative_path)?;
        let plan = build_host_source_plan(&self.workspace, host_source)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        ensure_file_exchange_branch_state(branch.state)?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {project}/{} does not exist", branch.base_id))?;
        let base_spec: BaseSpec =
            serde_json::from_value(base.spec).context("stored base specification is invalid")?;
        let backend = (self.backend_factory)()?;
        self.ensure_branch_running(
            backend.as_ref(),
            &vm_uuid,
            base_spec.timeouts.guest_control_seconds,
            project,
            &branch_id,
            base_spec.resources.max_running_branches,
        )?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let (one_shot_agent, expected_agent_hash) = self.stage_current_agent(
            backend.as_ref(),
            &authentication,
            &base_spec,
            base.spec_source_path.as_deref(),
            Duration::from_secs(300),
        )?;
        self.ensure_current_agent_service(
            backend.as_ref(),
            &authentication,
            &vm_uuid,
            &base_spec.guest_agent.service_name,
            &one_shot_agent,
            &expected_agent_hash,
        )?;

        if plan.kind == "directory" {
            self.prepare_exchange_item(
                backend.as_ref(),
                &authentication,
                project,
                &branch_id,
                &guest_relative_path,
                "directory",
                create_directories,
                false,
            )?;
            for directory in plan.directories.iter().filter(|value| !value.is_empty()) {
                let guest_directory = join_exchange_relative(&guest_relative_path, directory)?;
                self.prepare_exchange_item(
                    backend.as_ref(),
                    &authentication,
                    project,
                    &branch_id,
                    &guest_directory,
                    "directory",
                    create_directories,
                    false,
                )?;
            }
        }

        let mut transferred = Vec::with_capacity(plan.files.len());
        for file in &plan.files {
            let destination = if plan.kind == "file" {
                guest_relative_path.clone()
            } else {
                join_exchange_relative(&guest_relative_path, &file.relative_path)?
            };
            let temporary = exchange_upload_temporary(&destination);
            let prepared = self.prepare_exchange_item(
                backend.as_ref(),
                &authentication,
                project,
                &branch_id,
                &temporary,
                "file",
                create_directories,
                false,
            )?;
            let expected_guest_path = exchange_guest_path(project, &branch_id, &temporary)?;
            let actual_guest_path = prepared
                .get("guest_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("agent exchange prepare response omitted guest_path"))?;
            if !actual_guest_path.eq_ignore_ascii_case(&expected_guest_path) {
                bail!(
                    "agent exchange path drift: expected {expected_guest_path:?}, got {actual_guest_path:?}"
                );
            }
            let copy_result = copy_to_guest(
                backend.as_ref(),
                &authentication,
                &host_path_for_vbox(&file.host_path),
                &expected_guest_path,
                Duration::from_secs(300),
            );
            if let Err(error) = copy_result {
                let _ = self.abort_exchange_upload(
                    backend.as_ref(),
                    &authentication,
                    project,
                    &branch_id,
                    &temporary,
                );
                return Err(error);
            }
            let staged_inspection = self.inspect_exchange_item(
                backend.as_ref(),
                &authentication,
                project,
                &branch_id,
                &temporary,
            )?;
            let [staged] = staged_inspection.files.as_slice() else {
                bail!("uploaded exchange file did not inspect as exactly one regular file");
            };
            validate_exchange_inspection(project, &branch_id, &temporary, &staged_inspection)?;
            if staged_inspection.kind != "file"
                || staged.size_bytes != file.size_bytes
                || !staged.sha256.eq_ignore_ascii_case(&file.sha256)
            {
                let _ = self.abort_exchange_upload(
                    backend.as_ref(),
                    &authentication,
                    project,
                    &branch_id,
                    &temporary,
                );
                bail!(
                    "uploaded file verification failed for {destination:?}: host {} bytes/{}, guest {} bytes/{}",
                    file.size_bytes,
                    file.sha256,
                    staged.size_bytes,
                    staged.sha256
                );
            }
            if let Err(error) = self.commit_exchange_upload(
                backend.as_ref(),
                &authentication,
                project,
                &branch_id,
                &temporary,
                &destination,
                &file.sha256,
                file.size_bytes,
                overwrite,
            ) {
                let _ = self.abort_exchange_upload(
                    backend.as_ref(),
                    &authentication,
                    project,
                    &branch_id,
                    &temporary,
                );
                return Err(error);
            }
            let inspection = self.inspect_exchange_item(
                backend.as_ref(),
                &authentication,
                project,
                &branch_id,
                &destination,
            )?;
            let [verified] = inspection.files.as_slice() else {
                bail!("committed exchange file did not inspect as exactly one regular file");
            };
            validate_exchange_inspection(project, &branch_id, &destination, &inspection)?;
            if verified.size_bytes != file.size_bytes
                || !verified.sha256.eq_ignore_ascii_case(&file.sha256)
            {
                bail!("committed exchange file failed final verification");
            }
            transferred.push(BranchFileTransferEntry {
                guest_relative_path: destination,
                host_path: file.host_path.clone(),
                size_bytes: file.size_bytes,
                sha256: file.sha256.clone(),
            });
        }
        let final_inspection = self.inspect_exchange_item(
            backend.as_ref(),
            &authentication,
            project,
            &branch_id,
            &guest_relative_path,
        )?;
        validate_exchange_inspection(project, &branch_id, &guest_relative_path, &final_inspection)?;
        drop(password);
        Ok(BranchFileTransferReport {
            project: project.to_owned(),
            branch_id: branch_id.clone(),
            vm_uuid,
            direction: "host_to_guest",
            kind: plan.kind.to_owned(),
            guest_exchange_root: exchange_guest_root(project, &branch_id)?,
            guest_relative_path,
            host_path: plan.root,
            created_directories: create_directories,
            overwrite,
            file_count: transferred.len(),
            total_size_bytes: transferred.iter().map(|entry| entry.size_bytes).sum(),
            files: transferred,
        })
    }

    pub fn branch_file_get(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        guest_relative_path: &str,
        host_destination: &Path,
        create_directories: bool,
        overwrite: bool,
    ) -> Result<BranchFileTransferReport> {
        self.operation_checkpoint("file_get_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let guest_relative_path = normalize_exchange_relative(guest_relative_path)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        ensure_file_exchange_branch_state(branch.state)?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {project}/{} does not exist", branch.base_id))?;
        let base_spec: BaseSpec =
            serde_json::from_value(base.spec).context("stored base specification is invalid")?;
        let backend = (self.backend_factory)()?;
        self.ensure_branch_running(
            backend.as_ref(),
            &vm_uuid,
            base_spec.timeouts.guest_control_seconds,
            project,
            &branch_id,
            base_spec.resources.max_running_branches,
        )?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let (one_shot_agent, expected_agent_hash) = self.stage_current_agent(
            backend.as_ref(),
            &authentication,
            &base_spec,
            base.spec_source_path.as_deref(),
            Duration::from_secs(300),
        )?;
        self.ensure_current_agent_service(
            backend.as_ref(),
            &authentication,
            &vm_uuid,
            &base_spec.guest_agent.service_name,
            &one_shot_agent,
            &expected_agent_hash,
        )?;
        let inspection = self.inspect_exchange_item(
            backend.as_ref(),
            &authentication,
            project,
            &branch_id,
            &guest_relative_path,
        )?;
        validate_exchange_inspection(project, &branch_id, &guest_relative_path, &inspection)?;
        if inspection.files.len() + inspection.directories.len() > MAX_EXCHANGE_FILES
            || inspection.total_size_bytes > MAX_EXCHANGE_BYTES
        {
            bail!("guest exchange manifest exceeds host safety limits");
        }
        let destination = resolve_host_destination(&self.workspace, host_destination);
        let mut transferred = Vec::with_capacity(inspection.files.len());
        if inspection.kind == "file" {
            prepare_host_file_destination(&destination, create_directories, overwrite)?;
            let file = inspection
                .files
                .first()
                .ok_or_else(|| anyhow!("guest file manifest is empty"))?;
            let guest_source = exchange_guest_path(project, &branch_id, &guest_relative_path)?;
            copy_guest_file_verified(
                backend.as_ref(),
                &authentication,
                &guest_source,
                &destination,
                file,
            )?;
            transferred.push(BranchFileTransferEntry {
                guest_relative_path: guest_relative_path.clone(),
                host_path: destination.clone(),
                size_bytes: file.size_bytes,
                sha256: file.sha256.clone(),
            });
        } else if inspection.kind == "directory" {
            prepare_host_directory_destination(&destination, create_directories)?;
            for directory in &inspection.directories {
                let relative = safe_exchange_manifest_relative(directory, true)?;
                let host_directory = destination.join(relative);
                prepare_host_directory_destination(&host_directory, create_directories)?;
            }
            for file in &inspection.files {
                let relative = safe_exchange_manifest_relative(&file.relative_path, false)?;
                let host_file = destination.join(&relative);
                prepare_host_file_destination(&host_file, create_directories, overwrite)?;
                let guest_file_relative =
                    join_exchange_relative(&guest_relative_path, &file.relative_path)?;
                let guest_source = exchange_guest_path(project, &branch_id, &guest_file_relative)?;
                copy_guest_file_verified(
                    backend.as_ref(),
                    &authentication,
                    &guest_source,
                    &host_file,
                    file,
                )?;
                transferred.push(BranchFileTransferEntry {
                    guest_relative_path: guest_file_relative,
                    host_path: host_file,
                    size_bytes: file.size_bytes,
                    sha256: file.sha256.clone(),
                });
            }
        } else {
            bail!("agent returned an unsupported exchange item kind");
        }
        drop(password);
        let host_path = if destination.exists() {
            fs::canonicalize(&destination)?
        } else {
            destination
        };
        Ok(BranchFileTransferReport {
            project: project.to_owned(),
            branch_id: branch_id.clone(),
            vm_uuid,
            direction: "guest_to_host",
            kind: inspection.kind,
            guest_exchange_root: exchange_guest_root(project, &branch_id)?,
            guest_relative_path,
            host_path,
            created_directories: create_directories,
            overwrite,
            file_count: transferred.len(),
            total_size_bytes: transferred.iter().map(|entry| entry.size_bytes).sum(),
            files: transferred,
        })
    }

    pub fn payload_stage(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        host_source: &Path,
        name: &str,
        entry: Option<&str>,
    ) -> Result<PayloadStageReport> {
        self.operation_checkpoint("payload_stage_preflight")?;
        let operation_id = self.active_operation_id()?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let name = normalize_payload_name(name)?;
        let source_plan = build_host_source_plan(&self.workspace, host_source)?;
        if source_plan.files.is_empty() {
            bail!("PAYLOAD_EMPTY: a payload must contain at least one regular file");
        }
        let payload_id = format!("payload-{}", uuid::Uuid::new_v4());
        let payload_root_relative = format!("payloads/{payload_id}");
        let entry_relative_path = if source_plan.kind == "file" {
            if let Some(entry) = entry {
                let entry = normalize_exchange_relative(entry)?;
                if entry != name {
                    bail!("USAGE_ERROR: a single-file payload entry must equal --name {name:?}");
                }
            }
            name.clone()
        } else {
            normalize_exchange_relative(entry.ok_or_else(|| {
                anyhow!("USAGE_ERROR: directory payload staging requires --entry RELATIVE_PATH")
            })?)?
        };
        if source_plan.kind == "directory"
            && !source_plan
                .files
                .iter()
                .any(|file| file.relative_path == entry_relative_path)
        {
            bail!(
                "PAYLOAD_ENTRY_MISSING: entry {entry_relative_path:?} is not a regular file in the selected host directory"
            );
        }
        let instance = self
            .store
            .active_branch_instance(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no active instance"))?;
        let materialization = self
            .store
            .current_materialization(&instance.branch_instance_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no materialization"))?;
        if materialization.verification_state != VerificationState::Verified {
            bail!("MATERIALIZATION_PENDING: payload staging requires a VERIFIED materialization");
        }
        let destination = if source_plan.kind == "file" {
            join_exchange_relative(&payload_root_relative, &name)?
        } else {
            payload_root_relative.clone()
        };
        let transfer = self.branch_file_put(
            project,
            Some(&branch_id),
            host_source,
            &destination,
            true,
            false,
        )?;
        let manifest = payload_manifest_from_transfer(&payload_root_relative, &transfer)?;
        let manifest_sha256 = content_hash(&manifest)?;
        let entry = manifest
            .get("files")
            .and_then(Value::as_array)
            .and_then(|files| {
                files.iter().find(|file| {
                    file.get("relative_path").and_then(Value::as_str)
                        == Some(entry_relative_path.as_str())
                })
            })
            .ok_or_else(|| {
                anyhow!(
                    "PAYLOAD_ENTRY_MISSING: entry {entry_relative_path:?} is not a regular file in the staged payload"
                )
            })?;
        let entry_sha256 = entry
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("payload manifest entry omitted sha256"))?
            .to_owned();
        let guest_root = exchange_guest_path(project, &branch_id, &payload_root_relative)?;
        let entry_guest_path = exchange_guest_path(
            project,
            &branch_id,
            &join_exchange_relative(&payload_root_relative, &entry_relative_path)?,
        )?;
        let host_source_path = transfer.host_path.to_string_lossy().into_owned();
        let payload = self.store.create_payload(NewPayload {
            payload_id: &payload_id,
            project_id: project,
            branch_id: &branch_id,
            branch_instance_id: &instance.branch_instance_id,
            materialization_id: &materialization.materialization_id,
            display_name: &name,
            host_source_path: &host_source_path,
            guest_root: &guest_root,
            entry_relative_path: &entry_relative_path,
            entry_guest_path: &entry_guest_path,
            entry_sha256: &entry_sha256,
            manifest: &manifest,
            manifest_sha256: &manifest_sha256,
            total_size_bytes: transfer.total_size_bytes,
            file_count: transfer.file_count as u64,
            created_operation_id: &operation_id,
        })?;
        let request_hash = self.active_operation_request_hash()?;
        let after = serde_json::to_value(&payload)?;
        let receipt = self.store.create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "STAGED",
            request_hash: &request_hash,
            plan_hash: None,
            before: &json!({}),
            after: &after,
            changes: &json!({
                "payload_id":payload.payload_id,
                "guest_root":payload.guest_root,
                "entry_guest_path":payload.entry_guest_path,
                "manifest_sha256":payload.manifest_sha256,
            }),
            warnings: &json!([
                "Payload content is not inspected or trusted by WinBranch; execution requires a separate explicit profile and confirmation plan."
            ]),
            next_actions: &json!([
                format!("winbranch payload show {} --branch {} --explicit --project {}",payload.payload_id,branch_id,project),
                format!("winbranch payload run {} --execution-profile unrestricted-user --dry-run --branch {} --explicit --project {}",payload.payload_id,branch_id,project),
            ]),
        })?;
        Ok(PayloadStageReport {
            schema_version: 1,
            payload,
            transfer,
            receipt,
        })
    }

    pub fn payload_list(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<PayloadCatalogReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let instance = self
            .store
            .active_branch_instance(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no active instance"))?;
        let materialization = self
            .store
            .current_materialization(&instance.branch_instance_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no materialization"))?;
        Ok(PayloadCatalogReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id,
            branch_instance_id: instance.branch_instance_id.clone(),
            current_materialization_id: materialization.materialization_id,
            payloads: self
                .store
                .payloads_for_instance(&instance.branch_instance_id)?,
        })
    }

    pub fn payload_show(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        payload_id: &str,
    ) -> Result<PayloadRecord> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let instance = self
            .store
            .active_branch_instance(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no active instance"))?;
        let payload = self
            .store
            .payload(payload_id)?
            .ok_or_else(|| anyhow!("PAYLOAD_NOT_FOUND: payload {payload_id:?} does not exist"))?;
        if payload.project_id != project
            || payload.branch_id != branch_id
            || payload.branch_instance_id != instance.branch_instance_id
        {
            bail!(
                "PAYLOAD_SCOPE_MISMATCH: payload {payload_id:?} is not bound to active branch {project}/{branch_id}"
            );
        }
        Ok(payload)
    }

    pub fn payload_runs(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        payload_id: &str,
    ) -> Result<PayloadRunCatalogReport> {
        let payload = self.payload_show(project, requested_branch, payload_id)?;
        Ok(PayloadRunCatalogReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: payload.branch_id.clone(),
            payload_id: payload.payload_id.clone(),
            runs: self.store.payload_runs_for_payload(&payload.payload_id)?,
        })
    }

    pub fn payload_run_show(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        run_id: &str,
    ) -> Result<PayloadRunView> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let instance = self
            .store
            .active_branch_instance(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no active instance"))?;
        let run = self.store.payload_run(run_id)?.ok_or_else(|| {
            anyhow!("PAYLOAD_RUN_NOT_FOUND: payload run {run_id:?} does not exist")
        })?;
        if run.project_id != project
            || run.branch_id != branch_id
            || run.branch_instance_id != instance.branch_instance_id
        {
            bail!(
                "PAYLOAD_RUN_SCOPE_MISMATCH: payload run {run_id:?} is not bound to active branch {project}/{branch_id}"
            );
        }
        let source_operation = self.store.operation(&run.created_operation_id)?;
        let receipt = run
            .receipt_id
            .as_deref()
            .map(|receipt_id| self.store.operation_receipt_by_id(receipt_id))
            .transpose()?
            .flatten();
        Ok(PayloadRunView {
            schema_version: 1,
            run,
            source_operation,
            receipt,
        })
    }

    pub fn payload_delete_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        payload_id: &str,
    ) -> Result<PayloadDeletePlan> {
        let payload = self.payload_show(project, requested_branch, payload_id)?;
        let branch_id = payload.branch_id.clone();
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let instance = self
            .store
            .active_branch_instance(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no active instance"))?;
        let materialization = self
            .store
            .current_materialization(&instance.branch_instance_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no materialization"))?;
        let vm_uuid = instance
            .vm_uuid
            .clone()
            .or(branch.vm_uuid.clone())
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let backend = (self.backend_factory)()?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        let running_run_ids = self
            .store
            .payload_runs_for_payload(payload_id)?
            .into_iter()
            .filter(|run| run.status == "RUNNING")
            .map(|run| run.run_id)
            .collect::<Vec<_>>();
        let mut blockers = Vec::new();
        if payload.status != "STAGED" {
            blockers.push(format!(
                "PAYLOAD_NOT_STAGED: payload status is {}; only STAGED payloads can be deleted",
                payload.status
            ));
        }
        if !running_run_ids.is_empty() {
            blockers.push(format!(
                "PAYLOAD_RUN_ACTIVE: terminalize running payload runs first: {}",
                running_run_ids.join(", ")
            ));
        }
        if !machine_state.running {
            blockers.push(format!(
                "PAYLOAD_VM_NOT_RUNNING: start branch {branch_id} explicitly before planning deletion"
            ));
        }
        let mut live_payload_present = None;
        let mut live_manifest_sha256 = None;
        if blockers.is_empty() {
            let base = self
                .store
                .native_base(project, &branch.base_id)?
                .ok_or_else(|| {
                    anyhow!("branch base {project}/{} does not exist", branch.base_id)
                })?;
            let base_spec: BaseSpec = serde_json::from_value(base.spec)
                .context("stored base specification is invalid")?;
            let credential = self
                .store
                .plaintext_credential(GUEST_CREDENTIAL_KIND, &base_spec.windows.credential_id)?;
            if let Some(credential) = credential {
                match self.credential_password(&base_spec.windows.credential_id) {
                    Ok(password) => {
                        let authentication = GuestAuthentication {
                            machine_id: &vm_uuid,
                            user: credential
                                .username
                                .as_deref()
                                .unwrap_or(&base_spec.windows.username),
                            password: &password,
                        };
                        let payload_root_relative = format!("payloads/{}", payload.payload_id);
                        match self.agent_service_call(
                            backend.as_ref(),
                            &authentication,
                            "file.exchange.evidence",
                            json!({
                                "project":project,
                                "branch":branch_id,
                                "relative_paths":[&payload_root_relative],
                            }),
                            Duration::from_secs(300),
                        ) {
                            Ok(response) => {
                                let evidence = response
                                    .data
                                    .get("paths")
                                    .and_then(Value::as_array)
                                    .and_then(|paths| (paths.len() == 1).then(|| paths[0].clone()));
                                match evidence {
                                    Some(evidence) => {
                                        let expected_root =
                                            exchange_guest_root(project, &branch_id)?;
                                        let actual_root = evidence
                                            .get("exchange_root")
                                            .and_then(Value::as_str)
                                            .unwrap_or_default();
                                        let actual_path = evidence
                                            .get("guest_path")
                                            .and_then(Value::as_str)
                                            .unwrap_or_default();
                                        let echoed = evidence
                                            .get("requested_relative_path")
                                            .and_then(Value::as_str)
                                            .unwrap_or_default();
                                        if !actual_root.eq_ignore_ascii_case(&expected_root)
                                            || !actual_path
                                                .eq_ignore_ascii_case(&payload.guest_root)
                                            || echoed != payload_root_relative
                                        {
                                            blockers.push(
                                                "PAYLOAD_LIVE_INSPECTION_FAILED: guest evidence scope drifted"
                                                    .to_owned(),
                                            );
                                        } else {
                                            live_payload_present =
                                                evidence.get("exists").and_then(Value::as_bool);
                                            if live_payload_present.is_none() {
                                                blockers.push(
                                                    "PAYLOAD_LIVE_INSPECTION_FAILED: guest evidence omitted exists"
                                                        .to_owned(),
                                                );
                                            } else if live_payload_present == Some(true) {
                                                match evidence
                                                    .get("inspection")
                                                    .cloned()
                                                    .ok_or_else(|| {
                                                        anyhow!(
                                                            "PAYLOAD_LIVE_INSPECTION_FAILED: existing payload omitted inspection"
                                                        )
                                                    })
                                                    .and_then(|value| {
                                                        serde_json::from_value::<
                                                            ExchangeInspection,
                                                        >(value)
                                                        .context(
                                                            "PAYLOAD_LIVE_INSPECTION_FAILED: invalid inspection",
                                                        )
                                                    })
                                                    .and_then(|inspection| {
                                                        validate_exchange_inspection(
                                                            project,
                                                            &branch_id,
                                                            &payload_root_relative,
                                                            &inspection,
                                                        )?;
                                                        let manifest =
                                                            payload_manifest_from_inspection(
                                                                &inspection,
                                                            )?;
                                                        let hash = content_hash(&manifest)?;
                                                        if manifest != payload.manifest
                                                            || hash != payload.manifest_sha256
                                                        {
                                                            bail!(
                                                                "PAYLOAD_CONTENT_DRIFT: live content differs from the staged manifest"
                                                            );
                                                        }
                                                        Ok(hash)
                                                    }) {
                                                    Ok(hash) => {
                                                        live_manifest_sha256 = Some(hash)
                                                    }
                                                    Err(error) => {
                                                        blockers.push(format!("{error:#}"))
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    None => blockers.push(
                                        "PAYLOAD_LIVE_INSPECTION_FAILED: guest evidence response omitted the exact payload path"
                                            .to_owned(),
                                    ),
                                }
                            }
                            Err(error) => {
                                blockers.push(format!("PAYLOAD_LIVE_INSPECTION_FAILED: {error:#}"))
                            }
                        }
                        drop(password);
                    }
                    Err(error) => {
                        blockers.push(format!("PAYLOAD_CREDENTIAL_UNAVAILABLE: {error:#}"))
                    }
                }
            } else {
                blockers.push(format!(
                    "PAYLOAD_CREDENTIAL_MISSING: credential {} is not present",
                    base_spec.windows.credential_id
                ));
            }
        }
        let mut consequences = vec![
            format!(
                "Delete exactly {} and retain the payload/run/receipt history in SQLite.",
                payload.guest_root
            ),
            "The host source and immutable host artifacts are not deleted.".to_owned(),
        ];
        if blockers.is_empty() && live_payload_present == Some(false) {
            consequences.push(
                "The exact guest payload root is already absent; confirmation only finalizes the durable DELETED tombstone and receipt."
                    .to_owned(),
            );
        }
        if payload.materialization_id != materialization.materialization_id {
            consequences.push(format!(
                "The payload was staged on materialization {}; the current materialization is {}.",
                payload.materialization_id, materialization.materialization_id
            ));
        }
        let mut plan = PayloadDeletePlan {
            schema_version: 1,
            project: project.to_owned(),
            branch_id,
            branch_instance_id: instance.branch_instance_id,
            payload_id: payload.payload_id,
            payload_status: payload.status,
            payload_materialization_id: payload.materialization_id,
            current_materialization_id: materialization.materialization_id,
            vm_uuid,
            machine_state,
            expected_guest_root: payload.guest_root,
            expected_manifest_sha256: payload.manifest_sha256,
            live_payload_present,
            live_manifest_sha256,
            running_run_ids,
            consequences,
            blockers,
            plan_hash: String::new(),
        };
        plan.plan_hash = content_hash(&plan)?;
        Ok(plan)
    }

    pub fn payload_delete_with_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        payload_id: &str,
        confirm_plan: &str,
    ) -> Result<PayloadDeleteReport> {
        self.operation_checkpoint("payload_delete_preflight")?;
        let operation_id = self.active_operation_id()?;
        let plan = self.payload_delete_plan(project, requested_branch, payload_id)?;
        if plan.plan_hash != confirm_plan {
            bail!(
                "PLAN_STALE: expected --confirm-plan {} for the fresh payload delete plan",
                plan.plan_hash
            );
        }
        if !plan.blockers.is_empty() {
            bail!("PAYLOAD_DELETE_BLOCKED: {}", plan.blockers.join("; "));
        }
        let before = self.payload_show(project, Some(&plan.branch_id), payload_id)?;
        let branch = self
            .store
            .native_branch(project, &plan.branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{} does not exist", plan.branch_id))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {project}/{} does not exist", branch.base_id))?;
        let base_spec: BaseSpec =
            serde_json::from_value(base.spec).context("stored base specification is invalid")?;
        let credential = self
            .store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, &base_spec.windows.credential_id)?
            .ok_or_else(|| {
                anyhow!(
                    "PAYLOAD_CREDENTIAL_MISSING: credential {} disappeared after planning",
                    base_spec.windows.credential_id
                )
            })?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &plan.vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        self.operation_checkpoint("payload_delete_guest_commit")?;
        let backend = (self.backend_factory)()?;
        let payload_delete = self
            .agent_service_call(
                backend.as_ref(),
                &authentication,
                "payload.delete",
                json!({
                    "project":project,
                    "branch":plan.branch_id,
                    "payload_id":payload_id,
                    "manifest":before.manifest,
                }),
                Duration::from_secs(300),
            )?
            .data;
        let mut output_cleanup = Vec::new();
        for run in self.store.payload_runs_for_payload(payload_id)? {
            if let Some(request_id) = run.agent_request_id {
                let result = self
                    .agent_service_call(
                        backend.as_ref(),
                        &authentication,
                        "payload.output.delete",
                        json!({"request_id":request_id}),
                        Duration::from_secs(60),
                    )
                    .map(|response| response.data)
                    .unwrap_or_else(|error| {
                        json!({"request_id":request_id,"cleanup_failed":true,"error":format!("{error:#}")})
                    });
                output_cleanup.push(result);
            }
        }
        let guest_result = json!({
            "payload_delete":payload_delete,
            "output_cleanup":output_cleanup,
        });
        let payload = self
            .store
            .update_payload_status(payload_id, "STAGED", "DELETED")?;
        let request_hash = self.active_operation_request_hash()?;
        let receipt = self.store.create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "DELETED",
            request_hash: &request_hash,
            plan_hash: Some(&plan.plan_hash),
            before: &serde_json::to_value(&before)?,
            after: &serde_json::to_value(&payload)?,
            changes: &guest_result,
            warnings: &json!([]),
            next_actions: &json!([
                format!("winbranch payload show {payload_id} --branch {} --explicit --project {project}", plan.branch_id),
                "The payload record and all payload run receipts remain available for audit.".to_owned(),
            ]),
        })?;
        drop(password);
        Ok(PayloadDeleteReport {
            schema_version: 1,
            plan,
            payload,
            guest_result,
            receipt,
        })
    }

    pub fn payload_run_recovery_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        run_id: &str,
    ) -> Result<PayloadRunRecoveryPlan> {
        let view = self.payload_run_show(project, requested_branch, run_id)?;
        let run = view.run;
        let branch = self
            .store
            .native_branch(project, &run.branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{} does not exist", run.branch_id))?;
        let instance = self
            .store
            .active_branch_instance(project, &run.branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{} has no active instance", run.branch_id))?;
        let vm_uuid = instance
            .vm_uuid
            .clone()
            .or(branch.vm_uuid.clone())
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let backend = (self.backend_factory)()?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        let source = self
            .store
            .operation(&run.created_operation_id)?
            .ok_or_else(|| {
                anyhow!(
                    "payload run source operation {} is missing",
                    run.created_operation_id
                )
            })?;
        let mut blockers = Vec::new();
        if run.status != "RUNNING" {
            blockers.push(format!(
                "PAYLOAD_RUN_TERMINAL: run status is {}; recovery applies only to RUNNING records",
                run.status
            ));
        }
        if matches!(
            source.status,
            winbranch_state::OperationStatus::Pending
                | winbranch_state::OperationStatus::Running
                | winbranch_state::OperationStatus::CancelRequested
        ) {
            blockers.push(format!(
                "SOURCE_OPERATION_NOT_TERMINAL: recover or wait for source operation {} first (status {})",
                source.operation_id, source.status
            ));
        }
        let mut resolution = "BLOCKED".to_owned();
        let mut terminal_agent_response = None;
        let mut consequences = Vec::new();
        if blockers.is_empty() && !machine_state.running {
            resolution = "TERMINALIZE_CONTROL_LOST".to_owned();
            consequences.push(
                "The VM is not running, so no guest process can remain active; preserve the uncertain prior outcome as CONTROL_LOST."
                    .to_owned(),
            );
        } else if blockers.is_empty()
            && run.execution_profile == PayloadExecutionProfile::UnrestrictedSystem.as_str()
        {
            let request_id = run.agent_request_id.as_deref().ok_or_else(|| {
                anyhow!("SYSTEM_PAYLOAD_REQUEST_ID_MISSING: stable agent request ID is absent")
            })?;
            let base = self
                .store
                .native_base(project, &branch.base_id)?
                .ok_or_else(|| {
                    anyhow!("branch base {project}/{} does not exist", branch.base_id)
                })?;
            let base_spec: BaseSpec = serde_json::from_value(base.spec)
                .context("stored base specification is invalid")?;
            let credential = self
                .store
                .plaintext_credential(GUEST_CREDENTIAL_KIND, &base_spec.windows.credential_id)?;
            if let Some(credential) = credential {
                match self.credential_password(&base_spec.windows.credential_id) {
                    Ok(password) => {
                        let authentication = GuestAuthentication {
                            machine_id: &vm_uuid,
                            user: credential
                                .username
                                .as_deref()
                                .unwrap_or(&base_spec.windows.username),
                            password: &password,
                        };
                        match self.existing_agent_response(
                            backend.as_ref(),
                            &authentication,
                            request_id,
                        ) {
                            Ok(Some(response)) => {
                                resolution = "REPLAY_TERMINAL_AGENT_RESPONSE".to_owned();
                                terminal_agent_response = Some(serde_json::to_value(response)?);
                                consequences.push(
                                    "Reuse the terminal response for the stable request ID; the payload is not executed again."
                                        .to_owned(),
                                );
                            }
                            Ok(None) => blockers.push(format!(
                                "PAYLOAD_RESULT_PENDING_OR_MISSING: no terminal response exists for stable request {request_id}; cancel/inspect the guest or power it off before recovery"
                            )),
                            Err(error) => blockers.push(format!(
                                "PAYLOAD_RESULT_INSPECTION_FAILED: {error:#}"
                            )),
                        }
                        drop(password);
                    }
                    Err(error) => {
                        blockers.push(format!("PAYLOAD_CREDENTIAL_UNAVAILABLE: {error:#}"))
                    }
                }
            } else {
                blockers.push(format!(
                    "PAYLOAD_CREDENTIAL_MISSING: credential {} is not present",
                    base_spec.windows.credential_id
                ));
            }
        } else if blockers.is_empty() {
            blockers.push(
                "USER_PAYLOAD_LIVENESS_UNKNOWN: Guest Control cannot prove that an unrestricted-user process has terminated while the VM is running; stop the VM or resolve it inside the guest first."
                    .to_owned(),
            );
        }
        if !blockers.is_empty() {
            resolution = "BLOCKED".to_owned();
        }
        let mut plan = PayloadRunRecoveryPlan {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: run.branch_id.clone(),
            branch_instance_id: run.branch_instance_id.clone(),
            run_id: run.run_id,
            payload_id: run.payload_id,
            run_status: run.status,
            source_operation_id: source.operation_id,
            source_operation_status: source.status.to_string(),
            execution_profile: run.execution_profile,
            agent_request_id: run.agent_request_id,
            vm_uuid,
            machine_state,
            resolution,
            terminal_agent_response,
            consequences,
            blockers,
            plan_hash: String::new(),
        };
        plan.plan_hash = content_hash(&plan)?;
        Ok(plan)
    }

    pub fn payload_run_recover_with_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        run_id: &str,
        confirm_plan: &str,
    ) -> Result<PayloadRunRecoveryReport> {
        self.operation_checkpoint("payload_run_recovery_preflight")?;
        let operation_id = self.active_operation_id()?;
        let plan = self.payload_run_recovery_plan(project, requested_branch, run_id)?;
        if plan.plan_hash != confirm_plan {
            bail!(
                "PLAN_STALE: expected --confirm-plan {} for the fresh payload run recovery plan",
                plan.plan_hash
            );
        }
        if !plan.blockers.is_empty() {
            bail!("PAYLOAD_RUN_RECOVERY_BLOCKED: {}", plan.blockers.join("; "));
        }
        let before = self
            .store
            .payload_run(run_id)?
            .ok_or_else(|| anyhow!("payload run {run_id:?} disappeared"))?;
        self.store
            .payload(&plan.payload_id)?
            .ok_or_else(|| anyhow!("payload {:?} disappeared", plan.payload_id))?;
        let branch = self
            .store
            .native_branch(project, &plan.branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{} does not exist", plan.branch_id))?;
        let outcome = if plan.resolution == "TERMINALIZE_CONTROL_LOST" {
            PayloadRecoveryOutcome {
                status: "CONTROL_LOST".to_owned(),
                termination_kind: "CONTROL_LOST".to_owned(),
                exit_code: None,
                result: json!({
                    "run_id":run_id,
                    "status":"CONTROL_LOST",
                    "termination_kind":"CONTROL_LOST",
                    "recovery_reason":"The VM was not running, proving that no prior guest process remained active while leaving its outcome unknown.",
                }),
                warnings: vec![
                    "The prior process result and output could not be recovered.".to_owned(),
                ],
                stdout_artifact: None,
                stderr_artifact: None,
            }
        } else {
            match self.recover_terminal_payload_response(project, run_id, &plan, &branch) {
                Ok(outcome) => outcome,
                Err(error) => PayloadRecoveryOutcome {
                    status: "FAILED".to_owned(),
                    termination_kind: "EVIDENCE_RECOVERY_FAILED".to_owned(),
                    exit_code: None,
                    result: json!({
                        "run_id":run_id,
                        "status":"FAILED",
                        "termination_kind":"EVIDENCE_RECOVERY_FAILED",
                        "error":format!("{error:#}"),
                        "terminal_agent_response_preserved":plan.terminal_agent_response,
                    }),
                    warnings: vec![
                        "A terminal agent response existed, but exact output evidence could not be recovered; the run was terminalized instead of remaining RUNNING.".to_owned(),
                    ],
                    stdout_artifact: None,
                    stderr_artifact: None,
                },
            }
        };
        let status = outcome.status;
        let termination_kind = outcome.termination_kind;
        let exit_code = outcome.exit_code;
        let result = outcome.result;
        let warnings = outcome.warnings;
        let stdout_artifact = outcome.stdout_artifact;
        let stderr_artifact = outcome.stderr_artifact;
        let run = self.store.finish_payload_run(
            run_id,
            &status,
            &termination_kind,
            exit_code,
            &result,
            None,
        )?;
        let request_hash = self.active_operation_request_hash()?;
        let receipt = self.store.create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: if status == "EXITED" {
                "SUCCEEDED"
            } else {
                "FAILED"
            },
            subject_status: &status,
            request_hash: &request_hash,
            plan_hash: Some(&plan.plan_hash),
            before: &serde_json::to_value(&before)?,
            after: &serde_json::to_value(&run)?,
            changes: &result,
            warnings: &json!(warnings),
            next_actions: &json!([
                format!("winbranch payload run-show {run_id} --branch {} --explicit --project {project}", plan.branch_id),
                format!("winbranch operation show {operation_id} --project {project}"),
            ]),
        })?;
        let run = self
            .store
            .attach_payload_run_receipt(run_id, &receipt.receipt_id)?;
        Ok(PayloadRunRecoveryReport {
            schema_version: 1,
            plan,
            run,
            stdout_artifact,
            stderr_artifact,
            receipt,
        })
    }

    fn recover_terminal_payload_response(
        &self,
        project: &str,
        run_id: &str,
        plan: &PayloadRunRecoveryPlan,
        branch: &winbranch_state::NativeBranchRecord,
    ) -> Result<PayloadRecoveryOutcome> {
        let response: AgentResponse = serde_json::from_value(
            plan.terminal_agent_response
                .clone()
                .ok_or_else(|| anyhow!("recovery plan omitted terminal response"))?,
        )?;
        let request_id = plan
            .agent_request_id
            .as_deref()
            .ok_or_else(|| anyhow!("recovery plan omitted stable agent request ID"))?;
        if response.schema_version != 1 || response.request_id != request_id {
            bail!("PLAN_STALE: terminal agent response identity changed");
        }
        if response.status != "success" {
            let error_text = format!(
                "agent payload response failed: error={:?}, exit_code={:?}, stdout={:?}, stderr={:?}",
                response.error, response.exit_code, response.stdout, response.stderr
            );
            let canceled = error_text.to_ascii_lowercase().contains("canceled")
                || error_text.to_ascii_lowercase().contains("cancelled");
            let status = if canceled { "CANCELED" } else { "FAILED" };
            return Ok(PayloadRecoveryOutcome {
                status: status.to_owned(),
                termination_kind: status.to_owned(),
                exit_code: response
                    .exit_code
                    .map(|code| u32::from_ne_bytes(code.to_ne_bytes())),
                result: json!({
                    "run_id":run_id,
                    "status":status,
                    "termination_kind":status,
                    "recovered_agent_response":response,
                }),
                warnings: vec![
                    "The terminal guest-agent failure response was recovered without re-executing the payload.".to_owned(),
                ],
                stdout_artifact: None,
                stderr_artifact: None,
            });
        }
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {project}/{} does not exist", branch.base_id))?;
        let base_spec: BaseSpec =
            serde_json::from_value(base.spec).context("stored base specification is invalid")?;
        let credential = self
            .store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, &base_spec.windows.credential_id)?
            .ok_or_else(|| {
                anyhow!(
                    "PAYLOAD_CREDENTIAL_MISSING: credential {} disappeared after planning",
                    base_spec.windows.credential_id
                )
            })?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &plan.vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let backend = (self.backend_factory)()?;
        let data = response.data;
        let stdout = copy_guest_payload_output(
            &self.workspace,
            backend.as_ref(),
            &authentication,
            request_id,
            "stdout",
            &data,
        )?;
        let stderr = copy_guest_payload_output(
            &self.workspace,
            backend.as_ref(),
            &authentication,
            request_id,
            "stderr",
            &data,
        )?;
        drop(password);
        let (stdout_artifact, stderr_artifact) = self
            .persist_payload_output_artifacts(
                project,
                &plan.branch_id,
                branch,
                run_id,
                &stdout,
                &stderr,
            )
            .context("PAYLOAD_EVIDENCE_PERSIST_FAILED")?;
        let (status, termination_kind) = payload_agent_termination(&data)?;
        let exit_code = data
            .get("exit_code")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok());
        Ok(PayloadRecoveryOutcome {
            status: status.to_owned(),
            termination_kind: termination_kind.to_owned(),
            exit_code,
            result: json!({
                "run_id":run_id,
                "status":status,
                "termination_kind":status,
                "exit_code":exit_code,
                "stdout":{
                    "artifact_id":stdout_artifact.as_ref().map(|artifact|artifact.artifact_id.as_str()),
                    "size_bytes":stdout.len(),
                    "sha256":hex::encode(Sha256::digest(&stdout)),
                    "preview_utf8_lossy":payload_output_preview(&stdout),
                    "truncated":data.get("stdout_truncated").and_then(Value::as_bool).unwrap_or(false),
                },
                "stderr":{
                    "artifact_id":stderr_artifact.as_ref().map(|artifact|artifact.artifact_id.as_str()),
                    "size_bytes":stderr.len(),
                    "sha256":hex::encode(Sha256::digest(&stderr)),
                    "preview_utf8_lossy":payload_output_preview(&stderr),
                    "truncated":data.get("stderr_truncated").and_then(Value::as_bool).unwrap_or(false),
                },
                "execution_identity":"LocalSystem",
                "process_id":data.get("process_id"),
                "guest_output_cleanup":"DEFERRED_UNTIL_PAYLOAD_DELETE",
                "recovered_without_reexecution":true,
            }),
            warnings: vec![
                "The stable guest-agent response and exact raw output artifacts were recovered without re-executing the payload.".to_owned(),
            ],
            stdout_artifact,
            stderr_artifact,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn snapshot_payload_workload_spec(
        &self,
        host_source: &Path,
        name: &str,
        entry: Option<&str>,
        argv: &[String],
        timeout_seconds: u64,
        execution_profile: PayloadExecutionProfile,
    ) -> Result<Value> {
        if execution_profile == PayloadExecutionProfile::Restricted {
            bail!("PAYLOAD_RESTRICTED_RUNNER_UNAVAILABLE");
        }
        if !(1..=86_400).contains(&timeout_seconds) {
            bail!("USAGE_ERROR: --timeout-seconds must be between 1 and 86400");
        }
        validate_payload_argv(argv)?;
        let name = normalize_payload_name(name)?;
        let plan = build_host_source_plan(&self.workspace, host_source)?;
        if plan.files.is_empty() {
            bail!("PAYLOAD_EMPTY: a payload must contain at least one regular file");
        }
        let entry = if plan.kind == "file" {
            if let Some(entry) = entry
                && normalize_exchange_relative(entry)? != name
            {
                bail!("USAGE_ERROR: a single-file payload entry must equal --name {name:?}");
            }
            name.clone()
        } else {
            normalize_exchange_relative(entry.ok_or_else(|| {
                anyhow!("USAGE_ERROR: directory payload staging requires --entry RELATIVE_PATH")
            })?)?
        };
        let mut files = plan
            .files
            .iter()
            .map(|file| {
                json!({
                    "relative_path":if plan.kind == "file" { name.clone() } else { file.relative_path.clone() },
                    "size_bytes":file.size_bytes,
                    "sha256":file.sha256,
                })
            })
            .collect::<Vec<_>>();
        files.sort_by(|left, right| {
            left.get("relative_path")
                .and_then(Value::as_str)
                .cmp(&right.get("relative_path").and_then(Value::as_str))
        });
        if !files
            .iter()
            .any(|file| file.get("relative_path").and_then(Value::as_str) == Some(entry.as_str()))
        {
            bail!("PAYLOAD_ENTRY_MISSING: entry {entry:?} is not a regular file");
        }
        Ok(json!({
            "kind":"payload",
            "source":plan.root,
            "source_kind":plan.kind,
            "name":name,
            "entry":entry,
            "files":files,
            "argv":argv,
            "timeout_seconds":timeout_seconds,
            "execution_profile":execution_profile,
            "content_policy":"exact hash-bound file; no content filter under explicit unrestricted profile",
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn snapshot_payload_execute(
        &self,
        project: &str,
        branch_id: &str,
        host_source: &Path,
        name: &str,
        entry: Option<&str>,
        argv: &[String],
        timeout_seconds: u64,
        execution_profile: PayloadExecutionProfile,
        results_root: &Path,
        result_stem: &str,
    ) -> Result<Value> {
        self.operation_checkpoint("snapshot_payload_stage_preflight")?;
        if execution_profile == PayloadExecutionProfile::Restricted {
            bail!(
                "PAYLOAD_RESTRICTED_RUNNER_UNAVAILABLE: snapshot payload-test requires an explicit unrestricted-user or unrestricted-system profile"
            );
        }
        if !(1..=86_400).contains(&timeout_seconds) {
            bail!("USAGE_ERROR: --timeout-seconds must be between 1 and 86400");
        }
        validate_payload_argv(argv)?;
        let operation_id = self.active_operation_id()?;
        let name = normalize_payload_name(name)?;
        let source_plan = build_host_source_plan(&self.workspace, host_source)?;
        if source_plan.files.is_empty() {
            bail!("PAYLOAD_EMPTY: a payload must contain at least one regular file");
        }
        let payload_id = format!("payload-snapshot-{}", uuid::Uuid::new_v4());
        let payload_root_relative = format!("payloads/{payload_id}");
        let entry_relative_path = if source_plan.kind == "file" {
            if let Some(entry) = entry {
                let entry = normalize_exchange_relative(entry)?;
                if entry != name {
                    bail!("USAGE_ERROR: a single-file payload entry must equal --name {name:?}");
                }
            }
            name.clone()
        } else {
            normalize_exchange_relative(entry.ok_or_else(|| {
                anyhow!("USAGE_ERROR: directory payload staging requires --entry RELATIVE_PATH")
            })?)?
        };
        let destination = if source_plan.kind == "file" {
            join_exchange_relative(&payload_root_relative, &name)?
        } else {
            payload_root_relative.clone()
        };
        let transfer = self.branch_file_put(
            project,
            Some(branch_id),
            host_source,
            &destination,
            true,
            false,
        )?;
        let manifest = payload_manifest_from_transfer(&payload_root_relative, &transfer)?;
        let manifest_sha256 = content_hash(&manifest)?;
        let entry_manifest = manifest
            .get("files")
            .and_then(Value::as_array)
            .and_then(|files| {
                files.iter().find(|file| {
                    file.get("relative_path").and_then(Value::as_str)
                        == Some(entry_relative_path.as_str())
                })
            })
            .ok_or_else(|| {
                anyhow!(
                    "PAYLOAD_ENTRY_MISSING: entry {entry_relative_path:?} is not a regular file"
                )
            })?;
        let entry_sha256 = entry_manifest
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("payload manifest entry omitted SHA-256"))?
            .to_owned();
        let branch = self
            .store
            .native_branch(project, branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {project}/{} does not exist", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec.clone())
            .context("stored base specification is invalid")?;
        let instance = self
            .store
            .active_branch_instance(project, branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no active instance"))?;
        let materialization = self
            .store
            .current_materialization(&instance.branch_instance_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no materialization"))?;
        if materialization.verification_state != VerificationState::Verified {
            bail!("MATERIALIZATION_PENDING: snapshot payload-test target is not VERIFIED");
        }
        let vm_uuid = instance
            .vm_uuid
            .clone()
            .or(branch.vm_uuid.clone())
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let credential = self
            .store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, &base_spec.windows.credential_id)?
            .ok_or_else(|| {
                anyhow!(
                    "PAYLOAD_CREDENTIAL_MISSING: credential {} is not present",
                    base_spec.windows.credential_id
                )
            })?;
        let username = credential
            .username
            .as_deref()
            .unwrap_or(&base_spec.windows.username)
            .to_owned();
        let credential_updated_at = credential.updated_at.to_rfc3339();
        let current_agent = resolve_agent_binary_from_spec(
            &self.workspace,
            &base_spec,
            base.spec_source_path.as_deref(),
        )?;
        let agent_binary_sha256 = sha256_file(&current_agent)?;
        let guest_root = exchange_guest_path(project, branch_id, &payload_root_relative)?;
        let entry_guest_path = exchange_guest_path(
            project,
            branch_id,
            &join_exchange_relative(&payload_root_relative, &entry_relative_path)?,
        )?;
        let working_directory = payload_entry_working_directory(&guest_root, &entry_relative_path)?;
        let execution_identity = match execution_profile {
            PayloadExecutionProfile::UnrestrictedUser => username.clone(),
            PayloadExecutionProfile::UnrestrictedSystem => {
                "LocalSystem through WinBranch Agent".to_owned()
            }
            PayloadExecutionProfile::Restricted => unreachable!(),
        };
        let mut plan = PayloadRunPlan {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: branch_id.to_owned(),
            branch_instance_id: instance.branch_instance_id,
            materialization_id: materialization.materialization_id,
            vm_uuid: vm_uuid.clone(),
            recipe_hash: branch.recipe_hash,
            payload_id: payload_id.clone(),
            payload_manifest_sha256: manifest_sha256.clone(),
            entry_guest_path,
            entry_sha256,
            argv: argv.to_vec(),
            timeout_seconds,
            execution_profile,
            execution_identity,
            credential_id: base_spec.windows.credential_id.clone(),
            credential_updated_at: Some(credential_updated_at),
            agent_binary_sha256,
            working_directory,
            environment_changes: Vec::new(),
            captured_working_fingerprint: materialization.working_fingerprint,
            state_assurance: "CLEAN_EPHEMERAL_SNAPSHOT_CLONE_SINGLE_WORKLOAD".to_owned(),
            requires_running_vm: true,
            content_policy: "no AST, command, or content allowlist; exact staged file only"
                .to_owned(),
            risks: vec![
                "The executable can fully mutate or crash the disposable guest; WinBranch reverts and destroys that guest after evidence export.".to_owned(),
            ],
            blockers: Vec::new(),
            plan_hash: String::new(),
        };
        plan.plan_hash = content_hash(&plan)?;
        let backend = (self.backend_factory)()?;
        if !backend.machine_state(&vm_uuid)?.running {
            bail!("PAYLOAD_VM_NOT_RUNNING: disposable snapshot test VM is not running");
        }
        wait_for_guest_additions(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: &username,
            password: &password,
        };
        let (one_shot_agent, staged_agent_hash) = self.stage_current_agent(
            backend.as_ref(),
            &authentication,
            &base_spec,
            base.spec_source_path.as_deref(),
            Duration::from_secs(300),
        )?;
        if staged_agent_hash != plan.agent_binary_sha256 {
            bail!("PLAN_STALE: guest agent binary changed during snapshot payload-test");
        }
        self.ensure_current_agent_service(
            backend.as_ref(),
            &authentication,
            &vm_uuid,
            &base_spec.guest_agent.service_name,
            &one_shot_agent,
            &staged_agent_hash,
        )?;
        let inspection = self.inspect_exchange_item(
            backend.as_ref(),
            &authentication,
            project,
            branch_id,
            &payload_root_relative,
        )?;
        validate_exchange_inspection(project, branch_id, &payload_root_relative, &inspection)?;
        let live_manifest = payload_manifest_from_inspection(&inspection)?;
        if live_manifest != manifest || content_hash(&live_manifest)? != manifest_sha256 {
            bail!("PAYLOAD_CONTENT_DRIFT: snapshot payload changed before execution");
        }
        self.operation_checkpoint("snapshot_payload_process_start")?;
        let agent_request_id = (execution_profile == PayloadExecutionProfile::UnrestrictedSystem)
            .then(|| format!("snapshot-payload-{}", uuid::Uuid::new_v4().simple()));
        let execution = self.execute_payload_process(PayloadProcessRequest {
            backend: backend.as_ref(),
            authentication: &authentication,
            plan: &plan,
            payload_root_relative: &payload_root_relative,
            entry_relative_path: &entry_relative_path,
            operation_id: &operation_id,
            agent_request_id: agent_request_id.as_deref(),
        });
        let guest_cleanup = self
            .agent_service_call(
                backend.as_ref(),
                &authentication,
                "payload.delete",
                json!({
                    "project":project,
                    "branch":branch_id,
                    "payload_id":payload_id,
                    "manifest":manifest,
                }),
                Duration::from_secs(300),
            )
            .map(|response| response.data)
            .unwrap_or_else(|error| {
                json!({"cleanup_failed":true,"error":format!("{error:#}"),"disposable_guest_will_be_reverted":true})
            });
        let execution = execution?;
        let stdout_path = write_external_bytes_atomic(
            results_root,
            &format!("{result_stem}.stdout.bin"),
            &execution.stdout,
        )?;
        let stderr_path = write_external_bytes_atomic(
            results_root,
            &format!("{result_stem}.stderr.bin"),
            &execution.stderr,
        )?;
        let guest_output_cleanup = if let Some(request_id) = agent_request_id.as_deref() {
            self.agent_service_call(
                backend.as_ref(),
                &authentication,
                "payload.output.delete",
                json!({"request_id":request_id}),
                Duration::from_secs(60),
            )
            .map(|response| response.data)
            .unwrap_or_else(|error| {
                json!({"cleanup_failed":true,"error":format!("{error:#}"),"disposable_guest_will_be_reverted":true})
            })
        } else {
            json!({"not_applicable":true})
        };
        drop(password);
        Ok(json!({
            "schema_version":1,
            "passed":execution.status == "EXITED" && execution.exit_code == Some(0),
            "plan":plan,
            "transfer":transfer,
            "manifest":manifest,
            "status":execution.status,
            "termination_kind":execution.termination_kind,
            "exit_code":execution.exit_code,
            "execution_identity":execution.execution_identity,
            "process_id":execution.process_id,
            "stdout":{
                "path":stdout_path,
                "size_bytes":execution.stdout.len(),
                "sha256":hex::encode(Sha256::digest(&execution.stdout)),
                "preview_utf8_lossy":payload_output_preview(&execution.stdout),
                "truncated":execution.stdout_truncated,
            },
            "stderr":{
                "path":stderr_path,
                "size_bytes":execution.stderr.len(),
                "sha256":hex::encode(Sha256::digest(&execution.stderr)),
                "preview_utf8_lossy":payload_output_preview(&execution.stderr),
                "truncated":execution.stderr_truncated,
            },
            "transport_evidence":execution.transport_evidence,
            "guest_payload_cleanup":guest_cleanup,
            "guest_output_cleanup":guest_output_cleanup,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn payload_run_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        payload_id: &str,
        argv: &[String],
        timeout_seconds: u64,
        execution_profile: PayloadExecutionProfile,
    ) -> Result<PayloadRunPlan> {
        if !(1..=86_400).contains(&timeout_seconds) {
            bail!("USAGE_ERROR: --timeout-seconds must be between 1 and 86400");
        }
        validate_payload_argv(argv)?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        ensure_file_exchange_branch_state(branch.state)?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {project}/{} does not exist", branch.base_id))?;
        let base_spec: BaseSpec =
            serde_json::from_value(base.spec).context("stored base specification is invalid")?;
        let credential = self
            .store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, &base_spec.windows.credential_id)?;
        let execution_username = credential
            .as_ref()
            .and_then(|value| value.username.as_deref())
            .unwrap_or(&base_spec.windows.username)
            .to_owned();
        let credential_updated_at = credential
            .as_ref()
            .map(|value| value.updated_at.to_rfc3339());
        let current_agent = resolve_agent_binary_from_spec(
            &self.workspace,
            &base_spec,
            base.spec_source_path.as_deref(),
        )?;
        let agent_binary_sha256 = sha256_file(&current_agent)?;
        let instance = self
            .store
            .active_branch_instance(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no active instance"))?;
        let materialization = self
            .store
            .current_materialization(&instance.branch_instance_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no materialization"))?;
        let payload = self.payload_show(project, Some(&branch_id), payload_id)?;
        if payload.status != "STAGED" {
            bail!(
                "PAYLOAD_NOT_STAGED: payload {payload_id:?} status is {}",
                payload.status
            );
        }
        if payload.materialization_id != materialization.materialization_id
            || materialization.verification_state != VerificationState::Verified
        {
            bail!(
                "PAYLOAD_MATERIALIZATION_STALE: payload {payload_id:?} is bound to materialization {}, but current VERIFIED materialization is {} ({})",
                payload.materialization_id,
                materialization.materialization_id,
                materialization.verification_state
            );
        }
        let vm_uuid = instance
            .vm_uuid
            .or(branch.vm_uuid)
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let working_directory =
            payload_entry_working_directory(&payload.guest_root, &payload.entry_relative_path)?;
        let credential_blockers = if credential.is_none() {
            vec![format!(
                "PAYLOAD_CREDENTIAL_MISSING: credential {} is not present; set it before execution",
                base_spec.windows.credential_id
            )]
        } else {
            Vec::new()
        };
        let (execution_identity, content_policy, mut risks, mut blockers) = match execution_profile {
            PayloadExecutionProfile::Restricted => (
                "restricted runner".to_owned(),
                "deny unless an installed restricted runner can enforce an executable policy"
                    .to_owned(),
                Vec::new(),
                vec![
                    "PAYLOAD_RESTRICTED_RUNNER_UNAVAILABLE: this build has no low-privilege restricted payload runner; choose an explicit unrestricted profile if that is your intent".to_owned(),
                ],
            ),
            PayloadExecutionProfile::UnrestrictedUser => (
                execution_username,
                "no AST, command, or content allowlist; exact staged file only".to_owned(),
                vec![
                    "The host-provided executable receives all rights of the configured guest account.".to_owned(),
                    "The payload may modify the guest, stop services, reboot, or disrupt Guest Control.".to_owned(),
                ],
                Vec::new(),
            ),
            PayloadExecutionProfile::UnrestrictedSystem => (
                "LocalSystem through WinBranch Agent".to_owned(),
                "no AST, command, or content allowlist; exact staged file only".to_owned(),
                vec![
                    "The host-provided executable runs as LocalSystem and can fully modify the guest.".to_owned(),
                    "The payload may terminate the agent, reboot, crash, or disconnect the guest before a complete result is returned.".to_owned(),
                ],
                Vec::new(),
            ),
        };
        blockers.extend(credential_blockers);
        risks.push(
            "A normal payload run is bound to the captured materialization origin, not a clean immutable guest working state; use snapshot payload-test when clean-state reproducibility is required."
                .to_owned(),
        );
        let mut plan = PayloadRunPlan {
            schema_version: 1,
            project: project.to_owned(),
            branch_id,
            branch_instance_id: instance.branch_instance_id,
            materialization_id: materialization.materialization_id,
            vm_uuid,
            recipe_hash: branch.recipe_hash,
            payload_id: payload.payload_id,
            payload_manifest_sha256: payload.manifest_sha256,
            entry_guest_path: payload.entry_guest_path,
            entry_sha256: payload.entry_sha256,
            argv: argv.to_vec(),
            timeout_seconds,
            execution_profile,
            execution_identity,
            credential_id: base_spec.windows.credential_id,
            credential_updated_at,
            agent_binary_sha256,
            working_directory,
            environment_changes: Vec::new(),
            captured_working_fingerprint: materialization.working_fingerprint,
            state_assurance: "MUTABLE_WORKING_STATE_BOUND_TO_MATERIALIZATION_ORIGIN".to_owned(),
            requires_running_vm: true,
            content_policy,
            risks,
            blockers,
            plan_hash: String::new(),
        };
        plan.plan_hash = content_hash(&plan)?;
        Ok(plan)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn payload_run_with_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        payload_id: &str,
        argv: &[String],
        timeout_seconds: u64,
        execution_profile: PayloadExecutionProfile,
        confirm_plan: &str,
    ) -> Result<PayloadRunReport> {
        self.operation_checkpoint("payload_run_preflight")?;
        let operation_id = self.active_operation_id()?;
        let plan = self.payload_run_plan(
            project,
            requested_branch,
            payload_id,
            argv,
            timeout_seconds,
            execution_profile,
        )?;
        if plan.plan_hash != confirm_plan {
            bail!(
                "PLAN_STALE: expected --confirm-plan {} for the fresh payload run plan",
                plan.plan_hash
            );
        }
        if !plan.blockers.is_empty() {
            bail!("PAYLOAD_RUN_BLOCKED: {}", plan.blockers.join("; "));
        }
        let payload = self
            .store
            .payload(payload_id)?
            .ok_or_else(|| anyhow!("PAYLOAD_NOT_FOUND: payload {payload_id:?} does not exist"))?;
        let branch = self
            .store
            .native_branch(project, &plan.branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{} does not exist", plan.branch_id))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {project}/{} does not exist", branch.base_id))?;
        let base_spec: BaseSpec =
            serde_json::from_value(base.spec).context("stored base specification is invalid")?;
        let backend = (self.backend_factory)()?;
        let machine_state = backend.machine_state(&plan.vm_uuid)?;
        if !machine_state.running {
            bail!(
                "PAYLOAD_VM_NOT_RUNNING: payload run never starts or resumes a VM implicitly; run `winbranch branch start --branch {} --explicit --project {project}` first",
                plan.branch_id
            );
        }
        wait_for_guest_additions(
            backend.as_ref(),
            &plan.vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        let credential = self
            .store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, &base_spec.windows.credential_id)?
            .ok_or_else(|| {
                anyhow!(
                    "PAYLOAD_CREDENTIAL_MISSING: credential {} disappeared after planning",
                    base_spec.windows.credential_id
                )
            })?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &plan.vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        if authentication.user != plan.execution_identity
            && execution_profile == PayloadExecutionProfile::UnrestrictedUser
        {
            bail!(
                "PLAN_STALE: payload execution username changed from {:?} to {:?}",
                plan.execution_identity,
                authentication.user
            );
        }
        let (one_shot_agent, expected_agent_hash) = self.stage_current_agent(
            backend.as_ref(),
            &authentication,
            &base_spec,
            base.spec_source_path.as_deref(),
            Duration::from_secs(300),
        )?;
        if expected_agent_hash != plan.agent_binary_sha256 {
            bail!(
                "PLAN_STALE: guest agent binary changed after planning; expected {}, got {}",
                plan.agent_binary_sha256,
                expected_agent_hash
            );
        }
        self.ensure_current_agent_service(
            backend.as_ref(),
            &authentication,
            &plan.vm_uuid,
            &base_spec.guest_agent.service_name,
            &one_shot_agent,
            &expected_agent_hash,
        )?;
        let payload_root_relative = format!("payloads/{}", payload.payload_id);
        let inspection = self.inspect_exchange_item(
            backend.as_ref(),
            &authentication,
            project,
            &plan.branch_id,
            &payload_root_relative,
        )?;
        validate_exchange_inspection(
            project,
            &plan.branch_id,
            &payload_root_relative,
            &inspection,
        )?;
        let live_manifest = payload_manifest_from_inspection(&inspection)?;
        let live_manifest_sha256 = content_hash(&live_manifest)?;
        if live_manifest_sha256 != payload.manifest_sha256 || live_manifest != payload.manifest {
            bail!(
                "PAYLOAD_CONTENT_DRIFT: staged payload manifest no longer matches payload {}",
                payload.payload_id
            );
        }
        let run_id = format!("payload-run-{}", uuid::Uuid::new_v4());
        let agent_request_id = (execution_profile == PayloadExecutionProfile::UnrestrictedSystem)
            .then(|| format!("payload-{}", uuid::Uuid::new_v4().simple()));
        let argv_value = json!(argv);
        let plan_value = serde_json::to_value(&plan)?;
        let _run_started = self.store.create_payload_run(NewPayloadRun {
            run_id: &run_id,
            payload_id: &payload.payload_id,
            project_id: project,
            branch_id: &plan.branch_id,
            branch_instance_id: &plan.branch_instance_id,
            materialization_id: &plan.materialization_id,
            execution_profile: plan.execution_profile.as_str(),
            argv: &argv_value,
            timeout_seconds,
            plan_hash: &plan.plan_hash,
            plan: &plan_value,
            agent_request_id: agent_request_id.as_deref(),
            created_operation_id: &operation_id,
        })?;
        self.operation_checkpoint("payload_process_start")?;
        let execution = self.execute_payload_process(PayloadProcessRequest {
            backend: backend.as_ref(),
            authentication: &authentication,
            plan: &plan,
            payload_root_relative: &payload_root_relative,
            entry_relative_path: &payload.entry_relative_path,
            operation_id: &operation_id,
            agent_request_id: agent_request_id.as_deref(),
        });
        let execution = match execution {
            Ok(execution) => execution,
            Err(error) => {
                let error_text = format!("{error:#}");
                let lower_error = error_text.to_ascii_lowercase();
                let timed_out =
                    lower_error.contains("timed out") || lower_error.contains("timeout");
                let canceled = lower_error.contains("canceled")
                    || lower_error.contains("cancelled")
                    || self.store.operation_cancel_requested(&operation_id)?;
                let status = if canceled {
                    "CANCELED"
                } else if timed_out {
                    "TIMED_OUT"
                } else {
                    "CONTROL_LOST"
                };
                let result = json!({
                    "run_id":run_id,
                    "status":status,
                    "termination_kind":status,
                    "error":error_text,
                });
                let run = self
                    .store
                    .finish_payload_run(&run_id, status, status, None, &result, None)?;
                let request_hash = self.active_operation_request_hash()?;
                let receipt = self.store.create_operation_receipt(NewOperationReceipt {
                    operation_id: &operation_id,
                    outcome: "FAILED",
                    subject_status: status,
                    request_hash: &request_hash,
                    plan_hash: Some(&plan.plan_hash),
                    before: &serde_json::to_value(&payload)?,
                    after: &serde_json::to_value(&run)?,
                    changes: &result,
                    warnings: &json!([
                        "The payload may have continued, terminated, crashed, rebooted, or disconnected the guest; inspect the guest before retrying."
                    ]),
                    next_actions: &json!([
                        format!("winbranch operation show {operation_id} --project {project}"),
                        format!("winbranch status --branch {} --explicit --project {project}",plan.branch_id),
                    ]),
                })?;
                let _ = self
                    .store
                    .attach_payload_run_receipt(&run_id, &receipt.receipt_id)?;
                bail!(
                    "PAYLOAD_EXECUTION_FAILED: payload run {run_id} ended as {status}: {error_text}"
                );
            }
        };
        self.store
            .heartbeat_operation(&operation_id, Some("payload_process_finished"))?;
        if let Some(process_id) = execution.process_id {
            let _ = self.store.set_payload_run_process_id(&run_id, process_id)?;
        }
        let mut warnings = Vec::<String>::new();
        let (stdout_artifact, stderr_artifact) = match self.persist_payload_output_artifacts(
            project,
            &plan.branch_id,
            &branch,
            &run_id,
            &execution.stdout,
            &execution.stderr,
        ) {
            Ok(artifacts) => artifacts,
            Err(error) => {
                let error_text = format!("{error:#}");
                let result = json!({
                    "run_id":run_id,
                    "status":"FAILED",
                    "termination_kind":"EVIDENCE_PERSIST_FAILED",
                    "process_status":execution.status,
                    "process_termination_kind":execution.termination_kind,
                    "exit_code":execution.exit_code,
                    "stdout":{
                        "size_bytes":execution.stdout.len(),
                        "sha256":hex::encode(Sha256::digest(&execution.stdout)),
                        "preview_utf8_lossy":payload_output_preview(&execution.stdout),
                        "truncated":execution.stdout_truncated,
                    },
                    "stderr":{
                        "size_bytes":execution.stderr.len(),
                        "sha256":hex::encode(Sha256::digest(&execution.stderr)),
                        "preview_utf8_lossy":payload_output_preview(&execution.stderr),
                        "truncated":execution.stderr_truncated,
                    },
                    "error":error_text,
                });
                let run = self.store.finish_payload_run(
                    &run_id,
                    "FAILED",
                    "EVIDENCE_PERSIST_FAILED",
                    execution.exit_code,
                    &result,
                    None,
                )?;
                let request_hash = self.active_operation_request_hash()?;
                let receipt = self.store.create_operation_receipt(NewOperationReceipt {
                    operation_id: &operation_id,
                    outcome: "FAILED",
                    subject_status: "FAILED",
                    request_hash: &request_hash,
                    plan_hash: Some(&plan.plan_hash),
                    before: &serde_json::to_value(&payload)?,
                    after: &serde_json::to_value(&run)?,
                    changes: &result,
                    warnings: &json!([
                        "The guest process finished, but exact stdout/stderr evidence could not be persisted. Hashes, sizes, and short lossy previews are retained in the run receipt."
                    ]),
                    next_actions: &json!([
                        format!("winbranch payload run-show {run_id} --branch {} --explicit --project {project}", plan.branch_id),
                        "Verify host workspace free space and permissions before retrying.".to_owned(),
                    ]),
                })?;
                let _ = self
                    .store
                    .attach_payload_run_receipt(&run_id, &receipt.receipt_id)?;
                bail!(
                    "PAYLOAD_EVIDENCE_PERSIST_FAILED: payload run {run_id} executed but exact output evidence could not be stored: {error_text}"
                );
            }
        };
        let result = json!({
            "run_id":run_id,
            "status":execution.status,
            "termination_kind":execution.termination_kind,
            "exit_code":execution.exit_code,
            "exit_code_hex":execution.exit_code.map(|code|format!("0x{code:08X}")),
            "stdout":{
                "artifact_id":stdout_artifact.as_ref().map(|artifact|artifact.artifact_id.as_str()),
                "size_bytes":execution.stdout.len(),
                "sha256":hex::encode(Sha256::digest(&execution.stdout)),
                "preview_utf8_lossy":payload_output_preview(&execution.stdout),
                "truncated":execution.stdout_truncated,
            },
            "stderr":{
                "artifact_id":stderr_artifact.as_ref().map(|artifact|artifact.artifact_id.as_str()),
                "size_bytes":execution.stderr.len(),
                "sha256":hex::encode(Sha256::digest(&execution.stderr)),
                "preview_utf8_lossy":payload_output_preview(&execution.stderr),
                "truncated":execution.stderr_truncated,
            },
            "execution_identity":execution.execution_identity,
            "process_id":execution.process_id,
            "working_directory":plan.working_directory,
            "transport_evidence":execution.transport_evidence,
        });
        let run = self.store.finish_payload_run(
            &run_id,
            execution.status,
            execution.termination_kind,
            execution.exit_code,
            &result,
            None,
        )?;
        if let Some(request_id) = agent_request_id.as_deref()
            && let Err(error) = self.agent_service_call(
                backend.as_ref(),
                &authentication,
                "payload.output.delete",
                json!({"request_id":request_id}),
                Duration::from_secs(60),
            )
        {
            warnings.push(format!(
                "Guest payload output cleanup was deferred; payload delete will retry it: {error:#}"
            ));
        }
        if execution.stdout_truncated || execution.stderr_truncated {
            warnings.push(
                "At least one output stream exceeded the 8 MiB per-stream capture limit."
                    .to_owned(),
            );
        }
        if execution.status != "EXITED" {
            warnings.push(
                "The payload did not report a normal process exit; inspect the guest before retrying."
                    .to_owned(),
            );
        }
        let request_hash = self.active_operation_request_hash()?;
        let after = json!({
            "run":run,
            "stdout_artifact":stdout_artifact,
            "stderr_artifact":stderr_artifact,
        });
        let receipt = self.store.create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: if execution.status == "EXITED" {
                "SUCCEEDED"
            } else {
                "FAILED"
            },
            subject_status: execution.status,
            request_hash: &request_hash,
            plan_hash: Some(&plan.plan_hash),
            before: &serde_json::to_value(&payload)?,
            after: &after,
            changes: &result,
            warnings: &json!(warnings),
            next_actions: &json!([
                format!("winbranch operation show {operation_id} --project {project}"),
                format!(
                    "winbranch payload show {} --branch {} --explicit --project {project}",
                    payload.payload_id, plan.branch_id
                ),
            ]),
        })?;
        let run = self
            .store
            .attach_payload_run_receipt(&run_id, &receipt.receipt_id)?;
        drop(password);
        if execution.status != "EXITED" {
            bail!(
                "PAYLOAD_EXECUTION_FAILED: payload run {run_id} ended as {} with termination kind {}",
                execution.status,
                execution.termination_kind
            );
        }
        Ok(PayloadRunReport {
            schema_version: 1,
            plan,
            run,
            stdout_artifact,
            stderr_artifact,
            receipt,
        })
    }

    fn execute_payload_process(
        &self,
        request: PayloadProcessRequest<'_, '_>,
    ) -> Result<PayloadExecutionResult> {
        let PayloadProcessRequest {
            backend,
            authentication,
            plan,
            payload_root_relative,
            entry_relative_path,
            operation_id,
            agent_request_id,
        } = request;
        match plan.execution_profile {
            PayloadExecutionProfile::Restricted => {
                bail!("PAYLOAD_RESTRICTED_RUNNER_UNAVAILABLE")
            }
            PayloadExecutionProfile::UnrestrictedUser => {
                let argument_refs = plan.argv.iter().map(String::as_str).collect::<Vec<_>>();
                let cancel_requested = || {
                    self.store
                        .operation_cancel_requested(operation_id)
                        .unwrap_or(false)
                };
                backend
                    .guest_process(GuestProcessRequest {
                        machine_id: &plan.vm_uuid,
                        user: authentication.user,
                        password: authentication.password,
                        domain: "",
                        session_name: "winbranch-payload-run",
                        executable: &plan.entry_guest_path,
                        working_directory: &plan.working_directory,
                        arguments: &argument_refs,
                        environment_changes: &[],
                        cancel_requested: Some(&cancel_requested),
                        timeout: Duration::from_secs(plan.timeout_seconds),
                    })
                    .map(|report| {
                        let termination_kind = if report.terminated_normally {
                            "EXITED"
                        } else {
                            "TERMINATED"
                        };
                        PayloadExecutionResult {
                            status: if report.terminated_normally {
                                "EXITED"
                            } else {
                                "FAILED"
                            },
                            termination_kind,
                            exit_code: Some(signed_exit_code_to_u32(report.exit_code)),
                            stdout: report.stdout_bytes,
                            stderr: report.stderr_bytes,
                            stdout_truncated: report.stdout_truncated,
                            stderr_truncated: report.stderr_truncated,
                            execution_identity: authentication.user.to_owned(),
                            process_id: Some(report.pid),
                            transport_evidence: json!({
                                "guest_process_status_code":report.status_code,
                                "terminated_normally":report.terminated_normally,
                            }),
                        }
                    })
            }
            PayloadExecutionProfile::UnrestrictedSystem => {
                let request_id = agent_request_id.ok_or_else(|| {
                    anyhow!("system payload execution requires a stable agent request ID")
                })?;
                self.agent_service_call_with_request_id(
                    backend,
                    authentication,
                    request_id,
                    "payload.run",
                    json!({
                        "project":plan.project,
                        "branch":plan.branch_id,
                        "entry_relative_path":join_exchange_relative(
                            payload_root_relative,
                            entry_relative_path
                        )?,
                        "sha256":plan.entry_sha256,
                        "argv":plan.argv,
                        "timeout_seconds":plan.timeout_seconds,
                        "execution_profile":"UNRESTRICTED_SYSTEM",
                    }),
                    Duration::from_secs(plan.timeout_seconds.saturating_add(120)),
                )
                .and_then(|response| {
                    let data = response.data;
                    let (status, termination_kind) = payload_agent_termination(&data)?;
                    let stdout = copy_guest_payload_output(
                        &self.workspace,
                        backend,
                        authentication,
                        request_id,
                        "stdout",
                        &data,
                    )?;
                    let stderr = copy_guest_payload_output(
                        &self.workspace,
                        backend,
                        authentication,
                        request_id,
                        "stderr",
                        &data,
                    )?;
                    Ok(PayloadExecutionResult {
                        status,
                        termination_kind,
                        exit_code: data
                            .get("exit_code")
                            .and_then(Value::as_u64)
                            .and_then(|value| u32::try_from(value).ok()),
                        stdout,
                        stderr,
                        stdout_truncated: data
                            .get("stdout_truncated")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        stderr_truncated: data
                            .get("stderr_truncated")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        execution_identity: "LocalSystem".to_owned(),
                        process_id: data
                            .get("process_id")
                            .and_then(Value::as_u64)
                            .and_then(|value| u32::try_from(value).ok()),
                        transport_evidence: json!({"agent_result":data}),
                    })
                })
            }
        }
    }

    fn active_operation_request_hash(&self) -> Result<String> {
        let operation_id = self.active_operation_id()?;
        let operation = self
            .store
            .operation(&operation_id)?
            .ok_or_else(|| anyhow!("active operation {operation_id} is missing"))?;
        Ok(content_hash(&operation.request)?)
    }

    fn persist_payload_output_artifacts(
        &self,
        project: &str,
        branch_id: &str,
        branch: &winbranch_state::NativeBranchRecord,
        run_id: &str,
        stdout: &[u8],
        stderr: &[u8],
    ) -> Result<(Option<ArtifactRecord>, Option<ArtifactRecord>)> {
        let scope = self.artifact_write_scope(project, branch_id)?;
        let stdout_relative = format!("payload-runs/{run_id}/stdout.bin");
        let stderr_relative = format!("payload-runs/{run_id}/stderr.bin");
        let stdout_path = scope
            .root
            .join(safe_exchange_manifest_relative(&stdout_relative, false)?);
        let stderr_path = scope
            .root
            .join(safe_exchange_manifest_relative(&stderr_relative, false)?);
        write_bytes_artifact_atomic(&stdout_path, stdout, &format!("{run_id}-stdout"))?;
        write_bytes_artifact_atomic(&stderr_path, stderr, &format!("{run_id}-stderr"))?;
        let stdout_artifact = self.record_scoped_artifact(
            project,
            branch_id,
            branch,
            &scope,
            &stdout_relative,
            &sha256_file(&stdout_path)?,
            fs::metadata(&stdout_path)?.len(),
        )?;
        let stderr_artifact = self.record_scoped_artifact(
            project,
            branch_id,
            branch,
            &scope,
            &stderr_relative,
            &sha256_file(&stderr_path)?,
            fs::metadata(&stderr_path)?.len(),
        )?;
        self.write_artifact_manifest(project, branch_id, branch, &scope)?;
        Ok((Some(stdout_artifact), Some(stderr_artifact)))
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_exchange_item(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        project: &str,
        branch: &str,
        relative_path: &str,
        kind: &str,
        create_directories: bool,
        overwrite: bool,
    ) -> Result<Value> {
        Ok(self
            .agent_service_call(
                backend,
                authentication,
                "file.exchange.prepare",
                json!({
                    "project": project,
                    "branch": branch,
                    "relative_path": relative_path,
                    "kind": kind,
                    "create_directories": create_directories,
                    "overwrite": overwrite,
                }),
                Duration::from_secs(120),
            )?
            .data)
    }

    fn inspect_exchange_item(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        project: &str,
        branch: &str,
        relative_path: &str,
    ) -> Result<ExchangeInspection> {
        let response = self.agent_service_call(
            backend,
            authentication,
            "file.exchange.inspect",
            json!({
                "project": project,
                "branch": branch,
                "relative_path": relative_path,
            }),
            Duration::from_secs(300),
        )?;
        serde_json::from_value(response.data).context("agent exchange manifest is invalid")
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_exchange_upload(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        project: &str,
        branch: &str,
        temporary_relative_path: &str,
        destination_relative_path: &str,
        sha256: &str,
        size_bytes: u64,
        overwrite: bool,
    ) -> Result<Value> {
        Ok(self
            .agent_service_call(
                backend,
                authentication,
                "file.exchange.commit",
                json!({
                    "project": project,
                    "branch": branch,
                    "temporary_relative_path": temporary_relative_path,
                    "destination_relative_path": destination_relative_path,
                    "sha256": sha256,
                    "size_bytes": size_bytes,
                    "overwrite": overwrite,
                }),
                Duration::from_secs(120),
            )?
            .data)
    }

    fn abort_exchange_upload(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        project: &str,
        branch: &str,
        temporary_relative_path: &str,
    ) -> Result<Value> {
        Ok(self
            .agent_service_call(
                backend,
                authentication,
                "file.exchange.abort",
                json!({
                    "project": project,
                    "branch": branch,
                    "temporary_relative_path": temporary_relative_path,
                }),
                Duration::from_secs(60),
            )?
            .data)
    }

    pub fn branch_destroy_plan(&self, project: &str, branch_id: &str) -> Result<BranchDestroyPlan> {
        validate_identifier("project", project)?;
        validate_identifier("branch", branch_id)?;
        let branch = self
            .store
            .native_branch(project, branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let instance = self
            .store
            .active_branch_instance(project, branch_id)?
            .ok_or_else(|| {
                anyhow!("branch {project}/{branch_id} has no active durable instance")
            })?;
        let destroy_audit = self
            .store
            .branch_destroy_audit(&instance.branch_instance_id)?;
        let backend = (self.backend_factory)()?;
        let machine_registered = backend
            .list_machines()?
            .iter()
            .any(|machine| machine.id.eq_ignore_ascii_case(&vm_uuid));
        let machine_state = machine_registered
            .then(|| backend.machine_state(&vm_uuid))
            .transpose()?;
        let resource_directory = self
            .workspace
            .join("state")
            .join("vms")
            .join(project)
            .join("branches")
            .join(branch_id);
        let resource_root = self
            .workspace
            .join("state")
            .join("vms")
            .join(project)
            .join("branches");
        let validated_directory = validate_owned_resource_directory_allow_missing(
            &resource_root,
            &resource_directory,
            branch_id,
        )?;
        let reclaimed_bytes = if validated_directory.exists() {
            directory_size(&validated_directory)?
        } else {
            0
        };
        let snapshot_tree = self
            .store
            .managed_snapshots(&instance.branch_instance_id)?
            .into_iter()
            .map(|snapshot| BranchDestroySnapshotNode {
                snapshot_uuid: snapshot.snapshot_uuid,
                parent_snapshot_uuid: snapshot.parent_snapshot_uuid,
                name: snapshot.name,
                availability: snapshot.availability.to_string(),
            })
            .collect::<Vec<_>>();
        let expected_preserved_rows = branch_destroy_preserved_rows(&destroy_audit);
        let mut blockers = Vec::new();
        if !destroy_audit.active_source_clone_edges.is_empty() {
            blockers.push(format!(
                "SNAPSHOT_PROTECTED: active source linked-clone dependencies {:?}",
                destroy_audit.active_source_clone_edges
            ));
        }
        if vm_uuid.eq_ignore_ascii_case("e0b26239-4e20-4e3d-bff0-e44798844d54") {
            blockers.push("UNRELATED_VM: refusing to delete the Kali VM".to_owned());
        }
        if machine_state
            .as_ref()
            .is_some_and(|state| (!state.powered_off && !state.aborted) || state.saved)
        {
            blockers.push(
                "VM_NOT_COLD: destroy requires PoweredOff or failed Aborted, never Saved"
                    .to_owned(),
            );
        }
        let plan_hash = content_hash(&json!({
            "policy_version":BRANCH_DESTROY_POLICY_VERSION,
            "project":project,
            "branch_id":branch_id,
            "branch_instance_id":instance.branch_instance_id,
            "vm_uuid":vm_uuid,
            "clone_name":branch.clone_name,
            "recipe_hash":branch.recipe_hash,
            "machine_registered":machine_registered,
            "machine_state":machine_state,
            "resource_directory":validated_directory,
            "estimated_reclaimed_bytes":reclaimed_bytes,
            "snapshot_tree":snapshot_tree,
            "audit":destroy_audit,
            "expected_preserved_rows":expected_preserved_rows,
            "blockers":blockers,
        }))?;
        Ok(BranchDestroyPlan {
            schema_version: 1,
            policy_version: BRANCH_DESTROY_POLICY_VERSION.to_owned(),
            project: project.to_owned(),
            branch_id: branch_id.to_owned(),
            branch_instance_id: instance.branch_instance_id,
            vm_uuid,
            clone_name: branch.clone_name,
            recipe_hash: branch.recipe_hash,
            machine_registered,
            machine_state,
            resource_directory: validated_directory,
            estimated_reclaimed_bytes: reclaimed_bytes,
            snapshot_tree,
            audit: destroy_audit,
            expected_preserved_rows,
            blockers,
            plan_hash,
        })
    }

    pub fn destroy_branch(
        &self,
        project: &str,
        branch_id: &str,
        confirm: bool,
    ) -> Result<BranchDestroyReport> {
        if !confirm {
            bail!("branch destroy requires --dry-run, --confirm-plan HASH, or --confirm");
        }
        let plan = self.branch_destroy_plan(project, branch_id)?;
        self.destroy_branch_with_plan(project, branch_id, &plan.plan_hash)
    }

    pub fn destroy_branch_with_plan(
        &self,
        project: &str,
        branch_id: &str,
        confirm_plan: &str,
    ) -> Result<BranchDestroyReport> {
        self.operation_checkpoint("branch_destroy_preflight")?;
        let operation_id = self.active_operation_id()?;
        let plan = self.branch_destroy_plan(project, branch_id)?;
        if confirm_plan != plan.plan_hash {
            bail!("PLAN_STALE: expected --confirm-plan {}", plan.plan_hash);
        }
        if !plan.blockers.is_empty() {
            bail!("BRANCH_DESTROY_BLOCKED: {}", plan.blockers.join("; "));
        }
        self.store.append_operation_event(
            &operation_id,
            "INTENT",
            "branch_destroy_plan_verified",
            &serde_json::to_value(&plan)?,
            Some(&plan.plan_hash),
            Some("branch-destroy-intent"),
        )?;

        let fresh_plan = self.branch_destroy_plan(project, branch_id)?;
        if fresh_plan.plan_hash != plan.plan_hash {
            bail!(
                "PLAN_STALE: branch destroy inputs changed before side effect; expected {}",
                fresh_plan.plan_hash
            );
        }
        self.store.append_operation_event(
            &operation_id,
            "SIDE_EFFECT_REQUESTED",
            "branch_destroy_vbox_requested",
            &json!({"vm_uuid":plan.vm_uuid,"resource_directory":plan.resource_directory}),
            Some(&plan.plan_hash),
            Some("branch-destroy-requested"),
        )?;
        let backend = (self.backend_factory)()?;
        let delete_progress = if plan.machine_registered {
            Some(backend.delete_owned_machine(&OwnedMachineDeleteSpec {
                machine_id: plan.vm_uuid.clone(),
                expected_name: plan.clone_name.clone(),
                allowed_groups: vec![
                    "/WinBranch/Branches".to_owned(),
                    "/WinBranch/Templates".to_owned(),
                    "/WinBranch/Tests".to_owned(),
                ],
                ownership_key: "WinBranch/Ownership".to_owned(),
                expected_ownership_value: format!(
                    "winbranch/{project}/branch/{branch_id}/{}",
                    plan.recipe_hash
                ),
            })?)
        } else {
            None
        };
        let machine_registered_after = backend
            .list_machines()?
            .iter()
            .any(|machine| machine.id.eq_ignore_ascii_case(&plan.vm_uuid));
        if machine_registered_after {
            bail!("BRANCH_DESTROY_INCOMPLETE: owned VM remains registered after delete");
        }
        self.store.append_operation_event(
            &operation_id,
            "SIDE_EFFECT_OBSERVED",
            "branch_destroy_vbox_observed",
            &json!({"vm_uuid":plan.vm_uuid,"machine_registered":false,"delete_progress":delete_progress}),
            Some(&plan.plan_hash),
            Some("branch-destroy-observed"),
        )?;
        if plan.resource_directory.exists() {
            fs::remove_dir_all(&plan.resource_directory)?;
        }
        if plan.resource_directory.exists() {
            bail!("BRANCH_DESTROY_INCOMPLETE: resource directory still exists");
        }
        self.store
            .destroy_native_branch_record(project, branch_id, &operation_id)?;
        let preserved_after = self.store.branch_destroy_audit(&plan.branch_instance_id)?;
        let actual_preserved_rows = branch_destroy_preserved_rows(&preserved_after);
        if actual_preserved_rows != plan.expected_preserved_rows {
            bail!(
                "BRANCH_DESTROY_AUDIT_MISMATCH: expected preserved rows {:?}, observed {:?}",
                plan.expected_preserved_rows,
                actual_preserved_rows
            );
        }
        if preserved_after.managed_snapshot_count != 0
            || !preserved_after.active_source_clone_edges.is_empty()
            || !preserved_after.active_target_clone_edges.is_empty()
        {
            bail!(
                "BRANCH_DESTROY_AUDIT_MISMATCH: snapshots or dependencies remain active after destroy"
            );
        }
        let operation = self
            .store
            .operation(&operation_id)?
            .ok_or_else(|| anyhow!("active branch destroy operation disappeared"))?;
        let receipt = if operation.operation == "branch.destroy" {
            let request_hash = content_hash(&serde_json::to_value(&plan)?)?;
            Some(self.store.create_operation_receipt(NewOperationReceipt {
                operation_id: &operation_id,
                outcome: "SUCCEEDED",
                subject_status: "DESTROYED",
                request_hash: &request_hash,
                plan_hash: Some(&plan.plan_hash),
                before: &json!({
                    "machine_registered":plan.machine_registered,
                    "machine_state":plan.machine_state,
                    "resource_directory":plan.resource_directory,
                    "estimated_reclaimed_bytes":plan.estimated_reclaimed_bytes,
                    "snapshot_tree":plan.snapshot_tree,
                    "audit":plan.audit,
                }),
                after: &json!({
                    "machine_registered":false,
                    "resource_directory_exists":false,
                    "branch_instance_status":"DESTROYED",
                    "audit":preserved_after,
                }),
                changes: &json!({
                    "vm_and_media_deleted":plan.machine_registered,
                    "resource_directory_deleted":true,
                    "released_target_clone_edges":plan.audit.active_target_clone_edges,
                    "preserved_rows":actual_preserved_rows,
                }),
                warnings: &json!([
                    "immutable artifact files and durable audit rows were preserved"
                ]),
                next_actions: &json!([]),
            })?)
        } else {
            None
        };
        self.store.append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "branch_destroy_db_committed",
            &json!({
                "branch_instance_id":plan.branch_instance_id,
                "receipt_id":receipt.as_ref().map(|value| &value.receipt_id),
                "preserved_rows":actual_preserved_rows,
            }),
            Some(&plan.plan_hash),
            Some("branch-destroy-db-committed"),
        )?;
        Ok(BranchDestroyReport {
            schema_version: 1,
            reclaimed_bytes: plan.estimated_reclaimed_bytes,
            delete_progress,
            cleanup_complete: true,
            resource_directory: plan.resource_directory.clone(),
            released_clone_edges: plan.audit.active_target_clone_edges.clone(),
            plan,
            preserved_after,
            receipt,
        })
    }

    pub fn agent_tcp_enable(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        host_port: u16,
        guest_port: u16,
    ) -> Result<AgentTcpTransportReport> {
        self.operation_checkpoint("agent_tcp_enable_preflight")?;
        if host_port < 1024 || guest_port < 49_152 {
            bail!("agent TCP requires an unprivileged host port and a dynamic guest port");
        }
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
        let backend = (self.backend_factory)()?;
        self.ensure_branch_running(
            backend.as_ref(),
            &vm_uuid,
            base_spec.timeouts.guest_control_seconds,
            project,
            &branch_id,
            base_spec.resources.max_running_branches,
        )?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let (one_shot_agent, expected_agent_hash) = self.stage_current_agent(
            backend.as_ref(),
            &authentication,
            &base_spec,
            base.spec_source_path.as_deref(),
            Duration::from_secs(300),
        )?;
        self.ensure_current_agent_service(
            backend.as_ref(),
            &authentication,
            &vm_uuid,
            &base_spec.guest_agent.service_name,
            &one_shot_agent,
            &expected_agent_hash,
        )?;

        let token_credential_id = format!("{project}/{branch_id}");
        let token = self.ensure_agent_tcp_token(&token_credential_id)?;
        let token_sha256 = sha256_string(&token);
        let tls_material = ensure_agent_tls_material(&self.workspace, project, &branch_id)?;
        let nat_rule_name = format!("winbranch-agent-{branch_id}");
        let firewall_rule_name = format!("WinBranch-Agent-{branch_id}");

        if let Some(existing) = self.store.branch_agent_transport(project, &branch_id)? {
            if existing.enabled
                && (existing.host_port != host_port || existing.guest_port != guest_port)
            {
                bail!(
                    "DRIFTED: agent TCP transport already owns {}:{} -> guest:{}",
                    existing.host_ip,
                    existing.host_port,
                    existing.guest_port
                );
            }
        } else {
            TcpListener::bind((Ipv4Addr::LOCALHOST, host_port))
                .with_context(|| format!("host TCP port {host_port} is already in use"))?;
        }
        for machine in backend.list_machines()? {
            for rule in backend.nat_redirects(&machine.id)? {
                if rule.host_ip == "127.0.0.1"
                    && rule.host_port == host_port
                    && (machine.id != vm_uuid || rule.name != nat_rule_name)
                {
                    bail!(
                        "host TCP port {host_port} is owned by VirtualBox rule {:?} on VM {}",
                        rule.name,
                        machine.id
                    );
                }
            }
        }
        let staged_ca = format!(r"C:\ProgramData\WinBranch\bootstrap\{branch_id}-agent-ca.der");
        let staged_server_certificate =
            format!(r"C:\ProgramData\WinBranch\bootstrap\{branch_id}-agent-server-cert.der");
        let staged_server_private_key =
            format!(r"C:\ProgramData\WinBranch\bootstrap\{branch_id}-agent-server-key.der");
        for (host, guest) in [
            (tls_material.ca_certificate(), staged_ca.as_str()),
            (
                tls_material.server_certificate(),
                staged_server_certificate.as_str(),
            ),
            (
                tls_material.server_private_key(),
                staged_server_private_key.as_str(),
            ),
        ] {
            copy_to_guest(
                backend.as_ref(),
                &authentication,
                &host_path_for_vbox(&host),
                guest,
                Duration::from_secs(120),
            )?;
        }
        let configured = self.agent_service_call_file(
            backend.as_ref(),
            &authentication,
            "control.tcp.configure",
            json!({
                "guest_port": guest_port,
                "token_sha256": token_sha256,
                "firewall_rule": firewall_rule_name,
                "tls_server_name": tls_material.server_name,
                "staged_ca_certificate_path": staged_ca,
                "staged_server_certificate_path": staged_server_certificate,
                "staged_server_private_key_path": staged_server_private_key,
                "ca_certificate_sha256": tls_material.ca_certificate_sha256,
                "server_certificate_sha256": tls_material.server_certificate_sha256,
                "server_private_key_sha256": tls_material.server_private_key_sha256,
            }),
            Duration::from_secs(120),
        )?;
        let shutdown = self.agent_service_call_file(
            backend.as_ref(),
            &authentication,
            "shutdown",
            Value::Null,
            Duration::from_secs(120),
        )?;
        if !shutdown.changed {
            bail!("agent TCP NAT configuration shutdown was not accepted");
        }
        let powered_off = wait_for_powered_off(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        if powered_off.saved {
            bail!("agent TCP NAT configuration reached Saved instead of PoweredOff");
        }
        let rule = NatRedirectRule {
            name: nat_rule_name.clone(),
            protocol: "tcp".to_owned(),
            host_ip: "127.0.0.1".to_owned(),
            host_port,
            guest_ip: String::new(),
            guest_port,
        };
        backend.configure_nat_redirect(&vm_uuid, &rule, true)?;
        self.enforce_host_memory_policy(
            u64::from(base_spec.vm.memory_mb),
            base_spec.resources.min_host_free_after_start_mb,
        )?;
        backend.start_machine(&vm_uuid)?;
        wait_for_guest_additions(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        self.store.set_branch_agent_transport(
            project,
            &branch_id,
            true,
            "127.0.0.1",
            host_port,
            guest_port,
            &nat_rule_name,
            &firewall_rule_name,
            &token_credential_id,
            true,
            &tls_material.server_name,
            &tls_material.ca_certificate_sha256,
            &tls_material.client_certificate_sha256,
        )?;
        thread::sleep(Duration::from_secs(2));
        let health = tcp_agent_call(TcpAgentCallRequest {
            host_port,
            token: &token,
            tls_material: &tls_material,
            operation: "health",
            args: Value::Null,
            timeout: Duration::from_secs(30),
            explicit_request_id: None,
            cancel_requested: None,
        })?;
        drop(password);
        drop(token);
        let memory_policy = self.resolved_host_memory_policy(
            u64::from(base_spec.vm.memory_mb),
            base_spec.resources.min_host_free_after_start_mb,
        );
        Ok(AgentTcpTransportReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            enabled: true,
            host_endpoint: format!("127.0.0.1:{host_port}"),
            guest_port,
            nat_rule_name,
            firewall_rule_name,
            token_credential_id,
            encrypted: true,
            tls_server_name: tls_material.server_name,
            ca_certificate_sha256: tls_material.ca_certificate_sha256,
            client_certificate_sha256: tls_material.client_certificate_sha256,
            agent_status: json!({"configuration": configured.data, "health": health.data}),
            warning: "The endpoint is bound to host loopback and protected by branch-owned mutual TLS plus a token. Do not rebind the NAT rule or guest firewall to a LAN address.",
            memory_policy,
        })
    }

    pub fn agent_tcp_status(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<AgentTcpTransportReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let transport = self
            .store
            .branch_agent_transport(project, &branch_id)?
            .ok_or_else(|| anyhow!("agent TCP is not configured for branch {branch_id}"))?;
        let agent_status = if transport.enabled {
            let token = self.agent_tcp_token(&transport.token_credential_id)?;
            let tls_material = tls_material_for_transport(&self.workspace, &transport)?;
            let result = tcp_agent_call(TcpAgentCallRequest {
                host_port: transport.host_port,
                token: &token,
                tls_material: &tls_material,
                operation: "control.tcp.status",
                args: Value::Null,
                timeout: Duration::from_secs(30),
                explicit_request_id: None,
                cancel_requested: None,
            });
            drop(token);
            match result {
                Ok(response) => response.data,
                Err(error) => json!({"reachable": false, "error": format!("{error:#}")}),
            }
        } else {
            json!({"reachable": false, "enabled": false})
        };
        let memory_policy = self.memory_policy_for_branch(project, &branch)?;
        Ok(AgentTcpTransportReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            enabled: transport.enabled,
            host_endpoint: format!("{}:{}", transport.host_ip, transport.host_port),
            guest_port: transport.guest_port,
            nat_rule_name: transport.nat_rule_name,
            firewall_rule_name: transport.firewall_rule_name,
            token_credential_id: transport.token_credential_id,
            encrypted: transport.encrypted,
            tls_server_name: transport.tls_server_name,
            ca_certificate_sha256: transport.ca_certificate_sha256,
            client_certificate_sha256: transport.client_certificate_sha256,
            agent_status,
            warning: "The endpoint is host-loopback only and mutual-TLS authenticated. The project-owned NAT/firewall rules and certificate fingerprints must continue to match SQLite state.",
            memory_policy,
        })
    }

    pub fn agent_tcp_disable(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<AgentTcpTransportReport> {
        self.operation_checkpoint("agent_tcp_disable_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
        let transport = self
            .store
            .branch_agent_transport(project, &branch_id)?
            .ok_or_else(|| anyhow!("agent TCP is not configured for branch {branch_id}"))?;
        let backend = (self.backend_factory)()?;
        let initial_state = backend.machine_state(&vm_uuid)?;
        if !initial_state.running {
            bail!("agent TCP disable requires the branch VM to be Running");
        }
        let token = self.agent_tcp_token(&transport.token_credential_id)?;
        let tls_material = tls_material_for_transport(&self.workspace, &transport)?;
        let disabled = tcp_agent_call(TcpAgentCallRequest {
            host_port: transport.host_port,
            token: &token,
            tls_material: &tls_material,
            operation: "control.tcp.disable",
            args: Value::Null,
            timeout: Duration::from_secs(30),
            explicit_request_id: None,
            cancel_requested: None,
        })?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let shutdown = self.agent_service_call_file(
            backend.as_ref(),
            &authentication,
            "shutdown",
            Value::Null,
            Duration::from_secs(120),
        )?;
        if !shutdown.changed {
            bail!("agent TCP cleanup shutdown was not accepted");
        }
        let powered_off = wait_for_powered_off(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        if powered_off.saved {
            bail!("agent TCP cleanup reached Saved instead of PoweredOff");
        }
        let rule = NatRedirectRule {
            name: transport.nat_rule_name.clone(),
            protocol: "tcp".to_owned(),
            host_ip: transport.host_ip.clone(),
            host_port: transport.host_port,
            guest_ip: String::new(),
            guest_port: transport.guest_port,
        };
        backend.configure_nat_redirect(&vm_uuid, &rule, false)?;
        self.store.set_branch_agent_transport(
            project,
            &branch_id,
            false,
            &transport.host_ip,
            transport.host_port,
            transport.guest_port,
            &transport.nat_rule_name,
            &transport.firewall_rule_name,
            &transport.token_credential_id,
            true,
            &transport.tls_server_name,
            &transport.ca_certificate_sha256,
            &transport.client_certificate_sha256,
        )?;
        self.enforce_host_memory_policy(
            u64::from(base_spec.vm.memory_mb),
            base_spec.resources.min_host_free_after_start_mb,
        )?;
        backend.start_machine(&vm_uuid)?;
        wait_for_guest_additions(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        drop(password);
        drop(token);
        let memory_policy = self.resolved_host_memory_policy(
            u64::from(base_spec.vm.memory_mb),
            base_spec.resources.min_host_free_after_start_mb,
        );
        Ok(AgentTcpTransportReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            enabled: false,
            host_endpoint: format!("{}:{}", transport.host_ip, transport.host_port),
            guest_port: transport.guest_port,
            nat_rule_name: transport.nat_rule_name,
            firewall_rule_name: transport.firewall_rule_name,
            token_credential_id: transport.token_credential_id,
            encrypted: true,
            tls_server_name: transport.tls_server_name,
            ca_certificate_sha256: transport.ca_certificate_sha256,
            client_certificate_sha256: transport.client_certificate_sha256,
            agent_status: disabled.data,
            warning: "The project-owned guest firewall, guest TLS server keys, and VirtualBox NAT rule were removed through a normal shutdown. Host mTLS material and the SQLite plaintext token remain for idempotent re-enable.",
            memory_policy,
        })
    }

    pub fn agent_tcp_active(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<AgentTcpControlReport> {
        self.agent_tcp_control(project, requested_branch, "control.active", Value::Null)
    }

    /// Read the allowlisted agent diagnostic snapshot over Guest Control.
    /// This deliberately bypasses the optional TCP transport so it remains
    /// usable when diagnosing TLS, NAT, listener, or replay failures.
    pub fn agent_diagnostics(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<AgentDiagnosticsReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
        let backend = (self.backend_factory)()?;
        let state = backend.machine_state(&vm_uuid)?;
        if !state.running {
            bail!("agent diagnostics requires the branch VM to be Running");
        }
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let response = self.agent_service_call_file(
            backend.as_ref(),
            &authentication,
            "service.diagnostics",
            Value::Null,
            Duration::from_secs(120),
        )?;
        drop(password);
        Ok(AgentDiagnosticsReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            data: response.data,
        })
    }

    pub fn agent_tcp_cancel(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        request_id: &str,
    ) -> Result<AgentTcpControlReport> {
        self.operation_checkpoint("agent_tcp_cancel_preflight")?;
        validate_tcp_request_id(request_id)?;
        self.agent_tcp_control(
            project,
            requested_branch,
            "control.cancel",
            json!({"request_id": request_id}),
        )
    }

    pub fn agent_tcp_journal(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        request_id: &str,
    ) -> Result<AgentTcpControlReport> {
        validate_tcp_request_id(request_id)?;
        self.agent_tcp_control(
            project,
            requested_branch,
            "control.journal.status",
            json!({"request_id": request_id}),
        )
    }

    fn agent_tcp_control(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        operation: &str,
        args: Value,
    ) -> Result<AgentTcpControlReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let transport = self
            .store
            .branch_agent_transport(project, &branch_id)?
            .filter(|transport| transport.enabled)
            .ok_or_else(|| anyhow!("agent TCP is not enabled for branch {branch_id}"))?;
        let token = self.agent_tcp_token(&transport.token_credential_id)?;
        let tls_material = tls_material_for_transport(&self.workspace, &transport)?;
        let response = tcp_agent_call(TcpAgentCallRequest {
            host_port: transport.host_port,
            token: &token,
            tls_material: &tls_material,
            operation,
            args,
            timeout: Duration::from_secs(30),
            explicit_request_id: None,
            cancel_requested: None,
        })?;
        drop(token);
        Ok(AgentTcpControlReport {
            project: project.to_owned(),
            branch_id,
            host_endpoint: format!("{}:{}", transport.host_ip, transport.host_port),
            operation: operation.to_owned(),
            data: response.data,
        })
    }

    pub fn destroy_base(
        &self,
        project: &str,
        base_id: &str,
        confirm: bool,
    ) -> Result<DestroyReport> {
        if !confirm {
            bail!("base destroy requires --dry-run, --confirm-plan HASH, or --confirm");
        }
        let plan = self.base_destroy_plan(project, base_id)?;
        self.destroy_base_with_plan(project, base_id, &plan.plan_hash)
    }

    pub fn base_destroy_plan(&self, project: &str, base_id: &str) -> Result<BaseDestroyPlan> {
        validate_identifier("project", project)?;
        validate_identifier("base", base_id)?;
        let base = self
            .store
            .native_base(project, base_id)?
            .ok_or_else(|| anyhow!("base {project}/{base_id} does not exist"))?;
        let vm_uuid = base
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("base VM UUID is missing"))?;
        let backend = (self.backend_factory)()?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        let dependent_branches = self
            .store
            .native_branches(project)?
            .into_iter()
            .filter(|branch| branch.base_id == base_id)
            .map(|branch| branch.branch_id)
            .collect::<Vec<_>>();
        let mut blockers = Vec::new();
        if !dependent_branches.is_empty() {
            blockers.push(format!(
                "BASE_HAS_BRANCHES: destroy dependent branches first: {}",
                dependent_branches.join(", ")
            ));
        }
        if machine_state.running && base.sealed {
            blockers.push("BASE_RUNNING_SEALED: stop the sealed base before deletion".to_owned());
        }
        if machine_state.saved
            || (!machine_state.running && !machine_state.powered_off && !machine_state.aborted)
        {
            blockers.push(
                "BASE_NOT_COLD: base destroy requires Running unsealed recovery, PoweredOff, or Aborted"
                    .to_owned(),
            );
        }
        let resource_root = self.workspace.join("state").join("vms").join(project);
        let resource_directory = resource_root.join(base_id);
        let resource_directory = validate_owned_resource_directory_allow_missing(
            &resource_root,
            &resource_directory,
            base_id,
        )?;
        let estimated_reclaimed_bytes = if resource_directory.exists() {
            directory_size(&resource_directory)?
        } else {
            0
        };
        let mut plan = BaseDestroyPlan {
            schema_version: 1,
            project: project.to_owned(),
            base_id: base_id.to_owned(),
            vm_uuid,
            vm_name: base.vm_name,
            lifecycle: base.state.to_string(),
            sealed: base.sealed,
            machine_state,
            resource_directory,
            estimated_reclaimed_bytes,
            dependent_branches,
            blockers,
            plan_hash: String::new(),
        };
        plan.plan_hash = content_hash(&json!({
            "policy_version":"base-destroy-v1",
            "project":plan.project,
            "base_id":plan.base_id,
            "vm_uuid":plan.vm_uuid,
            "lifecycle":plan.lifecycle,
            "sealed":plan.sealed,
            "machine_state":plan.machine_state,
            "resource_directory":plan.resource_directory,
            "estimated_reclaimed_bytes":plan.estimated_reclaimed_bytes,
            "dependent_branches":plan.dependent_branches,
            "blockers":plan.blockers,
        }))?;
        Ok(plan)
    }

    pub fn destroy_base_with_plan(
        &self,
        project: &str,
        base_id: &str,
        confirm_plan: &str,
    ) -> Result<DestroyReport> {
        self.operation_checkpoint("base_destroy_preflight")?;
        let operation_id = self.active_operation_id()?;
        let plan = self.base_destroy_plan(project, base_id)?;
        if plan.plan_hash != confirm_plan {
            bail!("PLAN_STALE: expected --confirm-plan {}", plan.plan_hash);
        }
        if !plan.blockers.is_empty() {
            bail!("BASE_DESTROY_BLOCKED: {}", plan.blockers.join("; "));
        }
        let base = self
            .store
            .native_base(project, base_id)?
            .ok_or_else(|| anyhow!("base {project}/{base_id} does not exist"))?;
        let vm_uuid = plan.vm_uuid.clone();
        let backend = (self.backend_factory)()?;
        let ownership = OwnedMachineDeleteSpec {
            machine_id: vm_uuid.clone(),
            expected_name: base.vm_name.clone(),
            allowed_groups: vec!["/WinBranch/Templates".to_owned()],
            ownership_key: "WinBranch/Ownership".to_owned(),
            expected_ownership_value: base.ownership_marker.clone(),
        };
        self.store.append_operation_event(
            &operation_id,
            "INTENT",
            "base_destroy_plan_verified",
            &serde_json::to_value(&plan)?,
            Some(&plan.plan_hash),
            Some("base-destroy-intent"),
        )?;
        let state = plan.machine_state.clone();
        if state.running {
            self.store.append_operation_event(
                &operation_id,
                "SIDE_EFFECT_REQUESTED",
                "base_destroy_force_stop_requested",
                &json!({"vm_uuid":vm_uuid}),
                Some(&plan.plan_hash),
                Some("base-destroy-force-stop-requested"),
            )?;
            backend.force_power_off_owned_machine(&ownership)?;
            let powered_off = backend.machine_state(&vm_uuid)?;
            if !powered_off.powered_off || powered_off.saved {
                bail!("confirmed failed base did not reach PoweredOff after recovery cleanup");
            }
        }
        self.store.append_operation_event(
            &operation_id,
            "SIDE_EFFECT_REQUESTED",
            "base_destroy_vbox_requested",
            &json!({"vm_uuid":vm_uuid,"resource_directory":plan.resource_directory}),
            Some(&plan.plan_hash),
            Some("base-destroy-vbox-requested"),
        )?;
        let delete_progress = backend.delete_owned_machine(&ownership)?;
        if plan.resource_directory.exists() {
            fs::remove_dir_all(&plan.resource_directory)?;
        }
        self.store.delete_native_base_record(project, base_id)?;
        let after = json!({
            "base_record_present":false,
            "machine_registered":false,
            "resource_directory_present":plan.resource_directory.exists(),
        });
        let request_hash = content_hash(&json!({"project":project,"base_id":base_id}))?;
        let receipt = self.store.create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "DESTROYED",
            request_hash: &request_hash,
            plan_hash: Some(&plan.plan_hash),
            before: &serde_json::to_value(&plan)?,
            after: &after,
            changes: &json!({"reclaimed_bytes":plan.estimated_reclaimed_bytes}),
            warnings: &json!([]),
            next_actions: &json!([format!("winbranch project current")]),
        })?;
        Ok(DestroyReport {
            project: project.to_owned(),
            resource_kind: "base".to_owned(),
            resource_id: base_id.to_owned(),
            vm_uuid,
            reclaimed_bytes: plan.estimated_reclaimed_bytes,
            delete_progress: Some(delete_progress),
            cleanup_complete: true,
            next_step: None,
            resource_directory: plan.resource_directory.clone(),
            branch_instance_id: None,
            preserved_snapshot_records: 0,
            released_clone_edges: Vec::new(),
            plan_hash: plan.plan_hash,
            receipt,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn create_branch_inner(
        &self,
        project: &str,
        branch_id: &str,
        kb: Option<&str>,
        recipe_hash: &str,
        base: &winbranch_state::NativeBaseRecord,
        base_spec: &BaseSpec,
        vm_uuid: &str,
        snapshot_uuid: &str,
        root_medium_uuid: &str,
        existing: &winbranch_state::NativeBranchRecord,
        invocation: BranchInvocation,
        was_registered: bool,
    ) -> Result<BranchCreateReport> {
        let backend = (self.backend_factory)()?;
        let source_state = backend.machine_state(vm_uuid)?;
        if !source_state.powered_off
            || source_state.saved
            || source_state.machine.name != base.vm_name
        {
            bail!("BASE_DIRTY: sealed base live state or name does not match its stored identity");
        }

        let (clone, clone_result, reused) = match existing.vm_uuid.as_deref() {
            Some(existing_uuid) => {
                let machine = backend
                    .list_machines()?
                    .into_iter()
                    .find(|machine| machine.id == existing_uuid)
                    .ok_or_else(|| {
                        anyhow!("DRIFTED: stored branch VM UUID {existing_uuid} is not registered")
                    })?;
                if machine.name != existing.clone_name
                    || existing.base_vm_uuid.as_deref() != Some(vm_uuid)
                    || existing.snapshot_uuid.as_deref() != Some(snapshot_uuid)
                    || existing.root_medium_uuid.as_deref() != Some(root_medium_uuid)
                {
                    bail!(
                        "DRIFTED: stored branch resource identity does not match the sealed base"
                    );
                }
                (machine, None, true)
            }
            None => {
                self.operation_checkpoint("branch_clone_start")?;
                self.store.update_native_branch_state(
                    project,
                    branch_id,
                    NativeBranchState::Cloning,
                    Some("sealed_base_identity_verified"),
                    None,
                    true,
                )?;
                let directory = self
                    .workspace
                    .join("state")
                    .join("vms")
                    .join(project)
                    .join("branches")
                    .join(branch_id);
                fs::create_dir_all(&directory)?;
                let target_ownership =
                    format!("winbranch/{project}/branch/{branch_id}/{recipe_hash}");
                let created = backend.create_linked_clone(&LinkedCloneSpec {
                    source_machine_id: vm_uuid.to_owned(),
                    snapshot_id: snapshot_uuid.to_owned(),
                    expected_root_medium_id: root_medium_uuid.to_owned(),
                    expected_ownership_key: "WinBranch/Ownership".to_owned(),
                    expected_ownership_value: base.ownership_marker.clone(),
                    target_name: branch_id.to_owned(),
                    target_settings_file: directory
                        .join(format!("{branch_id}.vbox"))
                        .to_string_lossy()
                        .into_owned(),
                    target_group: "/WinBranch/Branches".to_owned(),
                    target_ownership_key: "WinBranch/Ownership".to_owned(),
                    target_ownership_value: target_ownership,
                })?;
                self.store.set_native_branch_resources(
                    project,
                    branch_id,
                    &created.machine.id,
                    vm_uuid,
                    snapshot_uuid,
                    &created.root_medium_id,
                    &created.differencing_medium_id,
                    &created.clone_mac_address,
                )?;
                self.operation_checkpoint("branch_clone_created")?;
                (created.machine.clone(), Some(created), false)
            }
        };

        let state = backend.machine_state(&clone.id)?;
        if state.saved {
            bail!("branch clone unexpectedly has a Saved state");
        }
        if state.powered_off {
            self.ensure_branch_start_capacity(
                backend.as_ref(),
                project,
                branch_id,
                base_spec.resources.max_running_branches,
            )?;
            self.enforce_host_memory_policy(
                u64::from(base_spec.vm.memory_mb),
                base_spec.resources.min_host_free_after_start_mb,
            )?;
            self.store.update_native_branch_state(
                project,
                branch_id,
                NativeBranchState::Booting,
                Some("linked_clone_mac_medium_chain_verified"),
                None,
                true,
            )?;
            self.operation_checkpoint("branch_boot_start")?;
            backend.start_machine(&clone.id)?;
        } else if !state.running {
            bail!("branch clone is neither PoweredOff nor Running");
        }
        let mut additions = wait_for_guest_additions(
            backend.as_ref(),
            &clone.id,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        self.store.update_native_branch_state(
            project,
            branch_id,
            NativeBranchState::GuestControlReady,
            Some("clone_guest_control_ready"),
            None,
            true,
        )?;
        self.operation_checkpoint("branch_guest_control_ready")?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &clone.id,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let (one_shot_agent, expected_agent_hash) = self.stage_current_agent(
            backend.as_ref(),
            &authentication,
            base_spec,
            base.spec_source_path.as_deref(),
            Duration::from_secs(300),
        )?;
        let mut identity = self.agent_call_once(
            backend.as_ref(),
            &authentication,
            &one_shot_agent,
            "identity",
            Value::Null,
            Duration::from_secs(180),
        )?;
        let mut immutable_identity_fields = vec!["caption", "version", "build", "architecture"];
        if kb.is_none() {
            immutable_identity_fields.push("ubr");
        }
        for field in immutable_identity_fields {
            if identity.data.get(field)
                != base.os_identity.as_ref().and_then(|value| value.get(field))
            {
                bail!(
                    "DRIFTED: clone OS identity field {field:?} differs from the sealed base: live={:?}, sealed={:?}",
                    identity.data.get(field),
                    base.os_identity.as_ref().and_then(|value| value.get(field))
                );
            }
        }
        let _initial_agent_health = self.ensure_current_agent_service(
            backend.as_ref(),
            &authentication,
            &clone.id,
            &base_spec.guest_agent.service_name,
            &one_shot_agent,
            &expected_agent_hash,
        )?;
        let update_policy = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "update.policy.freeze",
            Value::Null,
            Duration::from_secs(120),
        )?;
        verify_update_policy_frozen(&update_policy.data, "branch")?;
        let recovery_policy = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "boot.recovery.suppress",
            Value::Null,
            Duration::from_secs(120),
        )?;
        verify_interactive_recovery_suppressed(&recovery_policy.data, "branch")?;
        self.store.update_native_branch_state(
            project,
            branch_id,
            NativeBranchState::AgentReady,
            Some("interactive_boot_recovery_suppressed"),
            None,
            true,
        )?;
        self.operation_checkpoint("branch_agent_ready")?;
        let persistence_already_verified = existing
            .kb_state
            .as_ref()
            .and_then(|value| value.get("reboot_persistence_verified"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !persistence_already_verified {
            let marker_directory = self
                .workspace
                .join("state")
                .join("staging")
                .join("branch-persistence")
                .join(branch_id);
            fs::create_dir_all(&marker_directory)?;
            let host_marker = marker_directory.join("marker.json");
            fs::write(
                &host_marker,
                serde_json::to_vec_pretty(&json!({
                    "project": project,
                    "branch_id": branch_id,
                    "vm_uuid": clone.id,
                    "recipe_hash": recipe_hash,
                }))?,
            )?;
            let expected_marker_hash = sha256_file(&host_marker)?;
            let guest_marker =
                format!(r"C:\ProgramData\WinBranch\bootstrap\{branch_id}-persistence.json");
            let recovery_identity = self.agent_call_once(
                backend.as_ref(),
                &authentication,
                &one_shot_agent,
                "identity",
                Value::Null,
                Duration::from_secs(120),
            )?;
            let existing_guest_marker = self
                .agent_call_once(
                    backend.as_ref(),
                    &authentication,
                    &one_shot_agent,
                    "artifact.hash",
                    json!({"path": guest_marker}),
                    Duration::from_secs(120),
                )
                .ok();
            let recovered_after_reboot = existing_guest_marker.as_ref().is_some_and(|marker| {
                verify_agent_hash(&marker.data, &expected_marker_hash).is_ok()
                    && marker_predates_boot(&marker.data, &recovery_identity.data)
            });
            if !recovered_after_reboot {
                copy_to_guest(
                    backend.as_ref(),
                    &authentication,
                    &host_path_for_vbox(&host_marker),
                    &guest_marker,
                    Duration::from_secs(120),
                )?;
                let before_reboot_hash = self.agent_call_once(
                    backend.as_ref(),
                    &authentication,
                    &one_shot_agent,
                    "artifact.hash",
                    json!({"path": guest_marker}),
                    Duration::from_secs(120),
                )?;
                verify_agent_hash(&before_reboot_hash.data, &expected_marker_hash)?;
                self.store.set_native_branch_kb_state(
                    project,
                    branch_id,
                    &json!({
                        "requested_kb": kb,
                        "status": if kb.is_some() { "PENDING" } else { "NOT_REQUESTED" },
                        "reboot_persistence_verified": false,
                        "reboot_stage": "MARKER_STAGED",
                        "persistence_marker_sha256": expected_marker_hash,
                    }),
                )?;
                let service_timestamp_before = additions.vbox_service_timestamp_ms;
                let reboot = self.agent_call_with_fallback(
                    backend.as_ref(),
                    &authentication,
                    &one_shot_agent,
                    "reboot",
                    Value::Null,
                    Duration::from_secs(120),
                )?;
                if !reboot.reboot_required {
                    bail!("agent reboot operation did not report reboot_required");
                }
                self.store.set_native_branch_kb_state(
                    project,
                    branch_id,
                    &json!({
                        "requested_kb": kb,
                        "status": if kb.is_some() { "PENDING" } else { "NOT_REQUESTED" },
                        "reboot_persistence_verified": false,
                        "reboot_stage": "REBOOT_REQUESTED",
                        "persistence_marker_sha256": expected_marker_hash,
                    }),
                )?;
                additions = wait_for_guest_additions_restart(
                    backend.as_ref(),
                    &clone.id,
                    service_timestamp_before,
                    Duration::from_secs(base_spec.timeouts.guest_control_seconds),
                )?;
            }
            let after_reboot_hash = self.agent_call_once(
                backend.as_ref(),
                &authentication,
                &one_shot_agent,
                "artifact.hash",
                json!({"path": guest_marker}),
                Duration::from_secs(120),
            )?;
            verify_agent_hash(&after_reboot_hash.data, &expected_marker_hash)?;
            self.store.set_native_branch_kb_state(
                project,
                branch_id,
                &json!({
                    "requested_kb": kb,
                    "status": if kb.is_some() { "PENDING" } else { "NOT_REQUESTED" },
                    "reboot_persistence_verified": true,
                    "reboot_stage": "POST_REBOOT_VERIFIED",
                    "recovered_after_interruption": recovered_after_reboot,
                    "persistence_marker_sha256": expected_marker_hash,
                }),
            )?;
        }
        let mut agent_health = self.ensure_current_agent_service(
            backend.as_ref(),
            &authentication,
            &clone.id,
            &base_spec.guest_agent.service_name,
            &one_shot_agent,
            &expected_agent_hash,
        )?;
        identity = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "identity",
            Value::Null,
            Duration::from_secs(300),
        )?;
        let mut final_state = NativeBranchState::Ready;
        let mut final_step = "control_branch_reboot_persistence_verified";
        let mut final_kb_state = self
            .store
            .native_branch(project, branch_id)?
            .and_then(|branch| branch.kb_state)
            .unwrap_or_else(|| {
                json!({
                    "requested_kb": kb,
                    "status": "NOT_REQUESTED",
                    "reboot_persistence_verified": true,
                })
            });
        if let Some(kb) = kb {
            self.store.update_native_branch_state(
                project,
                branch_id,
                NativeBranchState::ApplyingUpdate,
                Some("checking_existing_kb_state"),
                None,
                true,
            )?;
            self.operation_checkpoint("kb_existing_state_check")?;
            let before_verify = self.agent_service_call(
                backend.as_ref(),
                &authentication,
                "update.verify",
                json!({"kb": kb}),
                Duration::from_secs(300),
            )?;
            if kb_verification_succeeded(&before_verify.data, kb)? {
                final_kb_state = json!({
                    "requested_kb": kb,
                    "status": "VERIFIED_REUSED",
                    "module_version": MSCATALOGLTS_VERSION,
                    "verification": before_verify.data,
                    "reboot_persistence_verified": true,
                });
                final_step = "installed_kb_reused_and_verified";
            } else {
                self.operation_checkpoint("kb_candidate_search")?;
                let search = self.agent_service_call(
                    backend.as_ref(),
                    &authentication,
                    "update.search",
                    json!({"kb": kb, "module_version": MSCATALOGLTS_VERSION}),
                    Duration::from_secs(1800),
                )?;
                let search_candidates =
                    json_values(search.data.get("candidates").unwrap_or(&Value::Null));
                let (prerequisite_state, prerequisite_additions, prerequisite_health) = self
                    .ensure_kb_prerequisite(
                        backend.as_ref(),
                        &authentication,
                        project,
                        branch_id,
                        kb,
                        &identity.data,
                        &clone.id,
                        additions,
                        &expected_agent_hash,
                        base_spec.timeouts.guest_control_seconds,
                    )?;
                additions = prerequisite_additions;
                if let Some(health) = prerequisite_health {
                    agent_health = health;
                }
                identity = self.agent_service_call(
                    backend.as_ref(),
                    &authentication,
                    "identity",
                    Value::Null,
                    Duration::from_secs(300),
                )?;
                self.operation_checkpoint("kb_prerequisite_completed")?;
                let approval_fingerprint =
                    kb_approval_fingerprint(kb, recipe_hash, &identity.data, &search_candidates)?;
                let previous_kb_state = existing.kb_state.as_ref().unwrap_or(&Value::Null);
                let previous_decision = valid_kb_decision(previous_kb_state, &approval_fingerprint)
                    .cloned()
                    .unwrap_or(Value::Null);
                let user_selected = previous_decision
                    .get("selected_guid")
                    .and_then(Value::as_str)
                    .map(|guid| {
                        find_kb_candidate(&search_candidates, guid).ok_or_else(|| {
                            anyhow!(
                                "KB_APPROVAL_INVALID: selected GUID {guid:?} is absent from the freshly verified catalog candidate set"
                            )
                        })
                    })
                    .transpose()?;
                let rejections = valid_kb_rejections(previous_kb_state, &approval_fingerprint);
                let rejected_guids = rejections
                    .iter()
                    .filter_map(|rejection| rejection.get("guid").and_then(Value::as_str))
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                let candidates_after_rejection = search_candidates
                    .iter()
                    .filter(|candidate| {
                        kb_candidate_guid(candidate).is_none_or(|guid| {
                            !rejected_guids
                                .iter()
                                .any(|rejected| rejected.eq_ignore_ascii_case(guid))
                        })
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                let selection_source = if user_selected.is_some() {
                    "user_approval"
                } else if rejections.is_empty() {
                    "deterministic_filter"
                } else {
                    "deterministic_after_user_rejection"
                };
                let candidate_selection = user_selected.map_or_else(
                    || select_kb_candidate(kb, &identity.data, &candidates_after_rejection, false),
                    KbCandidateSelection::Selected,
                );
                match candidate_selection {
                    KbCandidateSelection::NeedsUserAction {
                        reason,
                        candidates: _,
                        mut diagnostics,
                    } => {
                        diagnostics["approval_fingerprint"] = json!(approval_fingerprint);
                        diagnostics["rejections"] = json!(rejections);
                        diagnostics["original_catalog_candidate_count"] =
                            json!(search_candidates.len());
                        final_state = NativeBranchState::NeedsUserAction;
                        final_step = "kb_candidate_selection_needs_user_action";
                        final_kb_state = json!({
                            "requested_kb": kb,
                            "status": "NEEDS_USER_ACTION",
                            "reason": reason,
                            "module_version": MSCATALOGLTS_VERSION,
                            "prerequisite": prerequisite_state,
                            "approval_fingerprint": approval_fingerprint,
                            "candidates": search_candidates,
                            "diagnostics": diagnostics,
                            "decision": previous_decision,
                            "reboot_persistence_verified": true,
                        });
                    }
                    KbCandidateSelection::Selected(candidate) => {
                        let guid = candidate
                            .get("Guid")
                            .or_else(|| candidate.get("guid"))
                            .and_then(Value::as_str)
                            .ok_or_else(|| anyhow!("selected KB candidate has no GUID"))?;
                        final_kb_state = json!({
                            "requested_kb": kb,
                            "status": "SELECTED",
                            "module_version": MSCATALOGLTS_VERSION,
                            "prerequisite": prerequisite_state,
                            "approval_fingerprint": approval_fingerprint,
                            "decision": previous_decision,
                            "selection_source": selection_source,
                            "candidate": candidate,
                            "reboot_persistence_verified": true,
                        });
                        self.store.set_native_branch_kb_state(
                            project,
                            branch_id,
                            &final_kb_state,
                        )?;
                        self.operation_checkpoint("kb_download_start")?;
                        let guest_destination =
                            format!(r"C:\ProgramData\WinBranch\updates\{branch_id}\{kb}");
                        let expected_size_bytes = candidate_size_bytes(&candidate)?;
                        let download = self.agent_service_call(
                            backend.as_ref(),
                            &authentication,
                            "update.download",
                            json!({
                                "guid": guid,
                                "module_version": MSCATALOGLTS_VERSION,
                                "prerequisite": prerequisite_state,
                                "destination": guest_destination,
                                "expected_size_bytes": expected_size_bytes,
                            }),
                            Duration::from_secs(7200),
                        )?;
                        self.operation_checkpoint("kb_download_completed")?;
                        let files = json_values(download.data.get("files").unwrap_or(&Value::Null));
                        if files.len() != 1 {
                            final_state = NativeBranchState::NeedsUserAction;
                            final_step = "kb_msu_selection_needs_user_action";
                            final_kb_state = json!({
                                "requested_kb": kb,
                                "status": "NEEDS_USER_ACTION",
                                "reason": format!(
                                    "selected catalog GUID resolved to {} MSU files",
                                    files.len()
                                ),
                                "module_version": MSCATALOGLTS_VERSION,
                                "prerequisite": prerequisite_state,
                                "candidate": candidate,
                                "files": files,
                                "reboot_persistence_verified": true,
                            });
                        } else {
                            let package = &files[0];
                            let package_path = package
                                .get("path")
                                .and_then(Value::as_str)
                                .ok_or_else(|| anyhow!("downloaded MSU metadata has no path"))?;
                            let package_hash = package
                                .get("sha256")
                                .and_then(Value::as_str)
                                .ok_or_else(|| anyhow!("downloaded MSU metadata has no sha256"))?;
                            if package_hash.len() != 64
                                || !package_hash.chars().all(|value| value.is_ascii_hexdigit())
                            {
                                bail!("downloaded MSU SHA-256 is malformed");
                            }
                            self.operation_checkpoint("kb_install_start")?;
                            let install = self.agent_service_call(
                                backend.as_ref(),
                                &authentication,
                                "update.install",
                                json!({"package_path": package_path}),
                                Duration::from_secs(7200),
                            )?;
                            self.operation_checkpoint("kb_install_completed")?;
                            final_kb_state = json!({
                                "requested_kb": kb,
                                "status": "INSTALLED_PENDING_VERIFICATION",
                                "module_version": MSCATALOGLTS_VERSION,
                                "prerequisite": prerequisite_state,
                                "candidate": candidate,
                                "package": package,
                                "install_exit_code": install.exit_code,
                                "installer_result": install.data,
                                "reboot_required": install.reboot_required,
                                "reboot_persistence_verified": true,
                            });
                            self.store.set_native_branch_kb_state(
                                project,
                                branch_id,
                                &final_kb_state,
                            )?;
                            if install.reboot_required {
                                self.store.update_native_branch_state(
                                    project,
                                    branch_id,
                                    NativeBranchState::Rebooting,
                                    Some("kb_install_reboot_required"),
                                    None,
                                    true,
                                )?;
                                self.operation_checkpoint("kb_reboot_start")?;
                                let service_timestamp_before = additions.vbox_service_timestamp_ms;
                                let reboot = self.agent_service_call(
                                    backend.as_ref(),
                                    &authentication,
                                    "reboot",
                                    Value::Null,
                                    Duration::from_secs(120),
                                )?;
                                if !reboot.reboot_required {
                                    bail!("KB reboot operation did not report reboot_required");
                                }
                                additions = wait_for_guest_additions_restart(
                                    backend.as_ref(),
                                    &clone.id,
                                    service_timestamp_before,
                                    Duration::from_secs(base_spec.timeouts.guest_control_seconds),
                                )?;
                                self.operation_checkpoint("kb_reboot_completed")?;
                                agent_health = validate_agent_binary_hash(
                                    self.agent_service_call(
                                        backend.as_ref(),
                                        &authentication,
                                        "health",
                                        Value::Null,
                                        Duration::from_secs(300),
                                    )?,
                                    &expected_agent_hash,
                                )?;
                                if !agent_health
                                    .data
                                    .get("process_sid")
                                    .and_then(Value::as_str)
                                    .is_some_and(|sid| sid.eq_ignore_ascii_case("S-1-5-18"))
                                {
                                    bail!("post-KB agent health did not run as LocalSystem");
                                }
                            }
                            self.store.update_native_branch_state(
                                project,
                                branch_id,
                                NativeBranchState::Verifying,
                                Some("verifying_installed_kb"),
                                None,
                                true,
                            )?;
                            self.operation_checkpoint("kb_verification_start")?;
                            let verification = self.agent_service_call(
                                backend.as_ref(),
                                &authentication,
                                "update.verify",
                                json!({"kb": kb}),
                                Duration::from_secs(600),
                            )?;
                            if !kb_verification_succeeded(&verification.data, kb)? {
                                bail!(
                                    "KB installation did not pass HotFix/package verification: {:?}",
                                    verification.data
                                );
                            }
                            identity = self.agent_service_call(
                                backend.as_ref(),
                                &authentication,
                                "identity",
                                Value::Null,
                                Duration::from_secs(300),
                            )?;
                            final_kb_state = json!({
                                "requested_kb": kb,
                                "status": "VERIFIED",
                                "module_version": MSCATALOGLTS_VERSION,
                                "candidate": candidate,
                                "package": package,
                                "install_exit_code": install.exit_code,
                                "installer_result": install.data,
                                "reboot_performed": install.reboot_required,
                                "verification": verification.data,
                                "identity": identity.data,
                                "reboot_persistence_verified": true,
                            });
                            final_step = "kb_install_reboot_and_verification_complete";
                        }
                    }
                }
            }
            self.store
                .set_native_branch_kb_state(project, branch_id, &final_kb_state)?;
        }
        drop(password);
        self.store
            .set_native_branch_agent_identity(project, branch_id, &identity.data)?;
        self.store.update_native_branch_state(
            project,
            branch_id,
            final_state,
            Some(final_step),
            None,
            true,
        )?;
        self.operation_checkpoint("branch_complete")?;
        self.store.set_cursor(project, branch_id)?;
        let machine_state = backend.machine_state(&clone.id)?;
        let recovery_command = format!("winbranch branch resume {branch_id} --project {project}");
        Ok(BranchCreateReport {
            project: project.to_owned(),
            branch_id: branch_id.to_owned(),
            invocation: invocation.command().to_owned(),
            execution_mode: invocation.execution_mode(was_registered).to_owned(),
            compatibility_warning: (invocation == BranchInvocation::Create && was_registered)
                .then(|| {
                    format!(
                        "branch create verified an existing READY branch through the compatibility path; use `{recovery_command}` after interruption or a user-action gate"
                    )
                }),
            recovery_command,
            requested_kb: kb.map(str::to_owned),
            state: final_state,
            clone: clone_result,
            reused,
            machine_state,
            guest_additions: additions,
            agent_health: agent_health.data,
            agent_identity: identity.data,
            kb_pending: final_state != NativeBranchState::Ready,
            kb_state: final_kb_state,
            memory_policy: self.resolved_host_memory_policy(
                u64::from(base_spec.vm.memory_mb),
                base_spec.resources.min_host_free_after_start_mb,
            ),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn ensure_kb_prerequisite(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        project: &str,
        branch_id: &str,
        requested_kb: &str,
        identity: &Value,
        machine_id: &str,
        mut additions: GuestAdditionsInfo,
        expected_agent_hash: &str,
        guest_timeout_seconds: u64,
    ) -> Result<(Value, GuestAdditionsInfo, Option<AgentResponse>)> {
        let Some(prerequisite_kb) = required_kb_prerequisite(requested_kb, identity) else {
            return Ok((json!({"status":"NOT_REQUIRED"}), additions, None));
        };
        let existing = self.agent_service_call(
            backend,
            authentication,
            "update.verify",
            json!({"kb": prerequisite_kb}),
            Duration::from_secs(300),
        )?;
        if kb_verification_succeeded(&existing.data, prerequisite_kb)? {
            return Ok((
                json!({
                    "kb": prerequisite_kb,
                    "status": "VERIFIED_REUSED",
                    "verification": existing.data,
                }),
                additions,
                None,
            ));
        }
        let search = self.agent_service_call(
            backend,
            authentication,
            "update.search",
            json!({"kb": prerequisite_kb, "module_version": MSCATALOGLTS_VERSION}),
            Duration::from_secs(1800),
        )?;
        let candidates = json_values(search.data.get("candidates").unwrap_or(&Value::Null));
        let candidate = match select_kb_candidate(prerequisite_kb, identity, &candidates, true) {
            KbCandidateSelection::Selected(candidate) => candidate,
            KbCandidateSelection::NeedsUserAction {
                reason,
                candidates,
                diagnostics,
            } => bail!(
                "NEEDS_USER_ACTION: prerequisite {prerequisite_kb} selection failed: {reason}; candidates={candidates:?}; diagnostics={diagnostics}"
            ),
        };
        let guid = candidate
            .get("Guid")
            .or_else(|| candidate.get("guid"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("selected prerequisite candidate has no GUID"))?;
        let guest_destination =
            format!(r"C:\ProgramData\WinBranch\updates\{branch_id}\{prerequisite_kb}");
        let download = self.agent_service_call(
            backend,
            authentication,
            "update.download",
            json!({
                "guid": guid,
                "module_version": MSCATALOGLTS_VERSION,
                "destination": guest_destination,
                "expected_size_bytes": candidate_size_bytes(&candidate)?,
            }),
            Duration::from_secs(7200),
        )?;
        let files = json_values(download.data.get("files").unwrap_or(&Value::Null));
        let [package] = files.as_slice() else {
            bail!(
                "NEEDS_USER_ACTION: prerequisite {prerequisite_kb} resolved to {} MSU files",
                files.len()
            );
        };
        let package_path = package
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("prerequisite MSU metadata has no path"))?;
        let package_hash = package
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("prerequisite MSU metadata has no SHA-256"))?;
        if package_hash.len() != 64 || !package_hash.chars().all(|value| value.is_ascii_hexdigit())
        {
            bail!("prerequisite MSU SHA-256 is malformed");
        }
        let install = self.agent_service_call(
            backend,
            authentication,
            "update.install",
            json!({"package_path": package_path}),
            Duration::from_secs(7200),
        )?;
        let pending = json!({
            "requested_kb": requested_kb,
            "status": "INSTALLING_PREREQUISITE",
            "prerequisite": {
                "kb": prerequisite_kb,
                "candidate": candidate,
                "package": package,
                "install_exit_code": install.exit_code,
                "installer_result": install.data,
                "reboot_required": install.reboot_required,
            }
        });
        self.store
            .set_native_branch_kb_state(project, branch_id, &pending)?;
        let mut health = None;
        if install.reboot_required {
            self.store.update_native_branch_state(
                project,
                branch_id,
                NativeBranchState::Rebooting,
                Some("prerequisite_ssu_reboot_required"),
                None,
                true,
            )?;
            let previous_timestamp = additions.vbox_service_timestamp_ms;
            let reboot = self.agent_service_call(
                backend,
                authentication,
                "reboot",
                Value::Null,
                Duration::from_secs(120),
            )?;
            if !reboot.reboot_required {
                bail!("prerequisite reboot operation did not report reboot_required");
            }
            additions = wait_for_guest_additions_restart(
                backend,
                machine_id,
                previous_timestamp,
                Duration::from_secs(guest_timeout_seconds),
            )?;
            let response = validate_agent_binary_hash(
                self.agent_service_call(
                    backend,
                    authentication,
                    "health",
                    Value::Null,
                    Duration::from_secs(300),
                )?,
                expected_agent_hash,
            )?;
            if !response
                .data
                .get("process_sid")
                .and_then(Value::as_str)
                .is_some_and(|sid| sid.eq_ignore_ascii_case("S-1-5-18"))
            {
                bail!("post-prerequisite agent health did not run as LocalSystem");
            }
            health = Some(response);
        }
        let verification = self.agent_service_call(
            backend,
            authentication,
            "update.verify",
            json!({"kb": prerequisite_kb}),
            Duration::from_secs(600),
        )?;
        if !kb_verification_succeeded(&verification.data, prerequisite_kb)? {
            bail!(
                "prerequisite {prerequisite_kb} did not pass package verification: {:?}",
                verification.data
            );
        }
        Ok((
            json!({
                "kb": prerequisite_kb,
                "status": "VERIFIED",
                "candidate": candidate,
                "package": package,
                "install_exit_code": install.exit_code,
                "installer_result": install.data,
                "reboot_performed": install.reboot_required,
                "verification": verification.data,
            }),
            additions,
            health,
        ))
    }

    pub fn driver_inventory(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<DriverInventoryReport> {
        self.operation_checkpoint("driver_inventory_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
        let backend = (self.backend_factory)()?;
        self.ensure_branch_running(
            backend.as_ref(),
            &vm_uuid,
            base_spec.timeouts.guest_control_seconds,
            project,
            &branch_id,
            base_spec.resources.max_running_branches,
        )?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let (one_shot_agent, expected_agent_hash) = self.stage_current_agent(
            backend.as_ref(),
            &authentication,
            &base_spec,
            base.spec_source_path.as_deref(),
            Duration::from_secs(300),
        )?;
        self.ensure_current_agent_service(
            backend.as_ref(),
            &authentication,
            &vm_uuid,
            &base_spec.guest_agent.service_name,
            &one_shot_agent,
            &expected_agent_hash,
        )?;
        let response = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "driver.inventory",
            Value::Null,
            Duration::from_secs(300),
        )?;
        drop(password);
        let driver_count = response
            .data
            .get("system_drivers")
            .and_then(Value::as_array)
            .map_or_else(|| usize::from(!response.data.is_null()), Vec::len);
        let artifact_scope = self.artifact_write_scope(project, &branch_id)?;
        let artifact_root = &artifact_scope.root;
        let inventory_path = artifact_root.join("drivers").join("inventory.json");
        let artifact_write_id = format!("driver-inventory-{}", uuid::Uuid::new_v4().simple());
        write_json_artifact_atomic(
            &inventory_path,
            &json!({
                "generated_at": Utc::now(),
                "source_branch_uuid": vm_uuid,
                "recipe_hash": branch.recipe_hash,
                "kb_state": branch.kb_state,
                "drivers": response.data,
            }),
            &artifact_write_id,
        )?;
        let sha256 = sha256_file(&inventory_path)?;
        let size_bytes = fs::metadata(&inventory_path)?.len();
        self.record_scoped_artifact(
            project,
            &branch_id,
            &branch,
            &artifact_scope,
            "drivers/inventory.json",
            &sha256,
            size_bytes,
        )?;
        self.write_artifact_manifest(project, &branch_id, &branch, &artifact_scope)?;
        Ok(DriverInventoryReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            driver_count,
            inventory: response.data,
            artifact_path: inventory_path,
            sha256,
        })
    }

    pub fn driver_collect(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        service_name: &str,
    ) -> Result<DriverCollectReport> {
        self.operation_checkpoint("driver_collect_preflight")?;
        validate_identifier("driver service", service_name)?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
        let backend = (self.backend_factory)()?;
        self.ensure_branch_running(
            backend.as_ref(),
            &vm_uuid,
            base_spec.timeouts.guest_control_seconds,
            project,
            &branch_id,
            base_spec.resources.max_running_branches,
        )?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let (one_shot_agent, expected_agent_hash) = self.stage_current_agent(
            backend.as_ref(),
            &authentication,
            &base_spec,
            base.spec_source_path.as_deref(),
            Duration::from_secs(300),
        )?;
        self.ensure_current_agent_service(
            backend.as_ref(),
            &authentication,
            &vm_uuid,
            &base_spec.guest_agent.service_name,
            &one_shot_agent,
            &expected_agent_hash,
        )?;
        let inventory = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "driver.inventory",
            Value::Null,
            Duration::from_secs(300),
        )?;
        let selected_driver = inventory_driver(&inventory.data, service_name)?;
        let inf_name = inventory_driver_inf(&selected_driver)?;
        let request_id = format!("driver-{}", uuid::Uuid::new_v4().simple());
        let guest_directory = format!(r"C:\ProgramData\WinBranch\artifacts\{request_id}");
        let response = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "driver.collect_active_binary",
            json!({"service_name": service_name, "destination": guest_directory}),
            Duration::from_secs(300),
        )?;
        let guest_package_directory =
            format!(r"C:\ProgramData\WinBranch\artifacts\{request_id}\package");
        let exported = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "driver.export",
            json!({"inf_name": inf_name, "destination": guest_package_directory}),
            Duration::from_secs(600),
        )?;
        let guest_file = response
            .data
            .get("destination")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("driver collection response omitted destination"))?;
        let expected_sha256 = response
            .data
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("driver collection response omitted sha256"))?;
        let file_name = Path::new(guest_file)
            .file_name()
            .and_then(|value| value.to_str())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow!("driver collection returned an invalid file name"))?;
        let artifact_scope = self.artifact_write_scope(project, &branch_id)?;
        let artifact_root = &artifact_scope.root;
        let driver_root = artifact_root.join("drivers").join(service_name);
        fs::create_dir_all(&driver_root)?;
        let artifact_path = driver_root.join(file_name);
        let (sha256, size_bytes) = copy_verified_guest_artifact_atomic(
            backend.as_ref(),
            &authentication,
            guest_file,
            &artifact_path,
            expected_sha256,
            &request_id,
            Duration::from_secs(300),
        )?;
        let package_root = driver_root.join("package");
        let exported_files = json_values(exported.data.get("files").unwrap_or(&Value::Null));
        if exported_files.is_empty() {
            bail!("pnputil exported no files for {inf_name}");
        }
        let mut package_files = Vec::with_capacity(exported_files.len());
        for file in &exported_files {
            let relative = file
                .get("relative_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("driver export file omitted relative_path"))?;
            let safe_relative = safe_artifact_relative_path(relative)?;
            let guest_path = file
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("driver export file omitted path"))?;
            let expected = file
                .get("sha256")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("driver export file omitted sha256"))?;
            let host_path = package_root.join(&safe_relative);
            let (actual, package_size_bytes) = copy_verified_guest_artifact_atomic(
                backend.as_ref(),
                &authentication,
                guest_path,
                &host_path,
                expected,
                &request_id,
                Duration::from_secs(300),
            )?;
            let manifest_relative = format!(
                "drivers/{service_name}/package/{}",
                path_to_forward_slashes(&safe_relative)
            );
            self.record_scoped_artifact(
                project,
                &branch_id,
                &branch,
                &artifact_scope,
                &manifest_relative,
                &actual,
                package_size_bytes,
            )?;
            package_files.push(host_path);
        }
        drop(password);
        let metadata_path = driver_root.join("metadata.json");
        write_json_artifact_atomic(
            &metadata_path,
            &json!({
                "generated_at": Utc::now(),
                "source_branch_uuid": vm_uuid,
                "recipe_hash": branch.recipe_hash,
                "kb_state": branch.kb_state,
                "service": service_name,
                "inf_name": inf_name,
                "active_binary": {
                    "file_name": file_name,
                    "size_bytes": size_bytes,
                    "sha256": sha256,
                },
                "inventory": selected_driver,
                "active_guest": response.data,
                "driver_store_export": exported.data,
            }),
            &request_id,
        )?;
        let relative_binary = format!("drivers/{service_name}/{file_name}");
        self.record_scoped_artifact(
            project,
            &branch_id,
            &branch,
            &artifact_scope,
            &relative_binary,
            &sha256,
            size_bytes,
        )?;
        let metadata_sha256 = sha256_file(&metadata_path)?;
        let relative_metadata = format!("drivers/{service_name}/metadata.json");
        self.record_scoped_artifact(
            project,
            &branch_id,
            &branch,
            &artifact_scope,
            &relative_metadata,
            &metadata_sha256,
            fs::metadata(&metadata_path)?.len(),
        )?;
        let manifest_path =
            self.write_artifact_manifest(project, &branch_id, &branch, &artifact_scope)?;
        Ok(DriverCollectReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            service_name: service_name.to_owned(),
            guest_metadata: response.data,
            artifact_path,
            sha256,
            size_bytes,
            inf_name,
            package_files,
            metadata_path,
            manifest_path,
        })
    }

    pub fn collect(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<ArtifactCollectReport> {
        self.operation_checkpoint("artifact_collect_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
        let backend = (self.backend_factory)()?;
        self.ensure_branch_running(
            backend.as_ref(),
            &vm_uuid,
            base_spec.timeouts.guest_control_seconds,
            project,
            &branch_id,
            base_spec.resources.max_running_branches,
        )?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let (one_shot_agent, expected_agent_hash) = self.stage_current_agent(
            backend.as_ref(),
            &authentication,
            &base_spec,
            base.spec_source_path.as_deref(),
            Duration::from_secs(300),
        )?;
        self.ensure_current_agent_service(
            backend.as_ref(),
            &authentication,
            &vm_uuid,
            &base_spec.guest_agent.service_name,
            &one_shot_agent,
            &expected_agent_hash,
        )?;
        let request_id = format!("collect-{}", uuid::Uuid::new_v4().simple());
        let guest_directory = format!(r"C:\ProgramData\WinBranch\artifacts\{request_id}");
        let staged = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "artifact.stage",
            json!({"profile": "system", "destination": guest_directory}),
            Duration::from_secs(900),
        )?;
        let inventory = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "driver.inventory",
            Value::Null,
            Duration::from_secs(300),
        )?;
        let staged_files = json_values(staged.data.get("files").unwrap_or(&Value::Null));
        if staged_files.is_empty() {
            bail!("system artifact staging returned no files");
        }
        let artifact_scope = self.artifact_write_scope(project, &branch_id)?;
        let artifact_root = &artifact_scope.root;
        let mut files = Vec::with_capacity(staged_files.len() + 1);
        for file in &staged_files {
            let relative = file
                .get("relative_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("staged artifact omitted relative_path"))?;
            let safe_relative = safe_artifact_relative_path(relative)?;
            let manifest_relative = path_to_forward_slashes(&safe_relative);
            if !is_allowed_system_artifact(&manifest_relative) {
                bail!("agent returned an unexpected system artifact path: {relative:?}");
            }
            let guest_path = file
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("staged artifact omitted path"))?;
            let expected = file
                .get("sha256")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("staged artifact omitted sha256"))?;
            let host_path = artifact_root.join(&safe_relative);
            let (actual, size_bytes) = copy_verified_guest_artifact_atomic(
                backend.as_ref(),
                &authentication,
                guest_path,
                &host_path,
                expected,
                &request_id,
                Duration::from_secs(300),
            )?;
            self.record_scoped_artifact(
                project,
                &branch_id,
                &branch,
                &artifact_scope,
                &manifest_relative,
                &actual,
                size_bytes,
            )?;
            files.push(host_path);
        }
        drop(password);
        let inventory_path = artifact_root.join("drivers").join("inventory.json");
        write_json_artifact_atomic(
            &inventory_path,
            &json!({
                "generated_at": Utc::now(),
                "source_branch_uuid": vm_uuid,
                "recipe_hash": branch.recipe_hash,
                "kb_state": branch.kb_state,
                "drivers": inventory.data,
            }),
            &request_id,
        )?;
        let inventory_sha256 = sha256_file(&inventory_path)?;
        self.record_scoped_artifact(
            project,
            &branch_id,
            &branch,
            &artifact_scope,
            "drivers/inventory.json",
            &inventory_sha256,
            fs::metadata(&inventory_path)?.len(),
        )?;
        files.push(inventory_path);
        let manifest_path =
            self.write_artifact_manifest(project, &branch_id, &branch, &artifact_scope)?;
        Ok(ArtifactCollectReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            collected_files: files.len(),
            files,
            manifest_path,
        })
    }

    pub fn debug_status(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<DebugControlReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let memory_policy = self.memory_policy_for_branch(project, &branch)?;
        let backend = (self.backend_factory)()?;
        let serial_port = backend.serial_port_state(&vm_uuid)?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        let bcd_state = if machine_state.running {
            let base = self
                .store
                .native_base(project, &branch.base_id)?
                .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
            let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
            self.ensure_branch_running(
                backend.as_ref(),
                &vm_uuid,
                base_spec.timeouts.guest_control_seconds,
                project,
                &branch_id,
                base_spec.resources.max_running_branches,
            )?;
            let credential = self.ensure_credential(
                &base_spec.windows.credential_id,
                &base_spec.windows.username,
            )?;
            let password = self.credential_password(&base_spec.windows.credential_id)?;
            let authentication = GuestAuthentication {
                machine_id: &vm_uuid,
                user: credential
                    .username
                    .as_deref()
                    .unwrap_or(&base_spec.windows.username),
                password: &password,
            };
            let status = self.agent_service_call(
                backend.as_ref(),
                &authentication,
                "debug.status",
                Value::Null,
                Duration::from_secs(120),
            )?;
            drop(password);
            Some(status.stdout)
        } else {
            None
        };
        Ok(DebugControlReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            requested_enabled: None,
            stored_guest_enabled: branch.guest_debug_enabled,
            serial_port,
            bcd_state,
            machine_state,
            host_debugger_management: "EXTERNAL_USER_MANAGED",
            memory_policy,
        })
    }

    pub fn debug_prepare(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<DebugPrepareReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let materialization = self
            .store
            .active_branch_instance(project, &branch_id)?
            .map(|instance| {
                self.store
                    .current_materialization(&instance.branch_instance_id)
            })
            .transpose()?
            .flatten();
        let materialization_state = materialization
            .as_ref()
            .map(|record| record.verification_state.to_string());
        let mut next_actions = Vec::new();
        if materialization_state.as_deref() != Some("VERIFIED") {
            next_actions.push(format!(
                "winbranch snapshot verify --branch {branch_id} --start-and-return --project {project}"
            ));
        } else if !branch.guest_debug_enabled {
            next_actions.push(format!(
                "winbranch debug guest enable --branch {branch_id} --project {project}"
            ));
        } else {
            next_actions.push(format!(
                "winbranch debug connection --branch {branch_id} --project {project}"
            ));
        }
        Ok(DebugPrepareReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            lifecycle: branch.state.to_string(),
            materialization_id: materialization
                .as_ref()
                .map(|record| record.materialization_id.clone()),
            materialization_state,
            guest_debug_enabled: branch.guest_debug_enabled,
            host_debugger_management: "EXTERNAL_USER_MANAGED",
            named_pipe: branch.debug_pipe,
            privilege_handoff: json!({
                "guest":"normal non-Administrator PowerShell; owns VirtualBox and Guest Control",
                "connection":"print-only; never reveals credentials by default and never starts a debugger",
                "external_host_debugger":"user launches and controls KD/WinDbg in the host context required by that debugger",
            }),
            next_actions,
        })
    }

    pub fn debug_connection(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        show_credential: bool,
    ) -> Result<DebugConnectionReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
        let ready_to_connect = branch.guest_debug_enabled && branch.debug_pipe.is_some();
        let pipe = branch
            .debug_pipe
            .clone()
            .unwrap_or_else(|| debug_pipe_name(&branch_id));
        let transport = format!("com:pipe,port={pipe},baud=115200,resets=0,reconnect");
        let manual_host_command = format!("windbg.exe -k \"{transport}\"");
        let manual_kd_command = format!("kd.exe -k \"{transport}\"");
        let next_actions = if ready_to_connect {
            vec![
                "launch one printed command yourself in the required host context".to_owned(),
                "verify the connection and target break-in inside KD or WinDbg".to_owned(),
            ]
        } else {
            vec![
                format!("winbranch debug guest enable --branch {branch_id} --project {project}"),
                format!("winbranch debug connection --branch {branch_id} --project {project}"),
            ]
        };
        let guest_password = if show_credential {
            Some(self.credential_password(&base_spec.windows.credential_id)?)
        } else {
            None
        };
        Ok(DebugConnectionReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            transport: "virtualbox_uart_named_pipe",
            named_pipe: pipe,
            guest_debug_enabled: branch.guest_debug_enabled,
            ready_to_connect,
            readiness_basis: "STORED_GUEST_AND_UART_CONFIGURATION_ONLY",
            serial_debug_port: 1,
            serial_io_address: "0x3F8".to_owned(),
            baud_rate: 115_200,
            tcp_port: None,
            debugger_authentication: "none (local named-pipe ACL applies)",
            guest_control_transport: "VirtualBox Guest Control (no guest TCP port)",
            guest_username: base_spec.windows.username,
            credential_id: base_spec.windows.credential_id,
            guest_password,
            manual_host_command,
            manual_kd_command,
            host_elevation_required: true,
            host_debugger_management: "EXTERNAL_USER_MANAGED",
            connection_verification: "USER_VERIFIES_IN_KD_OR_WINDBG",
            next_actions,
            warning: if !ready_to_connect {
                "Guest debugging is not configured. The printed commands are an exact preview but must not be run until `debug guest enable` succeeds. WinBranch never launches, inspects, or stops the host debugger."
            } else if show_credential {
                "The VM administrator password is intentionally revealed. Do not redirect this output to logs or CI artifacts. WinBranch never launches, inspects, or stops the host debugger."
            } else {
                "No TCP debugger port or debugger password exists for serial named-pipe mode. WinBranch prints connection commands but never launches, inspects, or stops the host debugger."
            },
        })
    }

    pub fn debug_set_enabled(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        enabled: bool,
    ) -> Result<DebugControlReport> {
        self.operation_checkpoint("debug_guest_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
        let backend = (self.backend_factory)()?;
        self.ensure_branch_running(
            backend.as_ref(),
            &vm_uuid,
            base_spec.timeouts.guest_control_seconds,
            project,
            &branch_id,
            base_spec.resources.max_running_branches,
        )?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let operation = if enabled {
            "debug.enable"
        } else {
            "debug.disable"
        };
        let _configuration = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            operation,
            Value::Null,
            Duration::from_secs(180),
        )?;
        let before_reboot = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "debug.status",
            Value::Null,
            Duration::from_secs(120),
        )?;
        let _shutdown = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "shutdown",
            Value::Null,
            Duration::from_secs(120),
        )?;
        let powered_off = wait_for_powered_off(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        if powered_off.saved {
            bail!("debug configuration shutdown reached Saved instead of PoweredOff");
        }
        let pipe_name = debug_pipe_name(&branch_id);
        let serial_deadline = Instant::now()
            .checked_add(Duration::from_secs(60))
            .ok_or_else(|| anyhow!("serial configuration retry deadline overflow"))?;
        let serial_port = loop {
            let state = backend.machine_state(&vm_uuid)?;
            if !state.powered_off || state.saved {
                bail!("serial configuration retry requires cold PoweredOff state");
            }
            match backend.configure_serial_pipe(
                &vm_uuid,
                enabled,
                if enabled { &pipe_name } else { "" },
            ) {
                Ok(serial) => break serial,
                Err(error) if Instant::now() < serial_deadline => {
                    let _last_lock_error = error;
                    thread::sleep(Duration::from_secs(2));
                }
                Err(error) => return Err(error).context("serial write-session retry timed out"),
            }
        };
        if serial_port.enabled != enabled
            || (enabled
                && (serial_port.io_address != 0x3F8
                    || serial_port.irq != 4
                    || serial_port.host_mode != 1
                    || !serial_port.server
                    || serial_port.path != pipe_name))
        {
            bail!("DRIFTED: VirtualBox serial port does not match the requested debug policy");
        }
        self.enforce_host_memory_policy(
            u64::from(base_spec.vm.memory_mb),
            base_spec.resources.min_host_free_after_start_mb,
        )?;
        backend.start_machine(&vm_uuid)?;
        self.ensure_branch_running(
            backend.as_ref(),
            &vm_uuid,
            base_spec.timeouts.guest_control_seconds,
            project,
            &branch_id,
            base_spec.resources.max_running_branches,
        )?;
        let after_reboot = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "debug.status",
            Value::Null,
            Duration::from_secs(180),
        )?;
        drop(password);
        let expected_word = if enabled { "Yes" } else { "No" };
        if !after_reboot.stdout.lines().any(|line| {
            let line = line.trim();
            line.starts_with("debug") && line.ends_with(expected_word)
        }) {
            bail!(
                "guest BCD state does not contain the expected debug value {expected_word:?}; before={:?}, after={:?}",
                before_reboot.stdout,
                after_reboot.stdout
            );
        }
        self.store.set_native_branch_debug_state(
            project,
            &branch_id,
            enabled,
            enabled.then_some(pipe_name.as_str()),
        )?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        Ok(DebugControlReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            requested_enabled: Some(enabled),
            stored_guest_enabled: enabled,
            serial_port,
            bcd_state: Some(after_reboot.stdout),
            machine_state,
            host_debugger_management: "EXTERNAL_USER_MANAGED",
            memory_policy: self.resolved_host_memory_policy(
                u64::from(base_spec.vm.memory_mb),
                base_spec.resources.min_host_free_after_start_mb,
            ),
        })
    }

    pub fn create_base(&self, source: &Path) -> Result<BaseProvisionReport> {
        self.operation_checkpoint("base_create_preflight")?;
        let loaded = self.load_base_spec(source)?;
        let spec = &loaded.spec;
        let iso = self.resolve_iso(&loaded)?;
        validate_iso_selection(spec, &iso)?;
        let spec_json = serde_json::to_value(spec)?;
        self.store
            .save_project(&spec.project, &loaded.hash, &spec_json)?;
        let ownership_marker = format!(
            "winbranch/{}/{}/{}",
            spec.project, spec.base_id, loaded.hash
        );
        let existing = self.store.ensure_native_base(NewNativeBase {
            project_id: &spec.project,
            base_id: &spec.base_id,
            spec_hash: &loaded.hash,
            spec: &spec_json,
            spec_source_path: &loaded.source_path.to_string_lossy(),
            vm_name: &spec.vm.name,
            snapshot_name: &spec.snapshot_name,
            iso_id: &iso.iso_id,
            iso_sha256: &iso.sha256,
            ownership_marker: &ownership_marker,
        })?;
        if existing.spec_hash != loaded.hash || existing.iso_sha256 != iso.sha256 {
            self.store.update_native_base_state(
                &spec.project,
                &spec.base_id,
                BaseState::Drifted,
                existing.last_verified_step.as_deref(),
                Some("base spec or ISO hash differs from the registered immutable resource"),
                false,
            )?;
            bail!(
                "DRIFTED: registered base spec or ISO hash changed; implicit recreation is forbidden"
            );
        }

        let credential =
            self.ensure_credential(&spec.windows.credential_id, &spec.windows.username)?;
        let password = self.credential_password(&spec.windows.credential_id)?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::IsoVerified,
            Some("iso_metadata_sqlite_verified"),
            None,
            false,
        )?;

        let backend = (self.backend_factory)()?;
        let machine = match existing.vm_uuid.as_deref() {
            Some(vm_uuid) => {
                let listed = backend.list_machines()?;
                let current = listed
                    .iter()
                    .find(|machine| machine.id == vm_uuid)
                    .ok_or_else(|| {
                        anyhow!("DRIFTED: stored base VM UUID {vm_uuid} is not registered")
                    })?;
                if current.name != spec.vm.name {
                    bail!("DRIFTED: stored base VM name differs from VirtualBox");
                }
                BaseMachineResources {
                    machine: current.clone(),
                    settings_file: self
                        .workspace
                        .join("state")
                        .join("vms")
                        .join(&spec.project)
                        .join(&spec.base_id)
                        .join(format!("{}.vbox", spec.base_id))
                        .to_string_lossy()
                        .into_owned(),
                    medium_id: existing.medium_uuid.clone().unwrap_or_default(),
                    medium_path: existing.medium_path.clone().unwrap_or_default(),
                    mac_address: String::new(),
                    disk_create: ProgressReport {
                        completed: true,
                        canceled: false,
                        result_code: 0,
                        error_info: Some("reused existing registered medium".to_owned()),
                    },
                }
            }
            None => {
                self.operation_checkpoint("base_vm_create_start")?;
                self.store.update_native_base_state(
                    &spec.project,
                    &spec.base_id,
                    BaseState::CreatingVm,
                    Some("creating_registered_vm"),
                    None,
                    true,
                )?;
                let vm_dir = self
                    .workspace
                    .join("state")
                    .join("vms")
                    .join(&spec.project)
                    .join(&spec.base_id);
                fs::create_dir_all(&vm_dir)?;
                let settings_file = vm_dir.join(format!("{}.vbox", spec.base_id));
                let disk_path = vm_dir.join(format!("{}.vdi", spec.base_id));
                let disk_size_bytes = i64::try_from(spec.vm.disk_gb)
                    .ok()
                    .and_then(|size| size.checked_mul(1024 * 1024 * 1024))
                    .ok_or_else(|| anyhow!("disk size overflows i64"))?;
                let created = backend.create_base_machine(&BaseMachineSpec {
                    name: spec.vm.name.clone(),
                    settings_file: settings_file.to_string_lossy().into_owned(),
                    group: spec.vm.group.clone(),
                    os_type_id: iso
                        .os_type_id
                        .clone()
                        .ok_or_else(|| anyhow!("ISO OS type is missing"))?,
                    cpu_count: spec.vm.cpu,
                    memory_mb: spec.vm.memory_mb,
                    disk_path: disk_path.to_string_lossy().into_owned(),
                    disk_size_bytes,
                    ownership_key: "WinBranch/Ownership".to_owned(),
                    ownership_value: ownership_marker.clone(),
                })?;
                self.store.set_native_base_resources(
                    &spec.project,
                    &spec.base_id,
                    &created.machine.id,
                    &created.medium_id,
                    &created.medium_path,
                    None,
                    false,
                )?;
                self.operation_checkpoint("base_vm_created")?;
                created
            }
        };

        let current_record = self
            .store
            .native_base(&spec.project, &spec.base_id)?
            .ok_or_else(|| anyhow!("base state disappeared"))?;
        let image_index = selected_image_index(spec, &iso)?;
        let detection = if matches!(
            current_record.state,
            BaseState::Planned | BaseState::IsoVerified | BaseState::CreatingVm
        ) {
            self.operation_checkpoint("base_unattended_config_start")?;
            let additions_iso =
                PathBuf::from(r"C:\Program Files\Oracle\VirtualBox\VBoxGuestAdditions.iso");
            if !additions_iso.is_file() {
                bail!(
                    "VirtualBox Guest Additions ISO is missing: {}",
                    additions_iso.display()
                );
            }
            let hostname = spec
                .windows
                .hostname
                .clone()
                .unwrap_or_else(|| spec.base_id.chars().take(15).collect());
            let unattended_hostname = if hostname.contains('.') {
                hostname
            } else {
                format!("{hostname}.winbranch.invalid")
            };
            let language = spec
                .windows
                .language
                .as_deref()
                .or(iso.languages.as_deref())
                .unwrap_or("en-US");
            let unattended_locale = normalize_unattended_locale(
                spec.windows
                    .locale
                    .as_deref()
                    .or(iso.languages.as_deref())
                    .unwrap_or("en-US"),
            )?;
            let keyboard_layout = normalize_keyboard_layout(
                spec.windows.keyboard_layout.as_deref().unwrap_or("en-US"),
            )?;
            let post_install_command = unattended_agent_bootstrap_command();
            let detected = backend.configure_unattended(UnattendedInstallRequest {
                machine_id: &machine.machine.id,
                iso_path: &iso.canonical_path,
                additions_iso_path: &additions_iso.to_string_lossy(),
                user: &spec.windows.username,
                password: &password,
                full_user_name: "WinBranch Administrator",
                hostname: &unattended_hostname,
                locale: &unattended_locale,
                language,
                country: spec.windows.country.as_deref().unwrap_or("US"),
                keyboard_layout: &keyboard_layout,
                time_zone: spec
                    .windows
                    .time_zone
                    .as_deref()
                    .unwrap_or("Korea Standard Time"),
                post_install_command: &post_install_command,
                image_index,
                expected_os_type_id: iso
                    .os_type_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("ISO OS type is missing"))?,
            })?;
            self.store.update_native_base_state(
                &spec.project,
                &spec.base_id,
                BaseState::Installing,
                Some("unattended_media_configured"),
                None,
                true,
            )?;
            self.operation_checkpoint("base_install_start")?;
            self.enforce_host_memory_policy(
                u64::from(spec.vm.memory_mb),
                spec.resources.min_host_free_after_start_mb,
            )?;
            backend.start_machine(&machine.machine.id)?;
            serde_json::to_value(detected)?
        } else {
            json!({"reused": true, "last_verified_step": current_record.last_verified_step})
        };
        drop(password);
        let machine_state = backend.machine_state(&machine.machine.id)?;
        Ok(BaseProvisionReport {
            project: spec.project.clone(),
            base_id: spec.base_id.clone(),
            state: BaseState::Installing,
            iso,
            machine,
            machine_state,
            credential,
            unattended_detection: detection,
            memory_policy: self.resolved_host_memory_policy(
                u64::from(spec.vm.memory_mb),
                spec.resources.min_host_free_after_start_mb,
            ),
        })
    }

    /// Product-level base creation: configure/start unattended installation,
    /// then wait, verify, shut down, and seal the cold snapshot in one command.
    pub fn create_and_seal_base(&self, source: &Path) -> Result<BaseCreateReport> {
        self.operation_checkpoint("base_create_and_seal_started")?;
        let provision = self.create_base(source)?;
        self.operation_checkpoint("base_install_started")?;
        let sealed = self.resume_base(source)?;
        Ok(BaseCreateReport { provision, sealed })
    }

    pub fn resume_base(&self, source: &Path) -> Result<BaseResumeReport> {
        self.operation_checkpoint("base_resume_preflight")?;
        let loaded = self.load_base_spec(source)?;
        self.store.set_native_base_spec_source_path(
            &loaded.spec.project,
            &loaded.spec.base_id,
            &loaded.source_path.to_string_lossy(),
        )?;
        let result = self.resume_base_inner(&loaded);
        if let Err(error) = &result {
            let _ = self.store.update_native_base_state(
                &loaded.spec.project,
                &loaded.spec.base_id,
                BaseState::Failed,
                Some("base_resume_failed"),
                Some(&format!("{error:#}")),
                true,
            );
        }
        result
    }

    pub fn resume_base_by_id(
        &self,
        project: &str,
        base_id: &str,
        source_override: Option<&Path>,
    ) -> Result<BaseResumeReport> {
        self.operation_checkpoint("base_resume_lookup")?;
        validate_identifier("project", project)?;
        validate_identifier("base", base_id)?;
        let record = self
            .store
            .native_base(project, base_id)?
            .ok_or_else(|| anyhow!("base {project}/{base_id} does not exist"))?;
        let source = match source_override {
            Some(source) => {
                let loaded = self.load_base_spec(source)?;
                if loaded.spec.project != project || loaded.spec.base_id != base_id {
                    bail!(
                        "base resume source identifies {}/{}, expected {project}/{base_id}",
                        loaded.spec.project,
                        loaded.spec.base_id
                    );
                }
                loaded.source_path
            }
            None => match record.spec_source_path.as_deref() {
                Some(source) if Path::new(source).is_file() => PathBuf::from(source),
                _ => self.find_matching_base_spec(project, base_id, &record.spec_hash)?,
            },
        };
        self.resume_base(&source)
    }

    fn resume_base_inner(&self, loaded: &LoadedBaseSpec) -> Result<BaseResumeReport> {
        let spec = &loaded.spec;
        let record = self
            .store
            .native_base(&spec.project, &spec.base_id)?
            .ok_or_else(|| {
                anyhow!(
                    "base {} does not exist; run base create first",
                    spec.base_id
                )
            })?;
        if record.spec_hash != loaded.hash {
            bail!("DRIFTED: base spec hash differs from the immutable registered spec");
        }
        let iso = self.resolve_iso(loaded)?;
        if iso.sha256 != record.iso_sha256 {
            bail!("DRIFTED: ISO hash differs from the registered base resource");
        }
        let vm_uuid = record
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("base VM UUID has not been recorded"))?;
        let medium_uuid = record
            .medium_uuid
            .clone()
            .ok_or_else(|| anyhow!("base medium UUID has not been recorded"))?;
        let backend = (self.backend_factory)()?;
        let initial_state = backend.machine_state(&vm_uuid)?;
        // The branch guest is the kernel-debug target, not the debugger host.
        // Classic windbg.exe/kd.exe are external user-managed host tools; no
        // debugger package is installed in the base guest.
        if record.sealed || record.state == BaseState::Sealed {
            if !initial_state.powered_off || initial_state.saved {
                bail!("BASE_DIRTY: sealed base is not in cold PoweredOff state");
            }
            return Ok(BaseResumeReport {
                project: spec.project.clone(),
                base_id: spec.base_id.clone(),
                state: BaseState::Sealed,
                vm_uuid,
                medium_uuid,
                snapshot_uuid: record.snapshot_uuid,
                machine_state: initial_state,
                guest_additions: None,
                agent_binary_sha256: None,
                agent_health: json!({"reused": true, "agent_version": record.agent_version}),
                os_identity: record.os_identity.unwrap_or(Value::Null),
                finalization: None,
                snapshot: None,
                memory_policy: self.resolved_host_memory_policy(
                    u64::from(spec.vm.memory_mb),
                    spec.resources.min_host_free_after_start_mb,
                ),
            });
        }

        // A prior run may have completed all guest-side verification and the
        // normal shutdown, then failed while creating the cold snapshot.  Do
        // not boot that verified base again merely to repeat guest work.  The
        // persisted identity/additions/agent tuple is the sealing checkpoint;
        // finalization and snapshot creation below remain independently
        // idempotent and re-verify the live PoweredOff machine.
        let guest_checkpoint_complete = record.os_identity.is_some()
            && record
                .guest_additions_version
                .as_deref()
                .is_some_and(|version| !version.is_empty())
            && record
                .agent_version
                .as_deref()
                .is_some_and(|version| !version.is_empty());
        if initial_state.powered_off
            && !initial_state.saved
            && record.snapshot_uuid.is_none()
            && guest_checkpoint_complete
        {
            let agent_binary_sha256 = resolve_agent_binary(loaded)
                .and_then(|path| {
                    sha256_file(&path)
                        .with_context(|| format!("failed to hash guest agent {}", path.display()))
                })
                .ok();
            let finalization = finalize_base_machine_after_shutdown(
                backend.as_ref(),
                &vm_uuid,
                Duration::from_secs(30),
            )?;
            self.store.update_native_base_state(
                &spec.project,
                &spec.base_id,
                BaseState::Snapshotting,
                Some("powered_off_guest_checkpoint_reverified"),
                None,
                true,
            )?;
            self.operation_checkpoint("base_snapshot_start")?;
            let snapshot = backend.take_offline_snapshot(&vm_uuid, &spec.snapshot_name)?;
            self.store.set_native_base_resources(
                &spec.project,
                &spec.base_id,
                &vm_uuid,
                &medium_uuid,
                record
                    .medium_path
                    .as_deref()
                    .ok_or_else(|| anyhow!("base medium path has not been recorded"))?,
                Some(&snapshot.snapshot_id),
                true,
            )?;
            self.store.update_native_base_state(
                &spec.project,
                &spec.base_id,
                BaseState::Sealed,
                Some("cold_snapshot_verified"),
                None,
                false,
            )?;
            self.operation_checkpoint("base_sealed")?;
            let machine_state = backend.machine_state(&vm_uuid)?;
            return Ok(BaseResumeReport {
                project: spec.project.clone(),
                base_id: spec.base_id.clone(),
                state: BaseState::Sealed,
                vm_uuid,
                medium_uuid,
                snapshot_uuid: Some(snapshot.snapshot_id.clone()),
                machine_state,
                guest_additions: None,
                agent_binary_sha256,
                agent_health: json!({
                    "reused": true,
                    "agent_version": record.agent_version,
                    "checkpoint": "powered_off_guest_verified"
                }),
                os_identity: record.os_identity.unwrap_or(Value::Null),
                finalization: Some(finalization),
                snapshot: Some(snapshot),
                memory_policy: self.resolved_host_memory_policy(
                    u64::from(spec.vm.memory_mb),
                    spec.resources.min_host_free_after_start_mb,
                ),
            });
        }

        let current_state = backend.machine_state(&vm_uuid)?;
        if current_state.powered_off {
            self.enforce_host_memory_policy(
                u64::from(spec.vm.memory_mb),
                spec.resources.min_host_free_after_start_mb,
            )?;
            backend.start_machine(&vm_uuid)?;
        }

        let mut additions = wait_for_guest_additions(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(spec.timeouts.guest_control_seconds),
        )?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::GuestControlReady,
            Some("guest_additions_system_ready"),
            None,
            true,
        )?;
        self.operation_checkpoint("base_guest_control_ready")?;

        let credential =
            self.ensure_credential(&spec.windows.credential_id, &spec.windows.username)?;
        let password = self.credential_password(&spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&spec.windows.username),
            password: &password,
        };
        // Guest Additions can report Userland (run level 3) while Windows is
        // still finishing OOBE/service registration.  In that interval
        // IGuestSession::WaitFor(Start) legitimately returns
        // VBOX_E_NOT_SUPPORTED / "guest execution service is not ready yet".
        // The probe itself already retries every two seconds, so honour the
        // recipe's full readiness budget instead of truncating it to five
        // minutes and turning a slow first boot into a permanent failure.
        let probe_timeout = spec.timeouts.guest_control_seconds;
        let initial_probe_timeout = probe_timeout.min(120);
        if let Err(initial_probe_error) = wait_for_guest_control_probe(
            backend.as_ref(),
            &authentication,
            Duration::from_secs(initial_probe_timeout),
        ) {
            self.store.update_native_base_state(
                &spec.project,
                &spec.base_id,
                BaseState::Preparing,
                Some("guest_additions_activation_reboot_requested"),
                Some(&format!("{initial_probe_error:#}")),
                true,
            )?;
            let shutdown_requested = backend
                .request_guest_shutdown(&vm_uuid)
                .is_ok_and(|report| report.power_off_requested);
            if !shutdown_requested {
                let acpi = backend.request_acpi_shutdown(&vm_uuid)?;
                if !acpi.guest_entered_acpi_mode || !acpi.handled {
                    return Err(initial_probe_error).context(
                        "Guest Control was unavailable after Guest Additions installation, and the normal ACPI reboot fallback was not handled; force reset is forbidden",
                    );
                }
            }
            wait_for_powered_off(backend.as_ref(), &vm_uuid, Duration::from_secs(300))?;
            self.enforce_host_memory_policy(
                u64::from(spec.vm.memory_mb),
                spec.resources.min_host_free_after_start_mb,
            )?;
            backend.start_machine(&vm_uuid)?;
            additions = wait_for_guest_additions(
                backend.as_ref(),
                &vm_uuid,
                Duration::from_secs(probe_timeout),
            )?;
            wait_for_guest_control_probe(
                backend.as_ref(),
                &authentication,
                Duration::from_secs(probe_timeout),
            )
            .with_context(|| {
                format!(
                    "Guest Control remained unavailable after the normal Guest Additions activation reboot; initial probe: {initial_probe_error:#}"
                )
            })?;
            self.store.update_native_base_state(
                &spec.project,
                &spec.base_id,
                BaseState::GuestControlReady,
                Some("guest_additions_activation_reboot_completed"),
                None,
                true,
            )?;
        }
        let agent_binary = resolve_agent_binary(loaded)?;
        let agent_binary_sha256 = sha256_file(&agent_binary)
            .with_context(|| format!("failed to hash guest agent {}", agent_binary.display()))?;

        const GUEST_ROOT: &str = r"C:\ProgramData\WinBranch";
        const GUEST_BIN: &str = r"C:\ProgramData\WinBranch\bin\winbranch-agent.exe";
        for guest_directory in [
            GUEST_ROOT,
            r"C:\ProgramData\WinBranch\bin",
            r"C:\ProgramData\WinBranch\bootstrap",
            r"C:\ProgramData\WinBranch\inbox",
            r"C:\ProgramData\WinBranch\outbox",
        ] {
            run_guest_process_checked(
                backend.as_ref(),
                &authentication,
                r"C:\Windows\System32\cmd.exe",
                &[
                    "/d",
                    "/c",
                    "if",
                    "not",
                    "exist",
                    guest_directory,
                    "mkdir",
                    guest_directory,
                ],
                Duration::from_secs(30),
                &[0],
            )?;
        }
        let agent_health = match self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "health",
            Value::Null,
            Duration::from_secs(10),
        ) {
            Ok(response) => {
                let hash_response = self.agent_service_call(
                    backend.as_ref(),
                    &authentication,
                    "artifact.hash",
                    json!({"path": GUEST_BIN}),
                    Duration::from_secs(30),
                )?;
                let guest_hash = hash_response
                    .data
                    .get("sha256")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("guest agent hash response omitted sha256"))?;
                if !guest_hash.eq_ignore_ascii_case(&agent_binary_sha256) {
                    let (one_shot_agent, staged_hash) = self.stage_current_agent(
                        backend.as_ref(),
                        &authentication,
                        spec,
                        Some(loaded.source_path.to_string_lossy().as_ref()),
                        Duration::from_secs(spec.timeouts.guest_control_seconds.min(300)),
                    )?;
                    if !staged_hash.eq_ignore_ascii_case(&agent_binary_sha256) {
                        bail!("staged agent hash differs from the resolved base agent binary");
                    }
                    self.ensure_current_agent_service(
                        backend.as_ref(),
                        &authentication,
                        &vm_uuid,
                        &spec.guest_agent.service_name,
                        &one_shot_agent,
                        &staged_hash,
                    )?
                } else {
                    response
                }
            }
            Err(initial_health_error) => {
                copy_to_guest(
                    backend.as_ref(),
                    &authentication,
                    &host_path_for_vbox(&agent_binary),
                    GUEST_BIN,
                    Duration::from_secs(300),
                )?;
                let hash_response = self.agent_call_once(
                    backend.as_ref(),
                    &authentication,
                    GUEST_BIN,
                    "artifact.hash",
                    json!({"path": GUEST_BIN}),
                    Duration::from_secs(120),
                )?;
                let guest_hash = hash_response
                    .data
                    .get("sha256")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("guest agent hash response omitted sha256"))?;
                if !guest_hash.eq_ignore_ascii_case(&agent_binary_sha256) {
                    bail!(
                        "guest agent hash mismatch: host {}, guest {}",
                        agent_binary_sha256,
                        guest_hash
                    );
                }
                let service_install = install_agent_service(
                    backend.as_ref(),
                    &authentication,
                    &spec.guest_agent.service_name,
                    GUEST_BIN,
                );
                if let Err(service_error) = service_install {
                    let detail = format!("{service_error:#}");
                    if !detail.contains("exit=5") && !detail.contains("Access is denied") {
                        return Err(service_error).with_context(|| {
                            format!(
                                "agent was not already healthy ({initial_health_error:#}) and service installation failed"
                            )
                        });
                    }
                    // Windows Setup registered the fixed LocalSystem task
                    // before the first reboot. The filtered administrator is
                    // intentionally unable to create or elevate that task; it
                    // only copies the hash-verified agent into the watched
                    // path. Wait for the SYSTEM task to install the service
                    // and remove itself.
                    wait_for_agent_service_running(
                        backend.as_ref(),
                        &authentication,
                        &spec.guest_agent.service_name,
                        Duration::from_secs(240),
                    )
                    .with_context(|| {
                        format!(
                            "unattended LocalSystem bootstrap task did not install the service after the configured user received a filtered token: {service_error:#}"
                        )
                    })?;
                    self.store.update_native_base_state(
                        &spec.project,
                        &spec.base_id,
                        BaseState::GuestControlReady,
                        Some("unattended_local_system_agent_bootstrap_completed"),
                        None,
                        true,
                    )?;
                    thread::sleep(Duration::from_secs(5));
                } else {
                    thread::sleep(Duration::from_secs(2));
                }
                self.agent_service_call(
                    backend.as_ref(),
                    &authentication,
                    "health",
                    Value::Null,
                    Duration::from_secs(spec.timeouts.guest_control_seconds.min(300)),
                )?
            }
        };
        let elevated_guest_control = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "privilege.verify",
            Value::Null,
            Duration::from_secs(60),
        )?;
        validate_elevated_guest_control(&elevated_guest_control.data).with_context(|| {
            "base creation requires whoami /groups and net session to succeed from the LocalSystem guest agent"
        })?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::Preparing,
            Some("elevated_guest_control_verified"),
            None,
            true,
        )?;
        let update_policy = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "update.policy.freeze",
            Value::Null,
            Duration::from_secs(120),
        )?;
        verify_update_policy_frozen(&update_policy.data, "base")?;
        let recovery_policy = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "boot.recovery.suppress",
            Value::Null,
            Duration::from_secs(120),
        )?;
        verify_interactive_recovery_suppressed(&recovery_policy.data, "base")?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::Preparing,
            Some("interactive_boot_recovery_suppressed"),
            None,
            true,
        )?;
        let identity = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "identity",
            Value::Null,
            Duration::from_secs(180),
        )?;
        let _debug_enabled = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "debug.enable",
            Value::Null,
            Duration::from_secs(120),
        )?;
        let debug_status = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "debug.status",
            Value::Null,
            Duration::from_secs(120),
        )?;
        if !debug_status.stdout.lines().any(|line| {
            let line = line.trim();
            line.starts_with("debug") && line.ends_with("Yes")
        }) {
            bail!(
                "base guest BCD kernel debugging was not enabled: {:?}",
                debug_status.stdout
            );
        }
        let agent_version = agent_health
            .data
            .get("agent_version")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("agent health response omitted agent_version"))?;
        self.store.set_native_base_guest_metadata(
            &spec.project,
            &spec.base_id,
            &identity.data,
            &additions.version,
            agent_version,
        )?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::AgentReady,
            Some("agent_health_identity_hash_verified"),
            None,
            true,
        )?;
        self.operation_checkpoint("base_agent_ready")?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::Preparing,
            Some("base_kernel_debug_enabled_verified"),
            None,
            true,
        )?;

        let _shutdown = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "shutdown",
            Value::Null,
            Duration::from_secs(120),
        )?;
        drop(password);
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::ShuttingDown,
            Some("normal_shutdown_requested"),
            None,
            true,
        )?;
        self.operation_checkpoint("base_shutdown_start")?;
        let powered_off = wait_for_powered_off(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(spec.timeouts.guest_control_seconds),
        )?;
        if powered_off.saved {
            bail!("base reached Saved state instead of cold PoweredOff state");
        }
        let finalization = finalize_base_machine_after_shutdown(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(30),
        )?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::Snapshotting,
            Some("installation_media_detached_hdd_boot_restored"),
            None,
            true,
        )?;
        self.operation_checkpoint("base_snapshot_start")?;
        let snapshot = backend.take_offline_snapshot(&vm_uuid, &spec.snapshot_name)?;
        self.store.set_native_base_resources(
            &spec.project,
            &spec.base_id,
            &vm_uuid,
            &medium_uuid,
            record
                .medium_path
                .as_deref()
                .ok_or_else(|| anyhow!("base medium path has not been recorded"))?,
            Some(&snapshot.snapshot_id),
            true,
        )?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::Sealed,
            Some("cold_snapshot_verified"),
            None,
            false,
        )?;
        self.operation_checkpoint("base_sealed")?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        Ok(BaseResumeReport {
            project: spec.project.clone(),
            base_id: spec.base_id.clone(),
            state: BaseState::Sealed,
            vm_uuid,
            medium_uuid,
            snapshot_uuid: Some(snapshot.snapshot_id.clone()),
            machine_state,
            guest_additions: Some(additions),
            agent_binary_sha256: Some(agent_binary_sha256),
            agent_health: agent_health.data,
            os_identity: identity.data,
            finalization: Some(finalization),
            snapshot: Some(snapshot),
            memory_policy: self.resolved_host_memory_policy(
                u64::from(spec.vm.memory_mb),
                spec.resources.min_host_free_after_start_mb,
            ),
        })
    }

    fn stage_current_agent(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        base_spec: &BaseSpec,
        spec_source_path: Option<&str>,
        timeout: Duration,
    ) -> Result<(String, String)> {
        let current_agent =
            resolve_agent_binary_from_spec(&self.workspace, base_spec, spec_source_path)?;
        let current_agent_hash = sha256_file(&current_agent)?;
        let guest_agent = format!(
            r"C:\ProgramData\WinBranch\bootstrap\winbranch-agent-{}.exe",
            &current_agent_hash[..16]
        );
        let copy_result = copy_to_guest(
            backend,
            authentication,
            &host_path_for_vbox(&current_agent),
            &guest_agent,
            timeout,
        );
        if let Err(error) = &copy_result
            && !format!("{error:#}").contains("Sharing violation")
        {
            return copy_result.map(|()| (guest_agent, current_agent_hash));
        }
        let staged_hash = self.agent_call_once(
            backend,
            authentication,
            &guest_agent,
            "artifact.hash",
            json!({"path": guest_agent}),
            timeout,
        )?;
        let staged_sha256 = staged_hash
            .data
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("staged agent hash response did not contain sha256"))?;
        if !staged_sha256.eq_ignore_ascii_case(&current_agent_hash) {
            bail!(
                "content-addressed guest agent hash mismatch: expected {}, got {}",
                current_agent_hash,
                staged_sha256
            );
        }
        Ok((guest_agent, current_agent_hash))
    }

    fn ensure_branch_start_capacity(
        &self,
        backend: &dyn HypervisorBackend,
        project: &str,
        requested_branch: &str,
        max_running_branches: u32,
    ) -> Result<()> {
        if max_running_branches == 0 {
            bail!("resource policy max_running_branches must be at least 1");
        }
        let mut running = Vec::new();
        for branch in self.store.native_branches(project)? {
            if branch.branch_id == requested_branch {
                continue;
            }
            let Some(vm_uuid) = branch.vm_uuid.as_deref() else {
                continue;
            };
            if backend
                .machine_state(vm_uuid)
                .is_ok_and(|state| state.running)
            {
                running.push(format!("{} ({})", branch.branch_id, vm_uuid));
            }
        }
        if running.len() >= max_running_branches as usize {
            bail!(
                "ENVIRONMENT_BLOCKED: starting branch {requested_branch:?} would exceed max_running_branches={max_running_branches}; already running: {}",
                running.join(", ")
            );
        }
        Ok(())
    }

    fn ensure_current_agent_service(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        _machine_id: &str,
        service_name: &str,
        one_shot_agent: &str,
        expected_agent_hash: &str,
    ) -> Result<AgentResponse> {
        let service_status = self.agent_call_once(
            backend,
            authentication,
            one_shot_agent,
            "service.status",
            json!({"service_name": service_name}),
            Duration::from_secs(120),
        )?;
        let service_running = service_status
            .data
            .get("state")
            .and_then(Value::as_str)
            .is_some_and(|state| state.eq_ignore_ascii_case("Running"));
        let service_is_local_system = service_status
            .data
            .get("start_name")
            .and_then(Value::as_str)
            .is_some_and(|name| {
                name.eq_ignore_ascii_case("LocalSystem")
                    || name.eq_ignore_ascii_case(r"NT AUTHORITY\SYSTEM")
            });
        if !service_running || !service_is_local_system {
            bail!(
                "WinBranchAgent must be Running as LocalSystem: {:?}",
                service_status.data
            );
        }
        let initial_health = self
            .agent_service_call_file(
                backend,
                authentication,
                "health",
                Value::Null,
                Duration::from_secs(15),
            )
            .and_then(|response| validate_agent_binary_hash(response, expected_agent_hash));
        let health = match initial_health {
            Ok(response) => response,
            Err(initial_error) => {
                self.agent_service_call_file(
                    backend,
                    authentication,
                    "agent.upgrade",
                    json!({"staged_path": one_shot_agent, "sha256": expected_agent_hash}),
                    Duration::from_secs(30),
                )
                .with_context(|| format!("LocalSystem agent could not start its fixed, hash-verified self-upgrade ({initial_error:#})"))?;
                thread::sleep(Duration::from_secs(22));
                let repaired_status = self.agent_call_once(
                    backend,
                    authentication,
                    one_shot_agent,
                    "service.status",
                    json!({"service_name": service_name}),
                    Duration::from_secs(120),
                )?;
                let repaired_path = repaired_status
                    .data
                    .get("path_name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let repaired_running = repaired_status
                    .data
                    .get("state")
                    .and_then(Value::as_str)
                    .is_some_and(|state| state.eq_ignore_ascii_case("Running"));
                if !repaired_running
                    || !repaired_path
                        .to_ascii_lowercase()
                        .contains(&one_shot_agent.to_ascii_lowercase())
                {
                    bail!(
                        "credentialed highest-task repair did not activate the staged agent service: expected_path={one_shot_agent:?}, status={:?}",
                        repaired_status.data
                    );
                }
                match self
                    .agent_service_call_file(
                        backend,
                        authentication,
                        "health",
                        Value::Null,
                        Duration::from_secs(15),
                    )
                    .and_then(|response| validate_agent_binary_hash(response, expected_agent_hash))
                {
                    Ok(response) => response,
                    Err(repaired_error) => {
                        let diagnostics = self.agent_call_once(
                            backend,
                            authentication,
                            one_shot_agent,
                            "service.diagnostics",
                            Value::Null,
                            Duration::from_secs(120),
                        )?;
                        bail!(
                            "repaired LocalSystem agent service did not answer ({repaired_error:#}); diagnostics={:?}",
                            diagnostics.data
                        );
                    }
                }
            }
        };
        let final_service_status = self.agent_call_once(
            backend,
            authentication,
            one_shot_agent,
            "service.status",
            json!({"service_name": service_name}),
            Duration::from_secs(120),
        )?;
        let service_process_id = final_service_status
            .data
            .get("process_id")
            .and_then(Value::as_u64);
        let health_process_id = health.data.get("process_id").and_then(Value::as_u64);
        let health_sid_is_local_system = health
            .data
            .get("process_sid")
            .and_then(Value::as_str)
            .is_some_and(|sid| sid.eq_ignore_ascii_case("S-1-5-18"));
        if service_process_id.is_none()
            || service_process_id != health_process_id
            || !health_sid_is_local_system
        {
            bail!(
                "agent health did not originate from the LocalSystem service process: service={:?}, health={:?}",
                final_service_status.data,
                health.data
            );
        }
        Ok(health)
    }

    fn agent_call_with_fallback(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        one_shot_agent: &str,
        operation: &str,
        args: Value,
        timeout: Duration,
    ) -> Result<AgentResponse> {
        match self.agent_service_call(
            backend,
            authentication,
            operation,
            args.clone(),
            timeout,
        ) {
            Ok(response) => Ok(response),
            Err(service_error) => self
                .agent_call_once(
                    backend,
                    authentication,
                    one_shot_agent,
                    operation,
                    args,
                    timeout,
                )
                .with_context(|| {
                    format!(
                        "agent service call failed ({service_error:#}); one-shot fallback also failed"
                    )
                }),
        }
    }

    fn agent_call_once(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        guest_agent: &str,
        operation: &str,
        args: Value,
        timeout: Duration,
    ) -> Result<AgentResponse> {
        let request_id = format!("bootstrap-{}", uuid::Uuid::new_v4().simple());
        let directory = self
            .workspace
            .join("state")
            .join("staging")
            .join(&request_id);
        fs::create_dir_all(&directory)?;
        let host_request = directory.join("request.json");
        let host_response = directory.join("response.json");
        fs::write(
            &host_request,
            serde_json::to_vec_pretty(&json!({
                "schema_version": 1,
                "request_id": request_id,
                "operation": operation,
                "args": args,
            }))?,
        )?;
        let guest_request = format!(r"C:\ProgramData\WinBranch\bootstrap\{request_id}.json");
        let guest_response =
            format!(r"C:\ProgramData\WinBranch\bootstrap\{request_id}.result.json");
        copy_to_guest(
            backend,
            authentication,
            &host_path_for_vbox(&host_request),
            &guest_request,
            timeout,
        )?;
        run_guest_process_checked(
            backend,
            authentication,
            guest_agent,
            &["--run-once", &guest_request, &guest_response],
            timeout,
            &[0],
        )?;
        copy_from_guest(
            backend,
            authentication,
            &guest_response,
            &host_path_for_vbox(&host_response),
            timeout,
        )?;
        read_agent_response(&host_response, &request_id)
    }

    fn agent_service_call(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        operation: &str,
        args: Value,
        timeout: Duration,
    ) -> Result<AgentResponse> {
        if let Some(transport) = self
            .store
            .branch_agent_transport_by_vm_uuid(authentication.machine_id)?
            .filter(|transport| transport.enabled)
        {
            let token = self.agent_tcp_token(&transport.token_credential_id)?;
            let tls_material = tls_material_for_transport(&self.workspace, &transport)?;
            let response = tcp_agent_call(TcpAgentCallRequest {
                host_port: transport.host_port,
                token: &token,
                tls_material: &tls_material,
                operation,
                args,
                timeout,
                explicit_request_id: None,
                cancel_requested: None,
            });
            drop(token);
            return response;
        }
        self.agent_service_call_file(backend, authentication, operation, args, timeout)
    }

    fn existing_agent_response(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        request_id: &str,
    ) -> Result<Option<AgentResponse>> {
        validate_agent_request_id(request_id)?;
        let directory = self
            .workspace
            .join("state")
            .join("staging")
            .join("payload-recovery")
            .join(request_id);
        fs::create_dir_all(&directory)?;
        let host_response = directory.join("response.json");
        if host_response.exists() {
            fs::remove_file(&host_response)?;
        }
        let guest_response = format!(r"C:\ProgramData\WinBranch\outbox\{request_id}.result.json");
        if copy_from_guest(
            backend,
            authentication,
            &guest_response,
            &host_path_for_vbox(&host_response),
            Duration::from_secs(30),
        )
        .is_ok()
        {
            let response = parse_agent_response(&fs::read(&host_response)?, request_id)?;
            return Ok(Some(response));
        }
        if self
            .store
            .branch_agent_transport_by_vm_uuid(authentication.machine_id)?
            .is_some_and(|transport| transport.enabled)
        {
            let journal = self.agent_service_call(
                backend,
                authentication,
                "control.journal.status",
                json!({"request_id":request_id}),
                Duration::from_secs(60),
            )?;
            if let Some(result) = journal.data.get("result").filter(|value| !value.is_null()) {
                let response: AgentResponse = serde_json::from_value(result.clone())?;
                if response.schema_version != 1 || response.request_id != request_id {
                    bail!("agent journal response protocol identity mismatch");
                }
                return Ok(Some(response));
            }
        }
        Ok(None)
    }

    fn agent_service_call_with_request_id(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        request_id: &str,
        operation: &str,
        args: Value,
        timeout: Duration,
    ) -> Result<AgentResponse> {
        if let Some(transport) = self
            .store
            .branch_agent_transport_by_vm_uuid(authentication.machine_id)?
            .filter(|transport| transport.enabled)
        {
            let token = self.agent_tcp_token(&transport.token_credential_id)?;
            let tls_material = tls_material_for_transport(&self.workspace, &transport)?;
            let cancel_check = || {
                Ok(self
                    .active_operation_id
                    .borrow()
                    .as_deref()
                    .is_some_and(|operation_id| {
                        self.store
                            .operation_cancel_requested(operation_id)
                            .unwrap_or(false)
                    }))
            };
            let response = tcp_agent_call(TcpAgentCallRequest {
                host_port: transport.host_port,
                token: &token,
                tls_material: &tls_material,
                operation,
                args,
                timeout,
                explicit_request_id: Some(request_id),
                cancel_requested: Some(&cancel_check),
            });
            drop(token);
            return response;
        }
        self.agent_service_call_file_with_request_id(
            backend,
            authentication,
            request_id,
            operation,
            args,
            timeout,
        )
    }

    fn agent_service_call_file(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        operation: &str,
        args: Value,
        timeout: Duration,
    ) -> Result<AgentResponse> {
        let request_id = format!("task-{}", uuid::Uuid::new_v4().simple());
        self.agent_service_call_file_with_request_id(
            backend,
            authentication,
            &request_id,
            operation,
            args,
            timeout,
        )
    }

    fn agent_service_call_file_with_request_id(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        request_id: &str,
        operation: &str,
        args: Value,
        timeout: Duration,
    ) -> Result<AgentResponse> {
        validate_agent_request_id(request_id)?;
        let directory = self
            .workspace
            .join("state")
            .join("staging")
            .join(request_id);
        fs::create_dir_all(&directory)?;
        let host_request = directory.join("request.json");
        let host_ready = directory.join("request.ready");
        let host_response = directory.join("response.json");
        let host_events = directory.join("events.jsonl");
        fs::write(
            &host_request,
            serde_json::to_vec_pretty(&json!({
                "schema_version": 1,
                "request_id": request_id,
                "operation": operation,
                "args": args,
            }))?,
        )?;
        fs::write(&host_ready, [])?;
        let guest_request = format!(r"C:\ProgramData\WinBranch\inbox\{request_id}.json");
        let guest_ready = format!(r"C:\ProgramData\WinBranch\inbox\{request_id}.ready");
        let guest_response = format!(r"C:\ProgramData\WinBranch\outbox\{request_id}.result.json");
        let guest_events =
            format!(r"C:\ProgramData\WinBranch\outbox\{request_id}.result.events.jsonl");
        copy_to_guest(
            backend,
            authentication,
            &host_path_for_vbox(&host_request),
            &guest_request,
            timeout,
        )?;
        copy_to_guest(
            backend,
            authentication,
            &host_path_for_vbox(&host_ready),
            &guest_ready,
            timeout,
        )?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| anyhow!("agent response deadline overflow"))?;
        let mut last_error = None;
        let mut event_bytes_printed = 0_usize;
        let mut cancel_sent = false;
        while Instant::now() < deadline {
            if operation != "control.cancel"
                && !cancel_sent
                && self
                    .active_operation_id
                    .borrow()
                    .as_deref()
                    .is_some_and(|operation_id| {
                        self.store
                            .operation_cancel_requested(operation_id)
                            .unwrap_or(false)
                    })
            {
                self.agent_service_call_file(
                    backend,
                    authentication,
                    "control.cancel",
                    json!({"request_id":request_id}),
                    Duration::from_secs(30),
                )
                .context("failed to propagate payload cancellation to the guest agent")?;
                cancel_sent = true;
            }
            if host_events.exists() {
                let _ = fs::remove_file(&host_events);
            }
            if copy_from_guest(
                backend,
                authentication,
                &guest_events,
                &host_path_for_vbox(&host_events),
                Duration::from_secs(10),
            )
            .is_ok()
            {
                event_bytes_printed = print_new_agent_events(&host_events, event_bytes_printed)?;
            }
            if host_response.exists() {
                fs::remove_file(&host_response)?;
            }
            match copy_from_guest(
                backend,
                authentication,
                &guest_response,
                &host_path_for_vbox(&host_response),
                Duration::from_secs(30),
            ) {
                Ok(()) => return read_agent_response(&host_response, request_id),
                Err(error) => last_error = Some(error),
            }
            thread::sleep(Duration::from_millis(500));
        }
        Err(last_error.unwrap_or_else(|| anyhow!("agent response timed out"))).context(format!(
            "agent operation {operation:?} did not produce a response"
        ))
    }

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
    ) -> Result<GuestAdditionsInfo> {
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
    let detail = format!("{error:#}");
    detail.contains("The VM session was closed before any attempt to power it on")
        || detail.contains("VBOX_E_INVALID_VM_STATE")
            && detail.contains("session")
            && detail.contains("closed")
}

pub(crate) fn wait_for_guest_additions(
    backend: &dyn HypervisorBackend,
    machine_id: &str,
    timeout: Duration,
) -> Result<GuestAdditionsInfo> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!("Guest Additions deadline overflow"))?;
    let mut last_error = None;
    while Instant::now() < deadline {
        match backend.machine_state(machine_id) {
            Ok(state) if state.running => match backend.guest_additions_info(machine_id) {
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

fn guest_additions_ready(info: &GuestAdditionsInfo) -> bool {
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
) -> Result<GuestAdditionsInfo> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!("Guest Additions restart deadline overflow"))?;
    let mut last_error = None;
    while Instant::now() < deadline {
        match backend.guest_additions_info(machine_id) {
            Ok(info)
                if info.system_active
                    && info.guest_control_active
                    && !info.version.is_empty()
                    && info.vbox_service_timestamp_ms != previous_service_timestamp_ms =>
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
                let detail = format!("{error:#}");
                let transient_shutdown_lock =
                    detail.contains("IMachine::LockMachine") && detail.contains("0x80BB0007");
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
    let error = format!("{error:#}");
    error.contains("VERR_UNRESOLVED_ERROR")
        || error.contains("Waiting for guest process failed")
        || error.contains("guest session did not reach Started")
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
mod tests {
    use super::*;
    use winbranch_state::NewOperation;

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
        assert!(backup_drill_start_error_is_retryable(&anyhow!(
            "The VM session was closed before any attempt to power it on"
        )));
        assert!(!backup_drill_start_error_is_retryable(&anyhow!(
            "VERR_NO_MEMORY"
        )));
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
        let source = include_str!("native.rs");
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
        let mut info = GuestAdditionsInfo {
            machine: winbranch_hypervisor::MachineSummary {
                id: "vm".to_owned(),
                name: "vm".to_owned(),
            },
            version: "7.2.6".to_owned(),
            run_level: 3,
            system_active: true,
            vbox_service_status: 999,
            vbox_service_timestamp_ms: 0,
            guest_control_active: false,
        };
        assert!(guest_additions_ready(&info));
        info.run_level = 1;
        assert!(!guest_additions_ready(&info));
    }

    #[test]
    fn unresolved_guest_copy_errors_are_retryable_but_policy_errors_are_not() {
        assert!(guest_copy_error_is_retryable(&anyhow!(
            "IGuestSession::WaitFor(Start): VERR_UNRESOLVED_ERROR"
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
        let freeze = source
            .find("\"update.policy.freeze\"")
            .expect("automatic update freeze operation");
        let verify = source
            .find("Some(\"checking_existing_kb_state\")")
            .expect("KB verification checkpoint");
        assert!(freeze < verify);
        assert!(source.contains("automatic_windows_update_policy_frozen"));
    }

    #[test]
    fn branch_suppresses_interactive_recovery_before_any_kb_search() {
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
        let source = include_str!("native.rs");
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
