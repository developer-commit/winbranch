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
    fs,
    io::{self, BufRead, BufReader, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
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
    HostOnlyAttachmentReport, HostOnlyNetworkSpec, HostOnlyNetworkState, HypervisorBackend,
    IsoInspection, LinkedCloneResult, LinkedCloneSpec, MachineStateInfo, NatRedirectRule,
    NetworkAdapterState, OwnedMachineDeleteSpec, ProgressReport, SerialPortState, SnapshotResult,
    UnattendedInstallRequest, discover_isos,
};
use winbranch_state::{
    BranchKdnetRelayRecord, HostNetworkResourceRecord, IsoFingerprint, IsoResource,
    KdnetRelayRuntimeUpdate, NewBranchKdnetRelay, NewHostNetworkResource, NewNativeBase,
    NewNativeBranch, StateStore,
};

use crate::{KdnetRelayConfig, KdnetRelayStats, run_kdnet_relay};

const GUEST_CREDENTIAL_KIND: &str = "guest-admin";
const AGENT_TCP_CREDENTIAL_KIND: &str = "agent-tcp";
const MSCATALOGLTS_VERSION: &str = "2.1.0.2";
const WINDOWS_10_2004_STANDALONE_SSU: &str = "KB5005260";
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const MAX_EXCHANGE_FILES: usize = 10_000;
const MAX_EXCHANGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsoScanReport {
    pub environment: HostEnvironment,
    pub discovered: usize,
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
    pub host_network_delete_progress: Option<ProgressReport>,
    pub cleanup_complete: bool,
    pub next_step: Option<String>,
    pub resource_directory: PathBuf,
}

enum KbCandidateSelection {
    Selected(Value),
    NeedsUserAction {
        reason: String,
        candidates: Vec<Value>,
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
pub struct DebugControlReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub requested_enabled: Option<bool>,
    pub stored_guest_enabled: bool,
    pub serial_port: SerialPortState,
    pub bcd_state: Option<String>,
    pub machine_state: MachineStateInfo,
    pub host_debugger_state: String,
    pub windbg_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DebugProcessReport {
    pub project: String,
    pub branch_id: String,
    pub state: String,
    pub pid: Option<u32>,
    pub adopted: bool,
    pub reused: bool,
    pub debugger_path: Option<PathBuf>,
    pub pipe_name: Option<String>,
    pub log_path: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct DebugConnectionReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub transport: &'static str,
    pub named_pipe: Option<String>,
    pub serial_debug_port: u32,
    pub serial_io_address: String,
    pub baud_rate: u32,
    pub tcp_port: Option<u16>,
    pub debugger_authentication: &'static str,
    pub guest_control_transport: &'static str,
    pub guest_username: String,
    pub credential_id: String,
    pub guest_password: Option<String>,
    pub manual_host_command: Option<String>,
    pub host_elevation_required: bool,
    pub warning: &'static str,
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

#[derive(Debug, Clone, Serialize)]
pub struct KdnetPrepareReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub attachment: HostOnlyAttachmentReport,
    pub target_fixed_endpoint: String,
    pub debugger_endpoint: String,
    pub uplink_ip: String,
    pub forwarding_model: &'static str,
    pub kdnet_guest_configuration_performed: bool,
    pub guest_script: KdnetGuestScriptFile,
    pub suggested_branch_command: String,
    pub external_debugger_command_template: String,
    pub host_debugger_started: bool,
    pub security_warning: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct KdnetGuestScriptFile {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub reused: bool,
    pub overwritten: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct KdnetGuestScriptReport {
    pub project: String,
    pub branch_id: String,
    pub guest_script: KdnetGuestScriptFile,
    pub suggested_branch_command: String,
    pub guest_configuration_performed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct KdnetGuestScriptOptions {
    pub output: Option<PathBuf>,
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostNetworkProvisionReport {
    pub project: String,
    pub branch_id: String,
    pub vm_uuid: String,
    pub reused: bool,
    pub network: HostOnlyNetworkState,
    pub ownership: HostNetworkResourceRecord,
    pub next_step: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct KdnetStatusReport {
    pub stored: BranchKdnetRelayRecord,
    pub primary_nic: NetworkAdapterState,
    pub secondary_nic: NetworkAdapterState,
    pub primary_unchanged: bool,
    pub secondary_unchanged: bool,
    pub host_interface_present: bool,
    pub host_network_unchanged: bool,
    pub relay_socket_owned: bool,
    pub host_debugger_started: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct KdnetRelayRunReport {
    pub project: String,
    pub branch_id: String,
    pub stats: KdnetRelayStats,
    pub host_debugger_started: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct KdnetConnectionReport {
    pub project: String,
    pub branch_id: String,
    pub transport: &'static str,
    pub debugger_port: u16,
    pub manual_host_command: String,
    pub host_debugger_started: bool,
    pub key_persisted_by_winbranch: bool,
    pub warning: &'static str,
}

#[derive(Debug, Deserialize)]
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

    pub fn scan_isos(&self) -> Result<IsoScanReport> {
        let backend = (self.backend_factory)()?;
        let environment = backend.host_environment();
        if environment.architecture != "x86_64" {
            bail!("ENVIRONMENT_BLOCKED: Windows x64 ISOs require an x86_64 host");
        }
        let paths = discover_isos(&self.workspace)?;
        let mut resources = Vec::new();
        let mut failures = Vec::new();
        for path in &paths {
            match backend.inspect_iso(path) {
                Ok(inspection) => resources.push(self.persist_iso(&inspection)?),
                Err(error) => failures.push(json!({
                    "path": path,
                    "code": "ISO_INSPECTION_FAILED",
                    "message": format!("{error:#}"),
                })),
            }
        }
        Ok(IsoScanReport {
            environment,
            discovered: paths.len(),
            resources,
            failures,
        })
    }

    pub fn register_iso(&self, source: &Path) -> Result<IsoResource> {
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

    pub fn status(&self, project: &str, requested_branch: Option<&str>) -> Result<Value> {
        validate_identifier("project", project)?;
        let backend = (self.backend_factory)()?;
        let machines = backend.list_machines()?;
        let bases = self.store.native_bases(project)?;
        let mut base_status = Vec::with_capacity(bases.len());
        for base in bases {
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
            base_status.push(json!({"record":base,"live":live,"drift":drift}));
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
            branch_status.push(json!({"record":branch,"live":live,"drift":drift}));
        }
        Ok(json!({
            "project": project,
            "current_branch": self.store.cursor(project)?,
            "bases": base_status,
            "branches": branch_status,
        }))
    }

    pub fn create_branch(
        &self,
        project: &str,
        base_id: &str,
        requested_kb: Option<&str>,
        requested_name: Option<&str>,
    ) -> Result<BranchCreateReport> {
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

    pub fn stop_branch(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        force: bool,
    ) -> Result<BranchStopReport> {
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
        })
    }

    pub fn start_branch(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<BranchStartReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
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
        let backend = (self.backend_factory)()?;
        let initial_state = backend.machine_state(&vm_uuid)?;
        if initial_state.machine.name != branch.clone_name {
            bail!("DRIFTED: stored branch VM name differs from VirtualBox");
        }
        if initial_state.saved {
            bail!("branch VM is in Saved state; implicit discard is forbidden");
        }
        let (already_running, start_progress) = if initial_state.powered_off {
            self.ensure_branch_start_capacity(
                backend.as_ref(),
                project,
                &branch_id,
                base_spec.resources.max_running_branches,
            )?;
            self.enforce_host_memory_policy(u64::from(base_spec.vm.memory_mb))?;
            (false, Some(backend.start_machine(&vm_uuid)?))
        } else if initial_state.running {
            (true, None)
        } else {
            bail!("branch VM is neither PoweredOff nor Running");
        };
        let guest_additions = wait_for_guest_additions(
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
        let agent_health = self
            .agent_service_call(
                backend.as_ref(),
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
        })
    }

    pub fn screenshot_branch(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        requested_output: Option<&Path>,
    ) -> Result<BranchScreenshotReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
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
        let captured_at = Utc::now();
        let output = requested_output.map_or_else(
            || {
                self.workspace
                    .join("artifacts")
                    .join(&branch_id)
                    .join("screenshots")
                    .join(format!(
                        "{}-primary.png",
                        captured_at.format("%Y%m%dT%H%M%S%.3fZ")
                    ))
            },
            |path| {
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    self.workspace.join(path)
                }
            },
        );
        if !output
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|value| value.eq_ignore_ascii_case("png"))
        {
            bail!("branch screenshot output must use a .png extension");
        }
        if output.exists() {
            bail!(
                "refusing to overwrite existing screenshot {}",
                output.display()
            );
        }
        let parent = output
            .parent()
            .ok_or_else(|| anyhow!("screenshot output has no parent directory"))?;
        fs::create_dir_all(parent)?;
        let capture = backend.capture_primary_screen_png(&vm_uuid)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&output)
            .with_context(|| format!("failed to create screenshot {}", output.display()))?;
        file.write_all(&capture.png)?;
        file.flush()?;
        drop(file);
        let size_bytes = fs::metadata(&output)?.len();
        let sha256 = sha256_file(&output)?;
        let path = fs::canonicalize(&output)?;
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
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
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

    pub fn branch_file_put(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        host_source: &Path,
        guest_relative_path: &str,
        create_directories: bool,
        overwrite: bool,
    ) -> Result<BranchFileTransferReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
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
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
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

    pub fn destroy_branch(
        &self,
        project: &str,
        branch_id: &str,
        confirm: bool,
    ) -> Result<DestroyReport> {
        if !confirm {
            bail!("branch destroy requires --confirm");
        }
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
        if vm_uuid.eq_ignore_ascii_case("e0b26239-4e20-4e3d-bff0-e44798844d54") {
            bail!("refusing to delete the unrelated Kali VM");
        }
        if branch.host_debugger_state != "STOPPED" || branch.windbg_pid.is_some() {
            bail!("stop the branch WinDbg process before destroying the VM");
        }
        let backend = (self.backend_factory)()?;
        let machine_registered = backend
            .list_machines()?
            .iter()
            .any(|machine| machine.id == vm_uuid);
        if machine_registered {
            let state = backend.machine_state(&vm_uuid)?;
            if (!state.powered_off && !state.aborted) || state.saved {
                bail!("branch destroy requires cold PoweredOff or failed Aborted state");
            }
        }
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
        let owned_host_network = if let Some(network) =
            self.store.host_network_resource(project, branch_id)?
        {
            let live = backend
                .host_only_networks()?
                .into_iter()
                .find(|candidate| candidate.id == network.host_interface_id);
            if let Some(live) = live {
                if live.name != network.host_interface_name
                    || live.network_name != network.host_network_name
                    || live.host_ip != network.host_only_ip
                    || live.network_mask != network.network_mask
                {
                    bail!(
                        "DRIFTED: project-owned KDNET host-only interface differs from its SQLite ownership record"
                    );
                }
                let dhcp_matches = live.dhcp_server_ip == network.dhcp_server_ip
                    && live.lower_ip == network.dhcp_lower_ip
                    && live.upper_ip == network.dhcp_upper_ip;
                let dhcp_was_already_removed = !live.dhcp_enabled
                    && live.dhcp_server_ip.is_empty()
                    && live.lower_ip.is_empty()
                    && live.upper_ip.is_empty();
                if !dhcp_matches && !dhcp_was_already_removed {
                    bail!(
                        "DRIFTED: project-owned KDNET DHCP configuration differs from its SQLite ownership record"
                    );
                }
                for machine in backend.list_machines()? {
                    if machine.id == vm_uuid {
                        continue;
                    }
                    for slot in 0..8 {
                        let adapter = backend.network_adapter_state(&machine.id, slot)?;
                        if adapter.enabled && adapter.host_only_network == live.name {
                            bail!(
                                "refusing to remove project host-only interface {:?}; unrelated VM {} NIC{} uses it",
                                live.name,
                                machine.id,
                                slot + 1
                            );
                        }
                    }
                }
                Some(live)
            } else {
                None
            }
        } else {
            None
        };
        let delete_progress = if machine_registered {
            Some(backend.delete_owned_machine(&OwnedMachineDeleteSpec {
                machine_id: vm_uuid.clone(),
                expected_name: branch.clone_name.clone(),
                allowed_groups: vec![
                    "/WinBranch/Branches".to_owned(),
                    "/WinBranch/Templates".to_owned(),
                ],
                ownership_key: "WinBranch/Ownership".to_owned(),
                expected_ownership_value: format!(
                    "winbranch/{project}/branch/{branch_id}/{}",
                    branch.recipe_hash
                ),
            })?)
        } else {
            None
        };
        if owned_host_network.is_some() {
            if validated_directory.exists() {
                fs::remove_dir_all(&validated_directory)?;
            }
            self.store.delete_native_branch_record(project, branch_id)?;
            return Ok(DestroyReport {
                project: project.to_owned(),
                resource_kind: "branch".to_owned(),
                resource_id: branch_id.to_owned(),
                vm_uuid,
                reclaimed_bytes,
                delete_progress,
                host_network_delete_progress: None,
                cleanup_complete: false,
                next_step: Some(format!(
                    "Run from an Administrator PowerShell only after this command exits: winbranch host-network cleanup --project {project} --branch {branch_id} --confirm"
                )),
                resource_directory: validated_directory,
            });
        }
        if validated_directory.exists() {
            fs::remove_dir_all(&validated_directory)?;
        }
        self.store.delete_native_branch_record(project, branch_id)?;
        Ok(DestroyReport {
            project: project.to_owned(),
            resource_kind: "branch".to_owned(),
            resource_id: branch_id.to_owned(),
            vm_uuid,
            reclaimed_bytes,
            delete_progress,
            host_network_delete_progress: None,
            cleanup_complete: true,
            next_step: None,
            resource_directory: validated_directory,
        })
    }

    pub fn cleanup_branch_host_network(
        &self,
        project: &str,
        branch_id: &str,
        confirm: bool,
    ) -> Result<DestroyReport> {
        if !confirm {
            bail!("host-network cleanup requires --confirm");
        }
        validate_identifier("project", project)?;
        validate_identifier("branch", branch_id)?;
        let network = self
            .store
            .host_network_resource(project, branch_id)?
            .ok_or_else(|| anyhow!("branch has no pending project-owned host-only network"))?;
        let vm_uuid = network.vm_uuid.clone();
        if vm_uuid.eq_ignore_ascii_case("e0b26239-4e20-4e3d-bff0-e44798844d54") {
            bail!("refusing to clean resources associated with the unrelated Kali VM");
        }
        let backend = (self.backend_factory)()?;
        if backend
            .list_machines()?
            .iter()
            .any(|machine| machine.id == vm_uuid)
        {
            bail!(
                "PRIVILEGE_ORDER_VIOLATION: branch VM is still registered; exit this Administrator terminal and run branch destroy from a normal non-administrator PowerShell first"
            );
        }
        let live = backend
            .host_only_networks()?
            .into_iter()
            .find(|candidate| candidate.id == network.host_interface_id);
        let host_network_delete_progress = if let Some(live) = live {
            if live.name != network.host_interface_name
                || live.network_name != network.host_network_name
                || live.host_ip != network.host_only_ip
                || live.network_mask != network.network_mask
            {
                bail!(
                    "DRIFTED: project-owned KDNET host-only interface differs from its SQLite ownership record"
                );
            }
            let dhcp_matches = live.dhcp_server_ip == network.dhcp_server_ip
                && live.lower_ip == network.dhcp_lower_ip
                && live.upper_ip == network.dhcp_upper_ip;
            let dhcp_was_already_removed = !live.dhcp_enabled
                && live.dhcp_server_ip.is_empty()
                && live.lower_ip.is_empty()
                && live.upper_ip.is_empty();
            if !dhcp_matches && !dhcp_was_already_removed {
                bail!(
                    "DRIFTED: project-owned KDNET DHCP configuration differs from its SQLite ownership record"
                );
            }
            for machine in backend.list_machines()? {
                for slot in 0..8 {
                    let adapter = backend.network_adapter_state(&machine.id, slot)?;
                    if adapter.enabled && adapter.host_only_network == live.name {
                        bail!(
                            "refusing to remove project host-only interface {:?}; VM {} NIC{} uses it",
                            live.name,
                            machine.id,
                            slot + 1
                        );
                    }
                }
            }
            Some(backend.remove_host_only_network(&live.id)?)
        } else {
            None
        };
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
        if validated_directory.exists() {
            fs::remove_dir_all(&validated_directory)?;
        }
        self.store
            .delete_host_network_resource(project, branch_id)?;
        if self.store.native_branch(project, branch_id)?.is_some() {
            self.store.delete_native_branch_record(project, branch_id)?;
        }
        Ok(DestroyReport {
            project: project.to_owned(),
            resource_kind: "branch+host-network".to_owned(),
            resource_id: branch_id.to_owned(),
            vm_uuid,
            reclaimed_bytes,
            delete_progress: None,
            host_network_delete_progress,
            cleanup_complete: true,
            next_step: None,
            resource_directory: validated_directory,
        })
    }

    pub fn agent_tcp_enable(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        host_port: u16,
        guest_port: u16,
    ) -> Result<AgentTcpTransportReport> {
        if host_port < 1024 || guest_port < 49_152 {
            bail!("agent TCP requires an unprivileged host port and a dynamic guest port");
        }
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
        self.enforce_host_memory_policy(u64::from(base_spec.vm.memory_mb))?;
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
        let health = tcp_agent_call(
            host_port,
            &token,
            &tls_material,
            "health",
            Value::Null,
            Duration::from_secs(30),
        )?;
        drop(password);
        drop(token);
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
            let result = tcp_agent_call(
                transport.host_port,
                &token,
                &tls_material,
                "control.tcp.status",
                Value::Null,
                Duration::from_secs(30),
            );
            drop(token);
            match result {
                Ok(response) => response.data,
                Err(error) => json!({"reachable": false, "error": format!("{error:#}")}),
            }
        } else {
            json!({"reachable": false, "enabled": false})
        };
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
        })
    }

    pub fn agent_tcp_disable(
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
        let disabled = tcp_agent_call(
            transport.host_port,
            &token,
            &tls_material,
            "control.tcp.disable",
            Value::Null,
            Duration::from_secs(30),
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
        self.enforce_host_memory_policy(u64::from(base_spec.vm.memory_mb))?;
        backend.start_machine(&vm_uuid)?;
        wait_for_guest_additions(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        drop(password);
        drop(token);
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
        let response = tcp_agent_call(
            transport.host_port,
            &token,
            &tls_material,
            operation,
            args,
            Duration::from_secs(30),
        )?;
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
            bail!("base destroy requires --confirm");
        }
        validate_identifier("project", project)?;
        validate_identifier("base", base_id)?;
        if !self.store.native_branches(project)?.is_empty() {
            bail!("base destroy requires all project branches to be destroyed first");
        }
        let base = self
            .store
            .native_base(project, base_id)?
            .ok_or_else(|| anyhow!("base {project}/{base_id} does not exist"))?;
        let vm_uuid = base
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("base VM UUID is missing"))?;
        let backend = (self.backend_factory)()?;
        let ownership = OwnedMachineDeleteSpec {
            machine_id: vm_uuid.clone(),
            expected_name: base.vm_name.clone(),
            allowed_groups: vec!["/WinBranch/Templates".to_owned()],
            ownership_key: "WinBranch/Ownership".to_owned(),
            expected_ownership_value: base.ownership_marker.clone(),
        };
        let state = backend.machine_state(&vm_uuid)?;
        if state.running {
            if base.sealed {
                bail!("running sealed base deletion is forbidden");
            }
            backend.force_power_off_owned_machine(&ownership)?;
            let powered_off = backend.machine_state(&vm_uuid)?;
            if !powered_off.powered_off || powered_off.saved {
                bail!("confirmed failed base did not reach PoweredOff after recovery cleanup");
            }
        } else if (!state.powered_off && !state.aborted) || state.saved {
            bail!("base destroy requires cold PoweredOff or failed Aborted state");
        }
        let resource_root = self.workspace.join("state").join("vms").join(project);
        let resource_directory = resource_root.join(base_id);
        let validated_directory =
            validate_owned_resource_directory(&resource_root, &resource_directory, base_id)?;
        let reclaimed_bytes = directory_size(&validated_directory)?;
        let delete_progress = backend.delete_owned_machine(&ownership)?;
        if validated_directory.exists() {
            fs::remove_dir_all(&validated_directory)?;
        }
        self.store.delete_native_base_record(project, base_id)?;
        Ok(DestroyReport {
            project: project.to_owned(),
            resource_kind: "base".to_owned(),
            resource_id: base_id.to_owned(),
            vm_uuid,
            reclaimed_bytes,
            delete_progress: Some(delete_progress),
            host_network_delete_progress: None,
            cleanup_complete: true,
            next_step: None,
            resource_directory: validated_directory,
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
            self.enforce_host_memory_policy(u64::from(base_spec.vm.memory_mb))?;
            self.store.update_native_branch_state(
                project,
                branch_id,
                NativeBranchState::Booting,
                Some("linked_clone_mac_medium_chain_verified"),
                None,
                true,
            )?;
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
                match select_kb_candidate(kb, &identity.data, &search_candidates, false) {
                    KbCandidateSelection::NeedsUserAction { reason, candidates } => {
                        final_state = NativeBranchState::NeedsUserAction;
                        final_step = "kb_candidate_selection_needs_user_action";
                        final_kb_state = json!({
                            "requested_kb": kb,
                            "status": "NEEDS_USER_ACTION",
                            "reason": reason,
                            "module_version": MSCATALOGLTS_VERSION,
                            "prerequisite": prerequisite_state,
                            "candidates": candidates,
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
                            "candidate": candidate,
                            "reboot_persistence_verified": true,
                        });
                        self.store.set_native_branch_kb_state(
                            project,
                            branch_id,
                            &final_kb_state,
                        )?;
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
                            let install = self.agent_service_call(
                                backend.as_ref(),
                                &authentication,
                                "update.install",
                                json!({"package_path": package_path}),
                                Duration::from_secs(7200),
                            )?;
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
        self.store.set_cursor(project, branch_id)?;
        let machine_state = backend.machine_state(&clone.id)?;
        Ok(BranchCreateReport {
            project: project.to_owned(),
            branch_id: branch_id.to_owned(),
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
            KbCandidateSelection::NeedsUserAction { reason, candidates } => bail!(
                "NEEDS_USER_ACTION: prerequisite {prerequisite_kb} selection failed: {reason}; candidates={candidates:?}"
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
        self.store.update_native_branch_state(
            project,
            &branch_id,
            NativeBranchState::Collecting,
            Some("collecting_structured_driver_inventory"),
            None,
            true,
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
        let artifact_root = self.workspace.join("artifacts").join(&branch_id);
        let inventory_path = artifact_root.join("drivers").join("inventory.json");
        if let Some(parent) = inventory_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            &inventory_path,
            serde_json::to_vec_pretty(&json!({
                "generated_at": Utc::now(),
                "source_branch_uuid": vm_uuid,
                "recipe_hash": branch.recipe_hash,
                "kb_state": branch.kb_state,
                "drivers": response.data,
            }))?,
        )?;
        let sha256 = sha256_file(&inventory_path)?;
        let size_bytes = fs::metadata(&inventory_path)?.len();
        self.store.upsert_artifact(winbranch_state::NewArtifact {
            project_id: project,
            branch_id: &branch_id,
            relative_path: "drivers/inventory.json",
            sha256: &sha256,
            size_bytes,
            source_branch_uuid: &vm_uuid,
            recipe_hash: &branch.recipe_hash,
        })?;
        self.write_artifact_manifest(project, &branch_id, &branch)?;
        self.store.update_native_branch_state(
            project,
            &branch_id,
            branch.state,
            Some("structured_driver_inventory_hash_verified"),
            None,
            true,
        )?;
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
        validate_identifier("driver service", service_name)?;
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
        let backend = (self.backend_factory)()?;
        self.ensure_branch_running(
            backend.as_ref(),
            &vm_uuid,
            base_spec.timeouts.guest_control_seconds,
            project,
            &branch_id,
            base_spec.resources.max_running_branches,
        )?;
        self.store.update_native_branch_state(
            project,
            &branch_id,
            NativeBranchState::Collecting,
            Some("collecting_active_driver_binary"),
            None,
            true,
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
        let artifact_root = self.workspace.join("artifacts").join(&branch_id);
        let driver_root = artifact_root.join("drivers").join(service_name);
        fs::create_dir_all(&driver_root)?;
        let artifact_path = driver_root.join(file_name);
        copy_from_guest(
            backend.as_ref(),
            &authentication,
            guest_file,
            &host_path_for_vbox(&artifact_path),
            Duration::from_secs(300),
        )?;
        let sha256 = sha256_file(&artifact_path)?;
        if !sha256.eq_ignore_ascii_case(expected_sha256) {
            bail!("active driver hash mismatch: guest {expected_sha256}, host {sha256}");
        }
        let size_bytes = fs::metadata(&artifact_path)?.len();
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
            if let Some(parent) = host_path.parent() {
                fs::create_dir_all(parent)?;
            }
            copy_from_guest(
                backend.as_ref(),
                &authentication,
                guest_path,
                &host_path_for_vbox(&host_path),
                Duration::from_secs(300),
            )?;
            let actual = sha256_file(&host_path)?;
            if !actual.eq_ignore_ascii_case(expected) {
                bail!(
                    "exported driver hash mismatch for {relative}: guest {expected}, host {actual}"
                );
            }
            let manifest_relative = format!(
                "drivers/{service_name}/package/{}",
                path_to_forward_slashes(&safe_relative)
            );
            self.store.upsert_artifact(winbranch_state::NewArtifact {
                project_id: project,
                branch_id: &branch_id,
                relative_path: &manifest_relative,
                sha256: &actual,
                size_bytes: fs::metadata(&host_path)?.len(),
                source_branch_uuid: &vm_uuid,
                recipe_hash: &branch.recipe_hash,
            })?;
            package_files.push(host_path);
        }
        drop(password);
        let metadata_path = driver_root.join("metadata.json");
        fs::write(
            &metadata_path,
            serde_json::to_vec_pretty(&json!({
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
            }))?,
        )?;
        let relative_binary = format!("drivers/{service_name}/{file_name}");
        self.store.upsert_artifact(winbranch_state::NewArtifact {
            project_id: project,
            branch_id: &branch_id,
            relative_path: &relative_binary,
            sha256: &sha256,
            size_bytes,
            source_branch_uuid: &vm_uuid,
            recipe_hash: &branch.recipe_hash,
        })?;
        let metadata_sha256 = sha256_file(&metadata_path)?;
        let relative_metadata = format!("drivers/{service_name}/metadata.json");
        self.store.upsert_artifact(winbranch_state::NewArtifact {
            project_id: project,
            branch_id: &branch_id,
            relative_path: &relative_metadata,
            sha256: &metadata_sha256,
            size_bytes: fs::metadata(&metadata_path)?.len(),
            source_branch_uuid: &vm_uuid,
            recipe_hash: &branch.recipe_hash,
        })?;
        let manifest_path = self.write_artifact_manifest(project, &branch_id, &branch)?;
        self.store.update_native_branch_state(
            project,
            &branch_id,
            branch.state,
            Some("driver_store_and_active_binary_hash_verified"),
            None,
            true,
        )?;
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
        self.store.update_native_branch_state(
            project,
            &branch_id,
            NativeBranchState::Collecting,
            Some("staging_system_artifacts"),
            None,
            true,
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
        let artifact_root = self.workspace.join("artifacts").join(&branch_id);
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
            if let Some(parent) = host_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if host_path.is_file() {
                fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&host_path)
                    .with_context(|| {
                        format!(
                            "failed to truncate stale project artifact {}",
                            host_path.display()
                        )
                    })?;
            }
            copy_from_guest(
                backend.as_ref(),
                &authentication,
                guest_path,
                &host_path_for_vbox(&host_path),
                Duration::from_secs(300),
            )?;
            let actual = sha256_file(&host_path)?;
            if !actual.eq_ignore_ascii_case(expected) {
                bail!(
                    "system artifact hash mismatch for {relative}: guest {expected}, host {actual}"
                );
            }
            self.store.upsert_artifact(winbranch_state::NewArtifact {
                project_id: project,
                branch_id: &branch_id,
                relative_path: &manifest_relative,
                sha256: &actual,
                size_bytes: fs::metadata(&host_path)?.len(),
                source_branch_uuid: &vm_uuid,
                recipe_hash: &branch.recipe_hash,
            })?;
            files.push(host_path);
        }
        drop(password);
        let inventory_path = artifact_root.join("drivers").join("inventory.json");
        if let Some(parent) = inventory_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            &inventory_path,
            serde_json::to_vec_pretty(&json!({
                "generated_at": Utc::now(),
                "source_branch_uuid": vm_uuid,
                "recipe_hash": branch.recipe_hash,
                "kb_state": branch.kb_state,
                "drivers": inventory.data,
            }))?,
        )?;
        let inventory_sha256 = sha256_file(&inventory_path)?;
        self.store.upsert_artifact(winbranch_state::NewArtifact {
            project_id: project,
            branch_id: &branch_id,
            relative_path: "drivers/inventory.json",
            sha256: &inventory_sha256,
            size_bytes: fs::metadata(&inventory_path)?.len(),
            source_branch_uuid: &vm_uuid,
            recipe_hash: &branch.recipe_hash,
        })?;
        files.push(inventory_path);
        let manifest_path = self.write_artifact_manifest(project, &branch_id, &branch)?;
        self.store.update_native_branch_state(
            project,
            &branch_id,
            state_after_collection(branch.state),
            Some("system_artifact_hashes_verified"),
            None,
            true,
        )?;
        Ok(ArtifactCollectReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            collected_files: files.len(),
            files,
            manifest_path,
        })
    }

    pub fn provision_branch_host_network(
        &self,
        project: &str,
        branch_id: &str,
    ) -> Result<HostNetworkProvisionReport> {
        validate_identifier("project", project)?;
        validate_identifier("branch", branch_id)?;
        let branch = self
            .store
            .native_branch(project, branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} is not registered"))?;
        if branch.state != NativeBranchState::Ready {
            bail!(
                "host-only network provisioning is allowed only after branch KB verification reaches READY; current state is {}",
                branch.state
            );
        }
        let vm_uuid = branch
            .vm_uuid
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no VM UUID"))?;
        let backend = (self.backend_factory)()?;
        let existing_networks = backend.host_only_networks()?;
        let existing_resource = self.store.host_network_resource(project, branch_id)?;
        let reused = existing_resource.is_some();
        let spec = if let Some(resource) = existing_resource.as_ref() {
            HostOnlyNetworkSpec {
                name: format!("winbranch-kdnet-{project}-{branch_id}"),
                expected_interface_id: Some(resource.host_interface_id.clone()),
                host_ip: resource.host_only_ip.clone(),
                dhcp_server_ip: resource.dhcp_server_ip.clone(),
                network_mask: resource.network_mask.clone(),
                lower_ip: resource.dhcp_lower_ip.clone(),
                upper_ip: resource.dhcp_upper_ip.clone(),
            }
        } else {
            allocate_kdnet_host_only_spec(project, branch_id, &existing_networks)?
        };
        let network = backend.ensure_host_only_network(&spec)?;
        let ownership = self
            .store
            .save_host_network_resource(NewHostNetworkResource {
                project_id: project,
                branch_id,
                vm_uuid: &vm_uuid,
                status: "PROVISIONED",
                host_interface_id: &network.id,
                host_interface_name: &network.name,
                host_network_name: &network.network_name,
                host_only_ip: &network.host_ip,
                network_mask: &network.network_mask,
                dhcp_server_ip: &network.dhcp_server_ip,
                dhcp_lower_ip: &network.lower_ip,
                dhcp_upper_ip: &network.upper_ip,
            })?;
        Ok(HostNetworkProvisionReport {
            project: project.to_owned(),
            branch_id: branch_id.to_owned(),
            vm_uuid,
            reused,
            network,
            ownership,
            next_step: format!(
                "Exit the Administrator terminal, stop the branch from a normal PowerShell, then run: winbranch debug kdnet prepare --project {project} --branch {branch_id} --debugger-ip <IP> --debugger-port 50000 --target-port 50001"
            ),
        })
    }

    pub fn prepare_kdnet_relay(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        debugger_ip: &str,
        debugger_port: u16,
        target_port: u16,
        script_options: KdnetGuestScriptOptions,
    ) -> Result<KdnetPrepareReport> {
        if !(49_152..=65_535).contains(&debugger_port) || !(49_152..=65_535).contains(&target_port)
        {
            bail!("KDNET ports must be in 49152..=65535 (Microsoft recommends 50000..=50039)");
        }
        let debugger_ip: Ipv4Addr = debugger_ip
            .parse()
            .context("debugger IP must be an explicit IPv4 address")?;
        if debugger_ip.is_unspecified() || debugger_ip.is_multicast() || debugger_ip.is_broadcast()
        {
            bail!("debugger IP may not be wildcard, multicast, or broadcast");
        }
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} is not registered"))?;
        if branch.state != NativeBranchState::Ready {
            bail!(
                "KDNET NIC2 preparation is allowed only after KB verification reaches READY; current state is {}",
                branch.state
            );
        }
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no VM UUID"))?;
        if let Some(existing) = self.store.branch_kdnet_relay(project, &branch_id)?
            && (existing.debugger_ip != debugger_ip.to_string()
                || existing.debugger_port != debugger_port
                || existing.target_port != target_port)
        {
            bail!(
                "DRIFTED: branch already owns a different KDNET fixed point; explicit removal is required before endpoint changes"
            );
        }

        let backend = (self.backend_factory)()?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        if !machine_state.powered_off || machine_state.saved {
            bail!(
                "KDNET NIC2 preparation requires a PoweredOff, non-Saved branch; run branch stop first"
            );
        }
        let resource = self
            .store
            .host_network_resource(project, &branch_id)?
            .ok_or_else(|| {
                anyhow!(
                    "ADMIN_NETWORK_SETUP_REQUIRED: Windows host-only device creation is separated from VM control. From an Administrator PowerShell run `winbranch host-network create --project {project} --branch {branch_id}`, exit it, then retry this command from a normal PowerShell"
                )
            })?;
        if resource.vm_uuid != vm_uuid {
            bail!("DRIFTED: host-network ownership VM UUID differs from the branch UUID");
        }
        let live = backend
            .host_only_networks()?
            .into_iter()
            .find(|network| network.id == resource.host_interface_id)
            .ok_or_else(|| {
                anyhow!(
                    "DRIFTED: project-owned host-only interface {} is missing",
                    resource.host_interface_id
                )
            })?;
        if live.host_ip != resource.host_only_ip
            || live.network_mask != resource.network_mask
            || !live.dhcp_enabled
            || live.dhcp_server_ip != resource.dhcp_server_ip
            || live.lower_ip != resource.dhcp_lower_ip
            || live.upper_ip != resource.dhcp_upper_ip
        {
            bail!("DRIFTED: project-owned host-only network differs from SQLite ownership");
        }
        let spec = HostOnlyNetworkSpec {
            name: format!("winbranch-kdnet-{project}-{branch_id}"),
            expected_interface_id: Some(resource.host_interface_id),
            host_ip: resource.host_only_ip,
            dhcp_server_ip: resource.dhcp_server_ip,
            network_mask: resource.network_mask,
            lower_ip: resource.dhcp_lower_ip,
            upper_ip: resource.dhcp_upper_ip,
        };
        if ipv4_in_range(debugger_ip, &spec.lower_ip, &spec.upper_ip)?
            || debugger_ip.to_string() == spec.host_ip
        {
            bail!("debugger endpoint must not be inside the target host-only network");
        }
        let uplink_ip = route_local_ipv4(debugger_ip, debugger_port)?;
        if uplink_ip.to_string() == spec.host_ip {
            bail!("debugger route unexpectedly selected the target host-only interface");
        }
        if debugger_ip == uplink_ip && debugger_port == target_port {
            bail!(
                "KDNET_PORT_CONFLICT: the debugger endpoint is on this host, so its exclusive UDP listener and the target-facing relay socket must use different ports; keep --debugger-port {debugger_port} and choose a different --target-port (recommended 50001)"
            );
        }

        let attachment = backend
            .configure_host_only_adapter(&vm_uuid, 1, &spec)
            .context(
                "non-elevated VirtualBox host-only setup failed; verify the VBoxSDS service and VirtualBox networking driver instead of rerunning WinBranch as Administrator",
            )?;
        if !attachment.primary_unchanged {
            bail!("DRIFTED: immutable NIC1 changed during KDNET NIC2 setup");
        }
        let primary = serde_json::to_value(&attachment.primary_after)?;
        let secondary = serde_json::to_value(&attachment.secondary)?;
        self.store.save_branch_kdnet_relay(NewBranchKdnetRelay {
            project_id: project,
            branch_id: &branch_id,
            host_interface_id: &attachment.network.id,
            host_interface_name: &attachment.network.name,
            host_network_name: &attachment.network.network_name,
            host_only_ip: &attachment.network.host_ip,
            network_mask: &attachment.network.network_mask,
            dhcp_server_ip: &attachment.network.dhcp_server_ip,
            dhcp_lower_ip: &attachment.network.lower_ip,
            dhcp_upper_ip: &attachment.network.upper_ip,
            primary_nic: &primary,
            secondary_nic: &secondary,
            target_port,
            debugger_ip: &debugger_ip.to_string(),
            debugger_port,
            uplink_ip: &uplink_ip.to_string(),
        })?;
        self.store
            .save_host_network_resource(NewHostNetworkResource {
                project_id: project,
                branch_id: &branch_id,
                vm_uuid: &vm_uuid,
                status: "ATTACHED",
                host_interface_id: &attachment.network.id,
                host_interface_name: &attachment.network.name,
                host_network_name: &attachment.network.network_name,
                host_only_ip: &attachment.network.host_ip,
                network_mask: &attachment.network.network_mask,
                dhcp_server_ip: &attachment.network.dhcp_server_ip,
                dhcp_lower_ip: &attachment.network.lower_ip,
                dhcp_upper_ip: &attachment.network.upper_ip,
            })?;

        let guest_script = self.write_kdnet_guest_script_file(
            project,
            &branch_id,
            &attachment.secondary.mac_address,
            &attachment.network.host_ip,
            target_port,
            &script_options,
        )?;
        let script_argument = guest_script.path.clone();
        Ok(KdnetPrepareReport {
            project: project.to_owned(),
            branch_id: branch_id.clone(),
            vm_uuid,
            target_fixed_endpoint: format!("{}:{target_port}", attachment.network.host_ip),
            debugger_endpoint: format!("{debugger_ip}:{debugger_port}"),
            uplink_ip: uplink_ip.to_string(),
            attachment,
            forwarding_model: "opaque bidirectional KDNET datagram rendezvous relay; no Windows portproxy/NAT rule",
            kdnet_guest_configuration_performed: false,
            guest_script,
            suggested_branch_command: format!(
                "winbranch branch powershell --script \"{}\" --branch {branch_id} --project {project}",
                script_argument.display()
            ),
            external_debugger_command_template: format!(
                "& \"C:\\Program Files (x86)\\Windows Kits\\10\\Debuggers\\x64\\kd.exe\" -k \"net:port={debugger_port},key=<KEY_PRINTED_BY_BCDEDIT>\""
            ),
            host_debugger_started: false,
            security_warning: "The relay adds no encryption of its own and forwards KDNET datagrams opaquely to one pinned debugger IP. BCDEdit returns the generated key through branch PowerShell output; treat that output as a secret and prefer --key-file when rendering the manual debugger command.",
        })
    }

    pub fn create_kdnet_guest_script(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        script_options: KdnetGuestScriptOptions,
    ) -> Result<KdnetGuestScriptReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let stored = self
            .store
            .branch_kdnet_relay(project, &branch_id)?
            .ok_or_else(|| {
                anyhow!("KDNET fixed point is not prepared for {project}/{branch_id}")
            })?;
        let secondary: NetworkAdapterState = serde_json::from_value(stored.secondary_nic)
            .context("stored KDNET NIC2 state is invalid")?;
        let guest_script = self.write_kdnet_guest_script_file(
            project,
            &branch_id,
            &secondary.mac_address,
            &stored.host_only_ip,
            stored.target_port,
            &script_options,
        )?;
        Ok(KdnetGuestScriptReport {
            project: project.to_owned(),
            branch_id: branch_id.clone(),
            suggested_branch_command: format!(
                "winbranch branch powershell --script \"{}\" --branch {branch_id} --project {project}",
                guest_script.path.display()
            ),
            guest_script,
            guest_configuration_performed: false,
        })
    }

    fn write_kdnet_guest_script_file(
        &self,
        project: &str,
        branch_id: &str,
        expected_mac: &str,
        host_only_ip: &str,
        target_port: u16,
        options: &KdnetGuestScriptOptions,
    ) -> Result<KdnetGuestScriptFile> {
        let body = render_kdnet_guest_script(expected_mac, host_only_ip, target_port);
        let output = resolve_kdnet_script_output(
            &self.workspace,
            project,
            branch_id,
            options.output.as_deref(),
        )?;
        write_verified_kdnet_script(&output, body.as_bytes(), options.overwrite)
    }

    pub fn kdnet_status(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<KdnetStatusReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let stored = self
            .store
            .branch_kdnet_relay(project, &branch_id)?
            .ok_or_else(|| {
                anyhow!("KDNET fixed point is not prepared for {project}/{branch_id}")
            })?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} is not registered"))?;
        let vm_uuid = branch
            .vm_uuid
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let backend = (self.backend_factory)()?;
        let primary_nic = backend.network_adapter_state(&vm_uuid, 0)?;
        let secondary_nic = backend.network_adapter_state(&vm_uuid, 1)?;
        let primary_unchanged = serde_json::to_value(&primary_nic)? == stored.primary_nic;
        let secondary_unchanged = serde_json::to_value(&secondary_nic)? == stored.secondary_nic;
        let host_networks = backend.host_only_networks()?;
        let owned_host_network = host_networks
            .iter()
            .find(|network| network.id == stored.host_interface_id);
        let host_interface_present = owned_host_network.is_some_and(|network| {
            network.host_ip == stored.host_only_ip && network.network_mask == stored.network_mask
        });
        let host_network_unchanged = owned_host_network.is_some_and(|network| {
            network.host_ip == stored.host_only_ip
                && network.network_mask == stored.network_mask
                && network.dhcp_enabled
                && network.dhcp_server_ip == stored.dhcp_server_ip
                && network.lower_ip == stored.dhcp_lower_ip
                && network.upper_ip == stored.dhcp_upper_ip
        });
        let relay_socket_owned =
            match UdpSocket::bind(format!("{}:{}", stored.host_only_ip, stored.target_port)) {
                Ok(socket) => {
                    drop(socket);
                    false
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => true,
                Err(_) => false,
            };
        Ok(KdnetStatusReport {
            stored,
            primary_nic,
            secondary_nic,
            primary_unchanged,
            secondary_unchanged,
            host_interface_present,
            host_network_unchanged,
            relay_socket_owned,
            host_debugger_started: false,
        })
    }

    pub fn kdnet_connection(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        key: &str,
    ) -> Result<KdnetConnectionReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let stored = self
            .store
            .branch_kdnet_relay(project, &branch_id)?
            .ok_or_else(|| {
                anyhow!("KDNET fixed point is not prepared for {project}/{branch_id}")
            })?;
        validate_kdnet_key(key)?;
        Ok(KdnetConnectionReport {
            project: project.to_owned(),
            branch_id,
            transport: "kdnet_over_project_owned_udp_relay",
            debugger_port: stored.debugger_port,
            manual_host_command: format!(
                "& \"C:\\Program Files (x86)\\Windows Kits\\10\\Debuggers\\x64\\kd.exe\" -k \"net:port={},key={}\"",
                stored.debugger_port, key
            ),
            host_debugger_started: false,
            key_persisted_by_winbranch: false,
            warning: "Run this command manually from an Administrator debugger terminal only after the normal-user relay is listening. WinBranch never starts or connects the debugger, and it does not store the KDNET key.",
        })
    }

    pub fn run_prepared_kdnet_relay(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        max_runtime_seconds: Option<u64>,
    ) -> Result<KdnetRelayRunReport> {
        let status = self.kdnet_status(project, requested_branch)?;
        if !status.primary_unchanged
            || !status.secondary_unchanged
            || !status.host_interface_present
            || !status.host_network_unchanged
        {
            bail!(
                "DRIFTED: KDNET host-only network, NIC2, or immutable NIC1 no longer matches SQLite"
            );
        }
        if status.relay_socket_owned {
            bail!("KDNET fixed-point socket is already owned; a second relay is forbidden");
        }
        let stored = status.stored;
        let config = KdnetRelayConfig {
            target_bind: SocketAddrV4::new(stored.host_only_ip.parse()?, stored.target_port),
            lease_lower: stored.dhcp_lower_ip.parse()?,
            lease_upper: stored.dhcp_upper_ip.parse()?,
            uplink_bind_ip: stored.uplink_ip.parse()?,
            debugger_endpoint: SocketAddrV4::new(stored.debugger_ip.parse()?, stored.debugger_port),
            rebind_quiet: Duration::from_secs(5),
            max_runtime: max_runtime_seconds.map(Duration::from_secs),
        };
        self.store.update_branch_kdnet_relay_runtime(
            project,
            &stored.branch_id,
            KdnetRelayRuntimeUpdate {
                relay_state: "STARTING",
                last_target_endpoint: None,
                target_to_debugger_packets: 0,
                debugger_to_target_packets: 0,
                dropped_packets: 0,
            },
        )?;
        let run_result = run_kdnet_relay(&config, |checkpoint| {
            self.store.update_branch_kdnet_relay_runtime(
                project,
                &stored.branch_id,
                KdnetRelayRuntimeUpdate {
                    relay_state: checkpoint.state,
                    last_target_endpoint: checkpoint
                        .target_endpoint
                        .map(|endpoint| endpoint.to_string())
                        .as_deref(),
                    target_to_debugger_packets: checkpoint.target_to_debugger_packets,
                    debugger_to_target_packets: checkpoint.debugger_to_target_packets,
                    dropped_packets: checkpoint.dropped_packets,
                },
            )?;
            Ok(())
        });
        let stats = match run_result {
            Ok(stats) => stats,
            Err(error) => {
                self.store.update_branch_kdnet_relay_runtime(
                    project,
                    &stored.branch_id,
                    KdnetRelayRuntimeUpdate {
                        relay_state: "FAILED",
                        last_target_endpoint: None,
                        target_to_debugger_packets: 0,
                        debugger_to_target_packets: 0,
                        dropped_packets: 0,
                    },
                )?;
                return Err(error);
            }
        };
        Ok(KdnetRelayRunReport {
            project: project.to_owned(),
            branch_id: stored.branch_id,
            stats,
            host_debugger_started: false,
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
            host_debugger_state: branch.host_debugger_state,
            windbg_pid: branch.windbg_pid,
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
        let pipe = branch.debug_pipe.clone();
        let manual_host_command = pipe
            .as_ref()
            .map(|pipe| format!("windbg.exe -k com:pipe,port={pipe},resets=0,reconnect"));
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
            host_elevation_required: true,
            warning: if show_credential {
                "The VM administrator password is intentionally revealed. Do not redirect this output to logs or CI artifacts. WinBranch does not start the host debugger."
            } else {
                "No TCP debugger port or debugger password exists for serial named-pipe mode. Pass --show-credential only when the VM administrator password must be displayed."
            },
        })
    }

    pub fn debug_set_enabled(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        enabled: bool,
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
        self.store.update_native_branch_state(
            project,
            &branch_id,
            NativeBranchState::ConfiguringDebug,
            Some(if enabled {
                "enabling_guest_kernel_debug"
            } else {
                "disabling_guest_kernel_debug"
            }),
            None,
            true,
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
        let pipe_name = format!(r"\\.\pipe\{branch_id}-kd");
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
        self.enforce_host_memory_policy(u64::from(base_spec.vm.memory_mb))?;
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
        let completed_state = if branch.state == NativeBranchState::Ready
            || branch
                .kb_state
                .as_ref()
                .and_then(|state| state.get("status"))
                .and_then(Value::as_str)
                .is_some_and(|status| matches!(status, "VERIFIED" | "NOT_REQUESTED"))
        {
            NativeBranchState::Ready
        } else {
            NativeBranchState::AgentReady
        };
        self.store.update_native_branch_state(
            project,
            &branch_id,
            completed_state,
            Some(if enabled {
                "guest_bcd_uart_debug_enabled_verified"
            } else {
                "guest_bcd_uart_debug_disabled_verified"
            }),
            None,
            true,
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
            host_debugger_state: branch.host_debugger_state,
            windbg_pid: branch.windbg_pid,
        })
    }

    pub fn debug_start(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<DebugProcessReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        if !branch.guest_debug_enabled {
            bail!("guest debug is not enabled for branch {branch_id:?}");
        }
        let pipe_name = branch
            .debug_pipe
            .clone()
            .ok_or_else(|| anyhow!("debug-enabled branch has no stored pipe"))?;
        let log_path = self
            .workspace
            .join("artifacts")
            .join(&branch_id)
            .join("debug")
            .join("windbg.log");
        if let Some(parent) = log_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let running = running_kd_pids()?;
        if let Some(pid) = branch.windbg_pid
            && running.contains(&pid)
        {
            return Ok(DebugProcessReport {
                project: project.to_owned(),
                branch_id,
                state: branch.host_debugger_state,
                pid: Some(pid),
                adopted: false,
                reused: true,
                debugger_path: None,
                pipe_name: Some(pipe_name),
                log_path,
            });
        }
        if !running.is_empty() {
            bail!(
                "unowned kd.exe processes are running ({running:?}); WinBranch will not adopt or stop them"
            );
        }
        if !host_process_is_elevated()? {
            bail!(
                "ENVIRONMENT_BLOCKED: Microsoft requires an elevated debugger for VM serial-pipe kernel debugging; restart the terminal as Administrator"
            );
        }
        let debugger = find_kd_executable()?;
        let transport = format!("com:pipe,port={pipe_name},resets=0,reconnect");
        let mut command = Command::new(&debugger);
        command
            .args([
                "-k",
                &transport,
                "-c",
                "g",
                "-loga",
                &log_path.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        command.creation_flags(0x0800_0000);
        let child = command
            .spawn()
            .with_context(|| format!("failed to start kernel debugger {}", debugger.display()))?;
        let pid = child.id();
        drop(child);
        thread::sleep(Duration::from_secs(2));
        if !running_kd_pids()?.contains(&pid) {
            bail!("kernel debugger process {pid} exited immediately");
        }
        self.store.set_native_branch_host_debugger(
            project,
            &branch_id,
            "WAITING_FOR_TARGET",
            Some(pid),
        )?;
        // Elevated debugger process control is deliberately isolated from the
        // non-elevated VirtualBox control plane.  This command never starts or
        // queries the VM and never claims a kernel connection from a PID or
        // pipe alone.  Run `branch start` separately from a normal terminal.
        let state = "WAITING_FOR_TARGET";
        self.store
            .set_native_branch_host_debugger(project, &branch_id, state, Some(pid))?;
        Ok(DebugProcessReport {
            project: project.to_owned(),
            branch_id,
            state: state.to_owned(),
            pid: Some(pid),
            adopted: false,
            reused: false,
            debugger_path: Some(debugger),
            pipe_name: Some(pipe_name),
            log_path,
        })
    }

    pub fn debug_stop(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<DebugProcessReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let log_path = self
            .workspace
            .join("artifacts")
            .join(&branch_id)
            .join("debug")
            .join("windbg.log");
        let running = running_kd_pids()?;
        let pid = match branch.windbg_pid {
            Some(pid) if running.contains(&pid) => Some(pid),
            Some(_) => None,
            None => None,
        };
        if let Some(pid) = pid {
            stop_owned_kd_process(pid)?;
        }
        self.store
            .set_native_branch_host_debugger(project, &branch_id, "STOPPED", None)?;
        Ok(DebugProcessReport {
            project: project.to_owned(),
            branch_id,
            state: "STOPPED".to_owned(),
            pid: None,
            adopted: false,
            reused: pid.is_none(),
            debugger_path: None,
            pipe_name: branch.debug_pipe,
            log_path,
        })
    }

    pub fn create_base(&self, source: &Path) -> Result<BaseProvisionReport> {
        let loaded = self.load_base_spec(source)?;
        let spec = &loaded.spec;
        let iso = self.resolve_iso(spec)?;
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
            self.enforce_host_memory_policy(u64::from(spec.vm.memory_mb))?;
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
        })
    }

    /// Product-level base creation: configure/start unattended installation,
    /// then wait, verify, shut down, and seal the cold snapshot in one command.
    pub fn create_and_seal_base(&self, source: &Path) -> Result<BaseCreateReport> {
        let provision = self.create_base(source)?;
        let sealed = self.resume_base(source)?;
        Ok(BaseCreateReport { provision, sealed })
    }

    pub fn resume_base(&self, source: &Path) -> Result<BaseResumeReport> {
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
        let iso = self.resolve_iso(spec)?;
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
        // Classic windbg.exe/kd.exe remain a host prerequisite for explicit
        // legacy serial `debug start`; no debugger package is installed in the
        // base guest.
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
            });
        }

        let current_state = backend.machine_state(&vm_uuid)?;
        if current_state.powered_off {
            self.enforce_host_memory_policy(u64::from(spec.vm.memory_mb))?;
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
            self.enforce_host_memory_policy(u64::from(spec.vm.memory_mb))?;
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
        })
    }

    fn stage_current_agent(
        &self,
        backend: &dyn HypervisorBackend,
        authentication: &GuestAuthentication<'_>,
        base_spec: &BaseSpec,
        timeout: Duration,
    ) -> Result<(String, String)> {
        let current_agent = resolve_agent_binary_from_spec(&self.workspace, base_spec)?;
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
            let response = tcp_agent_call(
                transport.host_port,
                &token,
                &tls_material,
                operation,
                args,
                timeout,
            );
            drop(token);
            return response;
        }
        self.agent_service_call_file(backend, authentication, operation, args, timeout)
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
        let directory = self
            .workspace
            .join("state")
            .join("staging")
            .join(&request_id);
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
        while Instant::now() < deadline {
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
                Ok(()) => return read_agent_response(&host_response, &request_id),
                Err(error) => last_error = Some(error),
            }
            thread::sleep(Duration::from_millis(500));
        }
        Err(last_error.unwrap_or_else(|| anyhow!("agent response timed out"))).context(format!(
            "agent operation {operation:?} did not produce a response"
        ))
    }

    fn resolve_branch_id(&self, project: &str, requested: Option<&str>) -> Result<String> {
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

    fn enforce_host_memory_policy(&self, guest_memory_mb: u64) -> Result<Option<HostMemoryInfo>> {
        self.host_memory_reserve_mb
            .map(|reserve_mb| ensure_host_memory_capacity(guest_memory_mb, reserve_mb))
            .transpose()
    }

    fn native_branch_with_project_hint(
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
            self.enforce_host_memory_policy(u64::from(base_spec.vm.memory_mb))?;
            backend.start_machine(machine_id)?;
        } else if !state.running {
            bail!("branch VM is neither PoweredOff nor Running");
        }
        wait_for_guest_additions(backend, machine_id, Duration::from_secs(timeout_seconds))
    }

    fn write_artifact_manifest(
        &self,
        project: &str,
        branch_id: &str,
        branch: &winbranch_state::NativeBranchRecord,
    ) -> Result<PathBuf> {
        let vm_uuid = branch
            .vm_uuid
            .as_deref()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let files = self
            .store
            .artifacts(project, branch_id)?
            .into_iter()
            .filter(|artifact| artifact.relative_path != "manifest.json")
            .collect::<Vec<_>>();
        let path = self
            .workspace
            .join("artifacts")
            .join(branch_id)
            .join("manifest.json");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            &path,
            serde_json::to_vec_pretty(&json!({
                "schema_version": 1,
                "generated_at": Utc::now(),
                "project": project,
                "branch_id": branch_id,
                "source_branch_uuid": vm_uuid,
                "base_vm_uuid": branch.base_vm_uuid,
                "snapshot_uuid": branch.snapshot_uuid,
                "recipe_hash": branch.recipe_hash,
                "kb_state": branch.kb_state,
                "files": files,
            }))?,
        )?;
        let sha256 = sha256_file(&path)?;
        self.store.upsert_artifact(winbranch_state::NewArtifact {
            project_id: project,
            branch_id,
            relative_path: "manifest.json",
            sha256: &sha256,
            size_bytes: fs::metadata(&path)?.len(),
            source_branch_uuid: vm_uuid,
            recipe_hash: &branch.recipe_hash,
        })?;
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

    fn resolve_iso(&self, spec: &BaseSpec) -> Result<IsoResource> {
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
            self.workspace.join(path)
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

fn wait_for_guest_additions(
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

fn host_process_is_elevated() -> Result<bool> {
    let script = "$identity = [Security.Principal.WindowsIdentity]::GetCurrent(); $principal = [Security.Principal.WindowsPrincipal]::new($identity); $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)";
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
        .context("failed to determine whether the host process is elevated")?;
    if !output.status.success() {
        bail!(
            "host elevation probe failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    match String::from_utf8_lossy(&output.stdout)
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "true" => Ok(true),
        "false" => Ok(false),
        value => bail!("host elevation probe returned an unexpected value {value:?}"),
    }
}

fn stop_owned_kd_process(pid: u32) -> Result<()> {
    let output = Command::new("taskkill.exe")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .output()
        .context("failed to execute PID-scoped taskkill for kernel debugger")?;
    if !output.status.success() && running_kd_pids()?.contains(&pid) {
        bail!(
            "failed to stop kernel debugger PID {pid}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn running_kd_pids() -> Result<Vec<u32>> {
    let output = Command::new("tasklist.exe")
        .args(["/FI", "IMAGENAME eq kd.exe", "/FO", "CSV", "/NH"])
        .output()
        .context("failed to query kernel debugger processes")?;
    if !output.status.success() {
        bail!(
            "tasklist failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let body = String::from_utf8_lossy(&output.stdout);
    let mut pids = Vec::new();
    for line in body.lines() {
        let columns = line
            .split(',')
            .map(|value| value.trim().trim_matches('"'))
            .collect::<Vec<_>>();
        if columns
            .first()
            .is_some_and(|name| name.eq_ignore_ascii_case("kd.exe"))
            && let Some(pid) = columns.get(1).and_then(|value| value.parse::<u32>().ok())
        {
            pids.push(pid);
        }
    }
    Ok(pids)
}

fn find_kd_executable() -> Result<PathBuf> {
    let program_files_x86 = std::env::var_os("ProgramFiles(x86)")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
    let debugger_root = program_files_x86
        .join("Windows Kits")
        .join("10")
        .join("Debuggers")
        .join("x64");
    let candidate = debugger_root.join("kd.exe");
    let candidate = fs::canonicalize(&candidate).with_context(|| {
        format!(
            "classic Windows SDK x64 kd.exe was not found at {}",
            candidate.display()
        )
    })?;
    let debugger_root = fs::canonicalize(&debugger_root)?;
    if !candidate.is_file() || candidate.parent() != Some(debugger_root.as_path()) {
        bail!("classic debugger path failed canonical ownership validation");
    }
    Ok(candidate)
}

fn wait_for_powered_off(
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

fn resolve_agent_binary_from_spec(workspace: &Path, spec: &BaseSpec) -> Result<PathBuf> {
    let configured = spec
        .guest_agent
        .host_binary
        .as_ref()
        .ok_or_else(|| anyhow!("guest_agent.host_binary is required"))?;
    let candidates = if configured.is_absolute() {
        vec![configured.clone()]
    } else {
        vec![
            workspace.join(configured),
            workspace.join("recipes").join(configured),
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
        "guest agent binary {:?} could not be resolved relative to the workspace or recipes directory",
        configured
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
        arguments,
        environment_changes: &[],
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
    let response: AgentResponse = serde_json::from_slice(
        &fs::read(path).with_context(|| format!("failed to read {}", path.display()))?,
    )?;
    if response.schema_version != 1 || response.request_id != expected_request_id {
        bail!("agent response protocol identity mismatch");
    }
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

fn tcp_agent_call(
    host_port: u16,
    token: &str,
    tls_material: &AgentTlsMaterial,
    operation: &str,
    args: Value,
    timeout: Duration,
) -> Result<AgentResponse> {
    let request_id = format!("tcp-{}", uuid::Uuid::new_v4().simple());
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host_port);
    let deadline = Instant::now() + timeout;
    let mut replay = false;
    let mut last_sequence = 0_u64;
    loop {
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

fn state_after_collection(previous: NativeBranchState) -> NativeBranchState {
    match previous {
        NativeBranchState::Ready | NativeBranchState::Collecting => NativeBranchState::Ready,
        state => state,
    }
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

fn select_kb_candidate(
    requested_kb: &str,
    identity: &Value,
    candidates: &[Value],
    servicing_stack: bool,
) -> KbCandidateSelection {
    let requested = requested_kb.to_ascii_lowercase();
    let caption = identity
        .get("caption")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let release = identity_release(identity).map(str::to_ascii_lowercase);
    let expected_family = if caption.contains("windows server 2016") {
        Some("windows server 2016")
    } else if caption.contains("windows 10") {
        Some("windows 10")
    } else {
        None
    };
    let mut eligible = Vec::new();
    for candidate in candidates {
        let Some(title) = candidate
            .get("Title")
            .or_else(|| candidate.get("title"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let title_lower = title.to_ascii_lowercase();
        if servicing_stack != title_lower.contains("servicing stack update") {
            continue;
        }
        if !title_lower.contains(&requested)
            || !title_lower.contains("x64")
            || title_lower.contains("arm64")
            || title_lower.contains("x86")
            || title_lower.contains("dynamic cumulative update")
            || title_lower.contains("preview")
            || title_lower.contains(".net")
            || title_lower.contains("enablement package")
        {
            continue;
        }
        let Some(family) = expected_family else {
            continue;
        };
        if !title_lower.contains(family) {
            continue;
        }
        if family == "windows 10"
            && let Some(release) = release.as_deref()
            && !title_lower.contains(&format!("version {release}"))
        {
            continue;
        }
        let products = candidate
            .get("Products")
            .or_else(|| candidate.get("products"))
            .map(value_search_text)
            .unwrap_or_default();
        if !products.is_empty() && !products.contains(family) {
            continue;
        }
        let Some(guid) = candidate
            .get("Guid")
            .or_else(|| candidate.get("guid"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        if uuid::Uuid::parse_str(guid).is_err() {
            continue;
        }
        if eligible.iter().any(|existing: &Value| {
            existing
                .get("Guid")
                .or_else(|| existing.get("guid"))
                .and_then(Value::as_str)
                .is_some_and(|existing_guid| existing_guid.eq_ignore_ascii_case(guid))
        }) {
            continue;
        }
        eligible.push(candidate.clone());
    }
    if eligible.len() == 1 {
        KbCandidateSelection::Selected(eligible.remove(0))
    } else {
        KbCandidateSelection::NeedsUserAction {
            reason: format!(
                "deterministic OS/product/build/architecture filtering produced {} candidates",
                eligible.len()
            ),
            candidates: eligible,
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
    if spec.schema_version != 2 {
        bail!("base spec schema_version must be 2");
    }
    validate_identifier("project", &spec.project)?;
    validate_identifier("base", &spec.base_id)?;
    validate_identifier("credential", &spec.windows.credential_id)?;
    if spec.guest_agent.service_name != "WinBranchAgent" {
        bail!("guest_agent.service_name must be WinBranchAgent");
    }
    if !spec.windows.install_guest_additions {
        bail!("base creation requires Windows Guest Additions installation");
    }
    if !(1..=4).contains(&spec.vm.cpu)
        || !(2048..=4096).contains(&spec.vm.memory_mb)
        || spec.vm.disk_gb != 32
    {
        bail!("base VM limits are cpu 1..=4, memory_mb 2048..=4096, and disk_gb exactly 32");
    }
    if spec.resources.max_running_branches != 1 {
        bail!("resources.max_running_branches must be exactly 1");
    }
    if spec.snapshot_name != "frozen-base" {
        bail!("integration policy requires snapshot_name: frozen-base");
    }
    if spec.iso.id.is_none() && spec.iso.path.is_none() {
        bail!("base spec iso requires id or path");
    }
    Ok(())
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

fn allocate_kdnet_host_only_spec(
    project: &str,
    branch_id: &str,
    existing: &[HostOnlyNetworkState],
) -> Result<HostOnlyNetworkSpec> {
    let occupied: Vec<(u32, u32)> = existing
        .iter()
        .filter_map(|network| {
            Some((
                u32::from(network.host_ip.parse::<Ipv4Addr>().ok()?),
                u32::from(network.network_mask.parse::<Ipv4Addr>().ok()?),
            ))
        })
        .collect();
    let octet = (240u8..=254)
        .find(|octet| {
            let candidate = u32::from(Ipv4Addr::new(192, 168, *octet, 1));
            occupied
                .iter()
                .all(|(address, mask)| address & mask != candidate & mask)
        })
        .ok_or_else(|| anyhow!("no unoccupied WinBranch host-only /24 is available"))?;
    let mut hasher = Sha256::new();
    hasher.update(project.as_bytes());
    hasher.update([0]);
    hasher.update(branch_id.as_bytes());
    let suffix = hex::encode(hasher.finalize());
    Ok(HostOnlyNetworkSpec {
        name: format!("winbranch-kdnet-{}", &suffix[..16]),
        expected_interface_id: None,
        host_ip: format!("192.168.{octet}.1"),
        dhcp_server_ip: format!("192.168.{octet}.2"),
        network_mask: "255.255.255.0".to_owned(),
        lower_ip: format!("192.168.{octet}.100"),
        upper_ip: format!("192.168.{octet}.199"),
    })
}

fn render_kdnet_guest_script(expected_mac: &str, host_only_ip: &str, target_port: u16) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\n$ExpectedMac = '{}'.Replace(':','').Replace('-','').ToUpperInvariant()\n$Adapters = @(Get-CimInstance Win32_NetworkAdapter | Where-Object {{ $PSItem.MACAddress -and $PSItem.PNPDeviceID -and $PSItem.MACAddress.Replace(':','').Replace('-','').ToUpperInvariant() -eq $ExpectedMac }})\nif ($Adapters.Count -ne 1) {{ throw \"expected exactly one NIC2 adapter with MAC $ExpectedMac, found $($Adapters.Count)\" }}\nif (-not (Get-Command Get-PnpDeviceProperty -ErrorAction SilentlyContinue)) {{ throw 'Get-PnpDeviceProperty is required to resolve NIC2 PCI bus parameters' }}\n$InstanceId = $Adapters[0].PNPDeviceID\n$Bus = [uint32](Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_BusNumber').Data\n$Address = [uint32](Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_Address').Data\n$Device = ($Address -shr 16) -band 0xffff\n$Function = $Address -band 0xffff\n$BusParams = \"$Bus.$Device.$Function\"\nif ($BusParams -notmatch '^\\d+\\.\\d+\\.\\d+$') {{ throw \"invalid NIC2 PCI busparams: $BusParams\" }}\nWrite-Output \"WinBranch KDNET NIC2 MAC=$ExpectedMac busparams=$BusParams fixed-point={host_only_ip}:{target_port}\"\n& bcdedit.exe /debug on\nif ($LASTEXITCODE -ne 0) {{ throw \"bcdedit /debug on failed with exit code $LASTEXITCODE\" }}\n& bcdedit.exe /dbgsettings net 'hostip:{host_only_ip}' 'port:{target_port}'\nif ($LASTEXITCODE -ne 0) {{ throw \"bcdedit /dbgsettings net failed with exit code $LASTEXITCODE\" }}\n& bcdedit.exe /set '{{dbgsettings}}' busparams $BusParams\nif ($LASTEXITCODE -ne 0) {{ throw \"bcdedit busparams failed with exit code $LASTEXITCODE\" }}\n& bcdedit.exe /dbgsettings\nif ($LASTEXITCODE -ne 0) {{ throw \"bcdedit /dbgsettings verification failed with exit code $LASTEXITCODE\" }}\nWrite-Output 'KDNET changed boot configuration. Use WinBranch branch stop/start; this script intentionally does not reboot.'\n",
        expected_mac
    )
}

fn resolve_kdnet_script_output(
    workspace: &Path,
    project: &str,
    branch_id: &str,
    requested: Option<&Path>,
) -> Result<PathBuf> {
    validate_identifier("project", project)?;
    validate_identifier("branch", branch_id)?;
    let candidate = requested.map_or_else(
        || {
            workspace
                .join("diagnostics")
                .join(format!("kdnet-{project}-{branch_id}.ps1"))
        },
        |path| {
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                workspace.join(path)
            }
        },
    );
    if !candidate
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("ps1"))
    {
        bail!("KDNET script output must have a .ps1 extension");
    }
    let file_name = candidate
        .file_name()
        .ok_or_else(|| anyhow!("KDNET script output has no file name"))?;
    let parent = candidate
        .parent()
        .ok_or_else(|| anyhow!("KDNET script output has no parent directory"))?;
    fs::create_dir_all(parent)?;
    let workspace = fs::canonicalize(workspace)?;
    let parent = fs::canonicalize(parent)?;
    if !parent.starts_with(&workspace) {
        bail!("KDNET script output must remain inside the WinBranch workspace");
    }
    let output = parent.join(file_name);
    ensure_host_existing_ancestors_no_reparse(&output)?;
    Ok(output)
}

fn write_verified_kdnet_script(
    output: &Path,
    body: &[u8],
    overwrite: bool,
) -> Result<KdnetGuestScriptFile> {
    let mut hasher = Sha256::new();
    hasher.update(body);
    let expected_sha256 = hex::encode(hasher.finalize());
    match fs::symlink_metadata(output) {
        Ok(metadata) => {
            reject_host_reparse(output, &metadata)?;
            if !metadata.is_file() {
                bail!(
                    "KDNET script output is not a regular file: {}",
                    output.display()
                );
            }
            let actual_sha256 = sha256_file(output)?;
            if actual_sha256.eq_ignore_ascii_case(&expected_sha256) {
                return Ok(KdnetGuestScriptFile {
                    path: output.to_path_buf(),
                    size_bytes: metadata.len(),
                    sha256: actual_sha256,
                    reused: true,
                    overwritten: false,
                });
            }
            if !overwrite {
                bail!(
                    "KDNET_SCRIPT_DRIFTED: {} exists with SHA-256 {}; expected {}. Pass --overwrite-script only after reviewing the file",
                    output.display(),
                    actual_sha256,
                    expected_sha256
                );
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let parent = output
        .parent()
        .ok_or_else(|| anyhow!("KDNET script output has no parent"))?;
    let temporary = parent.join(format!(
        ".winbranch-kdnet-script-{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    write_new_file(&temporary, body)?;
    let overwritten = output.exists();
    let backup = if overwritten {
        let backup = parent.join(format!(
            ".winbranch-kdnet-script-backup-{}.tmp",
            uuid::Uuid::new_v4().simple()
        ));
        fs::rename(output, &backup)?;
        Some(backup)
    } else {
        None
    };
    if let Err(error) = fs::rename(&temporary, output) {
        if let Some(backup) = backup.as_ref() {
            let _ = fs::rename(backup, output);
        }
        let _ = fs::remove_file(&temporary);
        return Err(error)
            .with_context(|| format!("failed to commit KDNET script {}", output.display()));
    }
    if let Some(backup) = backup {
        fs::remove_file(backup)?;
    }
    let actual_sha256 = sha256_file(output)?;
    if !actual_sha256.eq_ignore_ascii_case(&expected_sha256) {
        bail!("written KDNET script failed SHA-256 verification");
    }
    Ok(KdnetGuestScriptFile {
        path: output.to_path_buf(),
        size_bytes: fs::metadata(output)?.len(),
        sha256: actual_sha256,
        reused: false,
        overwritten,
    })
}

fn route_local_ipv4(debugger_ip: Ipv4Addr, debugger_port: u16) -> Result<Ipv4Addr> {
    let probe = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .context("failed to create debugger route probe")?;
    probe
        .connect(SocketAddrV4::new(debugger_ip, debugger_port))
        .context("no IPv4 route exists to the configured debugger endpoint")?;
    match probe.local_addr()? {
        SocketAddr::V4(endpoint) if !endpoint.ip().is_unspecified() => Ok(*endpoint.ip()),
        _ => bail!("debugger route did not select a concrete IPv4 uplink"),
    }
}

fn validate_kdnet_key(key: &str) -> Result<()> {
    let groups = key.split('.').collect::<Vec<_>>();
    if groups.len() != 4
        || groups
            .iter()
            .any(|group| group.is_empty() || group.len() > 13)
        || groups
            .iter()
            .flat_map(|group| group.bytes())
            .any(|byte| !byte.is_ascii_lowercase() && !byte.is_ascii_digit())
    {
        bail!(
            "invalid KDNET key: expected four dot-separated groups of 1..=13 lowercase base-36 characters"
        );
    }
    Ok(())
}

fn ipv4_in_range(address: Ipv4Addr, lower: &str, upper: &str) -> Result<bool> {
    let lower: Ipv4Addr = lower.parse().context("invalid lower IPv4 range")?;
    let upper: Ipv4Addr = upper.parse().context("invalid upper IPv4 range")?;
    Ok(lower <= address && address <= upper)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn successful_collection_recovers_interrupted_collecting_state() {
        assert_eq!(
            state_after_collection(NativeBranchState::Collecting),
            NativeBranchState::Ready
        );
        assert_eq!(
            state_after_collection(NativeBranchState::Ready),
            NativeBranchState::Ready
        );
        assert_eq!(
            state_after_collection(NativeBranchState::Drifted),
            NativeBranchState::Drifted
        );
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
    fn host_memory_admission_is_opt_in_for_every_vm_start_path() {
        let source = include_str!("native.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        assert_eq!(
            production.matches("ensure_host_memory_capacity(").count(),
            2,
            "only the policy wrapper and capacity function definition may call the probe"
        );
        assert!(
            production.matches("enforce_host_memory_policy(").count() >= 10,
            "every existing VM start path must use the optional policy wrapper"
        );
    }

    #[test]
    fn kdnet_status_exposes_nic2_and_owned_dhcp_drift() {
        let source = include_str!("native.rs");
        let start = source.find("pub fn kdnet_status").unwrap();
        let end = source[start..]
            .find("pub fn run_prepared_kdnet_relay")
            .map(|offset| start + offset)
            .unwrap();
        let implementation = &source[start..end];
        assert!(implementation.contains("secondary_unchanged"));
        assert!(implementation.contains("host_network_unchanged"));
        assert!(implementation.contains("network.dhcp_enabled"));
        assert!(implementation.contains("network.dhcp_server_ip"));
        assert!(implementation.contains("network.lower_ip"));
        assert!(implementation.contains("network.upper_ip"));
    }

    #[test]
    fn kdnet_key_format_matches_the_documented_four_base36_groups() {
        assert!(validate_kdnet_key("m94cdr7mkd1g.2kr136s4s2gjn.g4fjk4arnn69.zjgk4tc396li").is_ok());
        assert!(validate_kdnet_key("too.few.groups").is_err());
        assert!(validate_kdnet_key("UPPERCASE.2kr136s4s2gjn.g4fjk4arnn69.zjgk4tc396li").is_err());
        assert!(
            validate_kdnet_key("group-with-dash.2kr136s4s2gjn.g4fjk4arnn69.zjgk4tc396li").is_err()
        );
    }

    #[test]
    fn kdnet_guest_script_uses_only_the_branch_powershell_bcdedit_subset() {
        let script = render_kdnet_guest_script("080027120212", "192.168.240.1", 50_001);
        assert!(script.contains("$PSItem.MACAddress"));
        assert!(!script.contains("$_.MACAddress"));
        assert!(!script.contains("$*.MACAddress"));
        assert!(script.contains("bcdedit.exe /debug on"));
        assert!(script.contains("bcdedit.exe /dbgsettings net"));
        assert!(script.contains("bcdedit.exe /set '{dbgsettings}' busparams $BusParams"));
        assert!(!script.contains("kdnet.exe"));
        assert!(!script.contains("shutdown.exe"));
    }

    #[test]
    fn kdnet_script_generation_is_hash_idempotent_and_never_silently_overwrites() {
        let workspace = tempfile::tempdir().unwrap();
        let output = resolve_kdnet_script_output(
            workspace.path(),
            "lab",
            "branch-1",
            Some(Path::new("diagnostics/kdnet.ps1")),
        )
        .unwrap();
        let first = write_verified_kdnet_script(&output, b"safe-script", false).unwrap();
        assert!(!first.reused);
        assert!(!first.overwritten);
        let reused = write_verified_kdnet_script(&output, b"safe-script", false).unwrap();
        assert!(reused.reused);
        assert!(write_verified_kdnet_script(&output, b"different", false).is_err());
        let overwritten = write_verified_kdnet_script(&output, b"different", true).unwrap();
        assert!(!overwritten.reused);
        assert!(overwritten.overwritten);
        assert_eq!(fs::read(output).unwrap(), b"different");
    }

    #[test]
    fn elevated_debugger_process_path_never_initializes_or_controls_virtualbox() {
        let source = include_str!("native.rs");
        let start = source.find("pub fn debug_start").unwrap();
        let end = source[start..]
            .find("pub fn debug_stop")
            .map(|offset| start + offset)
            .unwrap();
        let implementation = &source[start..end];
        assert!(implementation.contains("host_process_is_elevated"));
        assert!(implementation.contains("WAITING_FOR_TARGET"));
        assert!(!implementation.contains("backend_factory"));
        assert!(!implementation.contains("start_machine"));
        assert!(!implementation.contains("machine_state"));
        assert!(!implementation.contains("serial_port_state"));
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
}
