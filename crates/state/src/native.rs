use super::{ResourceBusy, StateError, StateStore, parse_date};
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fmt,
    path::PathBuf,
    str::FromStr,
    sync::mpsc::{self, RecvTimeoutError, Sender},
    thread::{self, JoinHandle},
    time::Duration,
};
use uuid::Uuid;
use winbranch_domain::{BaseState, NativeBranchState, content_hash};

pub(crate) const MIGRATION_2: &str = r#"
CREATE TABLE IF NOT EXISTS iso_resources (
    iso_id TEXT PRIMARY KEY,
    canonical_path TEXT NOT NULL UNIQUE,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    os_type_id TEXT,
    os_version TEXT,
    os_flavor TEXT,
    languages TEXT,
    hints TEXT,
    unattended_supported INTEGER,
    images_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS credential_refs (
    credential_id TEXT PRIMARY KEY,
    store_target TEXT NOT NULL UNIQUE,
    username TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS base_resources_v2 (
    project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    base_id TEXT NOT NULL,
    spec_hash TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    state TEXT NOT NULL,
    vm_name TEXT NOT NULL,
    vm_uuid TEXT,
    medium_uuid TEXT,
    medium_path TEXT,
    snapshot_name TEXT NOT NULL,
    snapshot_uuid TEXT,
    iso_id TEXT NOT NULL REFERENCES iso_resources(iso_id) ON DELETE RESTRICT,
    iso_sha256 TEXT NOT NULL,
    ownership_marker TEXT NOT NULL,
    sealed INTEGER NOT NULL DEFAULT 0,
    os_identity_json TEXT,
    guest_additions_version TEXT,
    agent_version TEXT,
    last_verified_step TEXT,
    last_error TEXT,
    retryable INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(project_id, base_id),
    UNIQUE(vm_uuid),
    UNIQUE(snapshot_uuid)
);

CREATE TABLE IF NOT EXISTS branch_resources_v2 (
    project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    branch_id TEXT NOT NULL,
    base_id TEXT NOT NULL,
    clone_name TEXT NOT NULL,
    recipe_hash TEXT NOT NULL,
    kb_number TEXT,
    state TEXT NOT NULL,
    vm_uuid TEXT,
    base_vm_uuid TEXT,
    snapshot_uuid TEXT,
    root_medium_uuid TEXT,
    differencing_medium_uuid TEXT,
    mac_address TEXT,
    guest_debug_enabled INTEGER NOT NULL DEFAULT 0,
    host_debugger_state TEXT NOT NULL DEFAULT 'STOPPED',
    debug_pipe TEXT,
    windbg_pid INTEGER,
    agent_identity_json TEXT,
    kb_state_json TEXT,
    last_verified_step TEXT,
    last_error TEXT,
    retryable INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(project_id, branch_id),
    UNIQUE(project_id, clone_name),
    UNIQUE(vm_uuid),
    FOREIGN KEY(project_id, base_id) REFERENCES base_resources_v2(project_id, base_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS project_cursors (
    project_id TEXT PRIMARY KEY REFERENCES projects(project_id) ON DELETE CASCADE,
    branch_id TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS integration_runs (
    run_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    status TEXT NOT NULL,
    environment_json TEXT NOT NULL,
    result_json TEXT,
    report_path TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT
);

PRAGMA user_version = 2;
"#;

pub(crate) const MIGRATION_3: &str = r#"
ALTER TABLE base_resources_v2 ADD COLUMN spec_source_path TEXT;
PRAGMA user_version = 3;
"#;

pub(crate) const MIGRATION_4: &str = r#"
PRAGMA user_version = 4;
"#;

pub(crate) const MIGRATION_5: &str = r#"
CREATE TABLE IF NOT EXISTS branch_agent_transports (
    project_id TEXT NOT NULL,
    branch_id TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    host_ip TEXT NOT NULL,
    host_port INTEGER NOT NULL,
    guest_port INTEGER NOT NULL,
    nat_rule_name TEXT NOT NULL,
    firewall_rule_name TEXT NOT NULL,
    token_credential_id TEXT NOT NULL,
    encrypted INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(project_id, branch_id),
    UNIQUE(host_ip, host_port),
    FOREIGN KEY(project_id, branch_id) REFERENCES branch_resources_v2(project_id, branch_id) ON DELETE CASCADE
);

PRAGMA user_version = 5;
"#;

pub(crate) const MIGRATION_6: &str = r#"
CREATE TABLE IF NOT EXISTS plaintext_credentials (
    credential_kind TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    username TEXT,
    secret TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(credential_kind, credential_id)
);

PRAGMA user_version = 6;
"#;

pub(crate) const MIGRATION_7: &str = r#"
ALTER TABLE branch_agent_transports ADD COLUMN tls_server_name TEXT NOT NULL DEFAULT '';
ALTER TABLE branch_agent_transports ADD COLUMN ca_certificate_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE branch_agent_transports ADD COLUMN client_certificate_sha256 TEXT NOT NULL DEFAULT '';

PRAGMA user_version = 7;
"#;

pub(crate) const MIGRATION_8: &str = r#"
PRAGMA user_version = 8;
"#;

pub(crate) const MIGRATION_9: &str = r#"
CREATE TABLE IF NOT EXISTS host_execution_contexts (
    scope TEXT PRIMARY KEY,
    user_sid TEXT NOT NULL,
    username TEXT NOT NULL,
    integrity_level TEXT NOT NULL,
    elevated INTEGER NOT NULL CHECK(elevated IN (0, 1)),
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

PRAGMA user_version = 9;
"#;

pub(crate) const MIGRATION_10: &str = r#"
PRAGMA user_version = 10;
"#;

pub(crate) const MIGRATION_11: &str = r#"
DROP TABLE IF EXISTS base_classic_debug_tools;
DROP TABLE IF EXISTS host_network_resources;
DROP TABLE IF EXISTS branch_kdnet_relays;
PRAGMA user_version = 11;
"#;

pub(crate) const MIGRATION_12: &str = r#"
ALTER TABLE tasks ADD COLUMN previous_lifecycle TEXT;
ALTER TABLE tasks ADD COLUMN checkpoint TEXT;
ALTER TABLE tasks ADD COLUMN heartbeat_at TEXT;
ALTER TABLE tasks ADD COLUMN owner_pid INTEGER;
ALTER TABLE tasks ADD COLUMN safe_state TEXT;
ALTER TABLE tasks ADD COLUMN cancellable INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN error_message TEXT;
ALTER TABLE tasks ADD COLUMN next_actions_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE tasks ADD COLUMN updated_at TEXT;

UPDATE tasks
SET checkpoint=COALESCE(checkpoint, 'legacy_record'),
    heartbeat_at=COALESCE(heartbeat_at, started_at),
    safe_state=COALESCE(safe_state, 'UNKNOWN_LEGACY_STATE'),
    updated_at=COALESCE(updated_at, finished_at, started_at);

ALTER TABLE resource_locks RENAME TO resource_locks_v1;

CREATE TABLE resource_locks (
    resource_key TEXT PRIMARY KEY,
    operation_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    owner_pid INTEGER NOT NULL,
    acquired_at TEXT NOT NULL,
    heartbeat_at TEXT NOT NULL
);

INSERT OR IGNORE INTO tasks(
    task_id,project_id,branch_id,operation,status,attempt,request_json,response_json,
    error_code,retryable,started_at,finished_at,previous_lifecycle,checkpoint,
    heartbeat_at,owner_pid,safe_state,cancellable,error_message,next_actions_json,updated_at
)
SELECT
    'legacy-lock:' || lower(hex(resource_key)),
    '__legacy__',
    NULL,
    'legacy_resource_lock',
    'INTERRUPTED',
    1,
    '{}',
    NULL,
    'LEGACY_RESOURCE_LOCK',
    0,
    acquired_at,
    NULL,
    NULL,
    'legacy_lock_migration',
    acquired_at,
    0,
    'UNKNOWN_LEGACY_STATE',
    0,
    'Legacy resource lock owner: ' || owner,
    '["inspect the legacy lock and operation record before recovery"]',
    acquired_at
FROM resource_locks_v1;

INSERT INTO resource_locks(resource_key,operation_id,owner_pid,acquired_at,heartbeat_at)
SELECT
    resource_key,
    'legacy-lock:' || lower(hex(resource_key)),
    0,
    acquired_at,
    acquired_at
FROM resource_locks_v1;

DROP TABLE resource_locks_v1;

CREATE INDEX IF NOT EXISTS idx_tasks_project_started
ON tasks(project_id, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_tasks_status_heartbeat
ON tasks(status, heartbeat_at);

CREATE INDEX IF NOT EXISTS idx_resource_locks_operation
ON resource_locks(operation_id);

PRAGMA user_version = 12;
"#;

pub(crate) const MIGRATION_13: &str = r#"
ALTER TABLE tasks ADD COLUMN owner_process_started_at INTEGER;
ALTER TABLE tasks ADD COLUMN owner_user_sid TEXT;
PRAGMA user_version = 13;
"#;

pub(crate) const MIGRATION_16: &str = r#"
CREATE TABLE IF NOT EXISTS workspace_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

PRAGMA user_version = 16;
"#;

pub(crate) const MIGRATION_18: &str = r#"
CREATE TABLE IF NOT EXISTS payloads (
    payload_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    branch_id TEXT NOT NULL,
    branch_instance_id TEXT NOT NULL REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    materialization_id TEXT NOT NULL REFERENCES branch_materializations(materialization_id) ON DELETE RESTRICT,
    display_name TEXT NOT NULL,
    host_source_path TEXT NOT NULL,
    guest_root TEXT NOT NULL,
    entry_relative_path TEXT NOT NULL,
    entry_guest_path TEXT NOT NULL,
    entry_sha256 TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    total_size_bytes INTEGER NOT NULL CHECK(total_size_bytes >= 0),
    file_count INTEGER NOT NULL CHECK(file_count >= 1),
    status TEXT NOT NULL CHECK(status IN ('STAGED','STALE','DELETED')),
    created_operation_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_payloads_instance_created
ON payloads(branch_instance_id, created_at DESC, payload_id DESC);

CREATE INDEX IF NOT EXISTS idx_payloads_materialization
ON payloads(materialization_id, status);

CREATE TABLE IF NOT EXISTS payload_runs (
    run_id TEXT PRIMARY KEY,
    payload_id TEXT NOT NULL REFERENCES payloads(payload_id) ON DELETE RESTRICT,
    project_id TEXT NOT NULL,
    branch_id TEXT NOT NULL,
    branch_instance_id TEXT NOT NULL REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    materialization_id TEXT NOT NULL REFERENCES branch_materializations(materialization_id) ON DELETE RESTRICT,
    execution_profile TEXT NOT NULL CHECK(execution_profile IN ('RESTRICTED','UNRESTRICTED_USER','UNRESTRICTED_SYSTEM')),
    argv_json TEXT NOT NULL,
    timeout_seconds INTEGER NOT NULL CHECK(timeout_seconds BETWEEN 1 AND 86400),
    plan_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('RUNNING','EXITED','TIMED_OUT','CONTROL_LOST','FAILED')),
    termination_kind TEXT,
    exit_code INTEGER,
    result_json TEXT,
    receipt_id TEXT,
    created_operation_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_payload_runs_payload_created
ON payload_runs(payload_id, created_at DESC, run_id DESC);

PRAGMA user_version = 18;
"#;

pub(crate) const MIGRATION_19: &str = r#"
CREATE TABLE payload_runs_v19 (
    run_id TEXT PRIMARY KEY,
    payload_id TEXT NOT NULL REFERENCES payloads(payload_id) ON DELETE RESTRICT,
    project_id TEXT NOT NULL,
    branch_id TEXT NOT NULL,
    branch_instance_id TEXT NOT NULL REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    materialization_id TEXT NOT NULL REFERENCES branch_materializations(materialization_id) ON DELETE RESTRICT,
    execution_profile TEXT NOT NULL CHECK(execution_profile IN ('RESTRICTED','UNRESTRICTED_USER','UNRESTRICTED_SYSTEM')),
    argv_json TEXT NOT NULL,
    timeout_seconds INTEGER NOT NULL CHECK(timeout_seconds BETWEEN 1 AND 86400),
    plan_hash TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    agent_request_id TEXT,
    process_id INTEGER,
    status TEXT NOT NULL CHECK(status IN ('RUNNING','EXITED','TIMED_OUT','CONTROL_LOST','CANCELED','FAILED')),
    termination_kind TEXT,
    exit_code INTEGER,
    result_json TEXT,
    receipt_id TEXT,
    created_operation_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT
);

INSERT INTO payload_runs_v19(
    run_id,payload_id,project_id,branch_id,branch_instance_id,materialization_id,
    execution_profile,argv_json,timeout_seconds,plan_hash,plan_json,agent_request_id,
    process_id,status,termination_kind,exit_code,result_json,receipt_id,
    created_operation_id,created_at,started_at,finished_at
)
SELECT
    run_id,payload_id,project_id,branch_id,branch_instance_id,materialization_id,
    execution_profile,argv_json,timeout_seconds,plan_hash,'{}',NULL,NULL,status,
    termination_kind,exit_code,result_json,receipt_id,created_operation_id,
    created_at,started_at,finished_at
FROM payload_runs;

DROP TABLE payload_runs;
ALTER TABLE payload_runs_v19 RENAME TO payload_runs;

CREATE INDEX idx_payload_runs_payload_created
ON payload_runs(payload_id, created_at DESC, run_id DESC);

CREATE INDEX idx_payload_runs_operation
ON payload_runs(created_operation_id);

PRAGMA user_version = 19;
"#;

pub(crate) const MIGRATION_20: &str = r#"
CREATE TABLE IF NOT EXISTS operation_idempotency (
    idempotency_key TEXT PRIMARY KEY,
    request_sha256 TEXT NOT NULL,
    operation_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_operation_idempotency_operation
ON operation_idempotency(operation_id);

CREATE TABLE IF NOT EXISTS daemon_leases (
    lease_name TEXT PRIMARY KEY,
    daemon_epoch TEXT NOT NULL,
    worker_epoch TEXT NOT NULL,
    owner_pid INTEGER NOT NULL,
    owner_user_sid TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('STARTING','READY','DRAINING','STOPPED','FAILED')),
    started_at TEXT NOT NULL,
    heartbeat_at TEXT NOT NULL
);

PRAGMA user_version = 20;
"#;

pub(crate) const MIGRATION_21: &str = r#"
CREATE TABLE IF NOT EXISTS api_plan_issuances (
    plan_hash TEXT NOT NULL,
    scope TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY(plan_hash, scope)
);

CREATE INDEX IF NOT EXISTS idx_api_plan_issuances_expiry
ON api_plan_issuances(expires_at);

PRAGMA user_version = 21;
"#;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationStatus {
    Pending,
    Running,
    CancelRequested,
    Succeeded,
    Failed,
    Interrupted,
}

impl fmt::Display for OperationStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", format!("{self:?}").to_ascii_uppercase())
    }
}

impl FromStr for OperationStatus {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let compact = value.replace('_', "").to_ascii_uppercase();
        match compact.as_str() {
            "PENDING" => Ok(Self::Pending),
            "RUNNING" => Ok(Self::Running),
            "CANCELREQUESTED" => Ok(Self::CancelRequested),
            "SUCCEEDED" => Ok(Self::Succeeded),
            "FAILED" => Ok(Self::Failed),
            "INTERRUPTED" => Ok(Self::Interrupted),
            _ => Err(format!("unknown operation status {value:?}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OperationRecord {
    pub operation_id: String,
    pub project_id: String,
    pub branch_id: Option<String>,
    pub operation: String,
    pub status: OperationStatus,
    pub attempt: u32,
    pub request: Value,
    pub response: Option<Value>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub retryable: bool,
    pub previous_lifecycle: Option<String>,
    pub checkpoint: String,
    pub heartbeat_at: DateTime<Utc>,
    pub owner_pid: Option<u32>,
    pub owner_process_started_at: Option<u64>,
    pub owner_user_sid: Option<String>,
    pub safe_state: String,
    pub cancellable: bool,
    pub next_actions: Value,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct NewOperation<'a> {
    pub project_id: &'a str,
    pub branch_id: Option<&'a str>,
    pub operation: &'a str,
    pub request: &'a Value,
    pub previous_lifecycle: Option<&'a str>,
    pub checkpoint: &'a str,
    pub owner_pid: u32,
    pub owner_process_started_at: Option<u64>,
    pub owner_user_sid: Option<&'a str>,
    pub safe_state: &'a str,
    pub cancellable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceLockRecord {
    pub resource_key: String,
    pub operation_id: String,
    pub owner_pid: u32,
    pub acquired_at: DateTime<Utc>,
    pub heartbeat_at: DateTime<Utc>,
}

pub struct OperationSession<'a> {
    store: &'a StateStore,
    operation: OperationRecord,
    heartbeat: Option<OperationHeartbeat>,
    finished: bool,
}

pub enum OperationAdmission<'a> {
    Started(OperationSession<'a>),
    Replayed(OperationRecord),
}

enum AdmittedOperation {
    Started(OperationRecord),
    Replayed(OperationRecord),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonLeaseRecord {
    pub lease_name: String,
    pub daemon_epoch: String,
    pub worker_epoch: String,
    pub owner_pid: u32,
    pub owner_user_sid: String,
    pub status: String,
    pub started_at: DateTime<Utc>,
    pub heartbeat_at: DateTime<Utc>,
}

struct OperationHeartbeat {
    stop: Sender<()>,
    worker: Option<JoinHandle<()>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsoResource {
    pub iso_id: String,
    pub canonical_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub os_type_id: Option<String>,
    pub os_version: Option<String>,
    pub os_flavor: Option<String>,
    pub languages: Option<String>,
    pub hints: Option<String>,
    pub unattended_supported: Option<bool>,
    pub images: Value,
    pub status: String,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct IsoFingerprint<'a> {
    pub canonical_path: &'a str,
    pub size_bytes: u64,
    pub sha256: &'a str,
    pub os_type_id: Option<&'a str>,
    pub os_version: Option<&'a str>,
    pub os_flavor: Option<&'a str>,
    pub languages: Option<&'a str>,
    pub hints: Option<&'a str>,
    pub unattended_supported: Option<bool>,
    pub images: &'a Value,
    pub status: &'a str,
    pub last_error: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NativeBaseRecord {
    pub project_id: String,
    pub base_id: String,
    pub spec_hash: String,
    pub spec: Value,
    pub spec_source_path: Option<String>,
    pub state: BaseState,
    pub vm_name: String,
    pub vm_uuid: Option<String>,
    pub medium_uuid: Option<String>,
    pub medium_path: Option<String>,
    pub snapshot_name: String,
    pub snapshot_uuid: Option<String>,
    pub iso_id: String,
    pub iso_sha256: String,
    pub ownership_marker: String,
    pub sealed: bool,
    pub os_identity: Option<Value>,
    pub guest_additions_version: Option<String>,
    pub agent_version: Option<String>,
    pub last_verified_step: Option<String>,
    pub last_error: Option<String>,
    pub retryable: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewNativeBase<'a> {
    pub project_id: &'a str,
    pub base_id: &'a str,
    pub spec_hash: &'a str,
    pub spec: &'a Value,
    pub spec_source_path: &'a str,
    pub vm_name: &'a str,
    pub snapshot_name: &'a str,
    pub iso_id: &'a str,
    pub iso_sha256: &'a str,
    pub ownership_marker: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NativeBranchRecord {
    pub project_id: String,
    pub branch_id: String,
    pub base_id: String,
    pub clone_name: String,
    pub recipe_hash: String,
    pub kb_number: Option<String>,
    pub state: NativeBranchState,
    pub vm_uuid: Option<String>,
    pub base_vm_uuid: Option<String>,
    pub snapshot_uuid: Option<String>,
    pub root_medium_uuid: Option<String>,
    pub differencing_medium_uuid: Option<String>,
    pub mac_address: Option<String>,
    pub guest_debug_enabled: bool,
    /// Inert compatibility value written by releases that managed a host debugger process.
    #[serde(skip_serializing)]
    pub legacy_host_debugger_state: String,
    pub debug_pipe: Option<String>,
    /// Inert compatibility PID; current code never trusts, probes, or mutates it.
    #[serde(skip_serializing)]
    pub legacy_windbg_pid: Option<u32>,
    pub agent_identity: Option<Value>,
    pub kb_state: Option<Value>,
    pub last_verified_step: Option<String>,
    pub last_error: Option<String>,
    pub retryable: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewNativeBranch<'a> {
    pub project_id: &'a str,
    pub branch_id: &'a str,
    pub base_id: &'a str,
    pub clone_name: &'a str,
    pub recipe_hash: &'a str,
    pub kb_number: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchAgentTransportRecord {
    pub project_id: String,
    pub branch_id: String,
    pub enabled: bool,
    pub host_ip: String,
    pub host_port: u16,
    pub guest_port: u16,
    pub nat_rule_name: String,
    pub firewall_rule_name: String,
    pub token_credential_id: String,
    pub encrypted: bool,
    pub tls_server_name: String,
    pub ca_certificate_sha256: String,
    pub client_certificate_sha256: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaintextCredentialRecord {
    pub credential_kind: String,
    pub credential_id: String,
    pub username: Option<String>,
    pub secret: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostExecutionContextRecord {
    pub scope: String,
    pub user_sid: String,
    pub username: String,
    pub integrity_level: String,
    pub elevated: bool,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PayloadRecord {
    pub payload_id: String,
    pub project_id: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub materialization_id: String,
    pub display_name: String,
    pub host_source_path: PathBuf,
    pub guest_root: String,
    pub entry_relative_path: String,
    pub entry_guest_path: String,
    pub entry_sha256: String,
    pub manifest: Value,
    pub manifest_sha256: String,
    pub total_size_bytes: u64,
    pub file_count: u64,
    pub status: String,
    pub created_operation_id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewPayload<'a> {
    pub payload_id: &'a str,
    pub project_id: &'a str,
    pub branch_id: &'a str,
    pub branch_instance_id: &'a str,
    pub materialization_id: &'a str,
    pub display_name: &'a str,
    pub host_source_path: &'a str,
    pub guest_root: &'a str,
    pub entry_relative_path: &'a str,
    pub entry_guest_path: &'a str,
    pub entry_sha256: &'a str,
    pub manifest: &'a Value,
    pub manifest_sha256: &'a str,
    pub total_size_bytes: u64,
    pub file_count: u64,
    pub created_operation_id: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PayloadRunRecord {
    pub run_id: String,
    pub payload_id: String,
    pub project_id: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub materialization_id: String,
    pub execution_profile: String,
    pub argv: Value,
    pub timeout_seconds: u64,
    pub plan_hash: String,
    pub plan: Value,
    pub agent_request_id: Option<String>,
    pub process_id: Option<u32>,
    pub status: String,
    pub termination_kind: Option<String>,
    pub exit_code: Option<u32>,
    pub result: Option<Value>,
    pub receipt_id: Option<String>,
    pub created_operation_id: String,
    pub created_at: DateTime<Utc>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct NewPayloadRun<'a> {
    pub run_id: &'a str,
    pub payload_id: &'a str,
    pub project_id: &'a str,
    pub branch_id: &'a str,
    pub branch_instance_id: &'a str,
    pub materialization_id: &'a str,
    pub execution_profile: &'a str,
    pub argv: &'a Value,
    pub timeout_seconds: u64,
    pub plan_hash: &'a str,
    pub plan: &'a Value,
    pub agent_request_id: Option<&'a str>,
    pub created_operation_id: &'a str,
}

impl StateStore {
    pub fn claim_daemon_lease(
        &self,
        lease_name: &str,
        daemon_epoch: &str,
        worker_epoch: &str,
        owner_pid: u32,
        owner_user_sid: &str,
    ) -> Result<DaemonLeaseRecord, StateError> {
        let now = Utc::now().to_rfc3339();
        let transaction = self.connection.unchecked_transaction()?;
        let existing = transaction
            .query_row(
                "SELECT lease_name,daemon_epoch,worker_epoch,owner_pid,owner_user_sid,status,started_at,heartbeat_at FROM daemon_leases WHERE lease_name=?1",
                [lease_name],
                map_daemon_lease,
            )
            .optional()?;
        // The process-wide named mutex is the live ownership authority. A row
        // left by a killed process is deliberately replaced during startup so
        // the new daemon epoch can identify orphaned work instead of wedging
        // every future launch behind stale SQLite state.
        let _previous = existing;
        transaction.execute(
            "INSERT INTO daemon_leases(lease_name,daemon_epoch,worker_epoch,owner_pid,owner_user_sid,status,started_at,heartbeat_at) VALUES(?1,?2,?3,?4,?5,'STARTING',?6,?6) ON CONFLICT(lease_name) DO UPDATE SET daemon_epoch=excluded.daemon_epoch,worker_epoch=excluded.worker_epoch,owner_pid=excluded.owner_pid,owner_user_sid=excluded.owner_user_sid,status='STARTING',started_at=excluded.started_at,heartbeat_at=excluded.heartbeat_at",
            params![lease_name, daemon_epoch, worker_epoch, owner_pid, owner_user_sid, now],
        )?;
        transaction.commit()?;
        self.daemon_lease(lease_name)?
            .ok_or_else(|| StateError::Invariant("daemon lease disappeared after claim".to_owned()))
    }

    pub fn update_daemon_lease(
        &self,
        lease_name: &str,
        daemon_epoch: &str,
        status: &str,
    ) -> Result<DaemonLeaseRecord, StateError> {
        if !matches!(
            status,
            "STARTING" | "READY" | "DRAINING" | "STOPPED" | "FAILED"
        ) {
            return Err(StateError::Invariant(format!(
                "DAEMON_LEASE_STATUS_INVALID: {status:?}"
            )));
        }
        let updated = self.connection.execute(
            "UPDATE daemon_leases SET status=?3,heartbeat_at=?4 WHERE lease_name=?1 AND daemon_epoch=?2",
            params![lease_name, daemon_epoch, status, Utc::now().to_rfc3339()],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "DAEMON_LEASE_LOST: lease {lease_name:?} epoch {daemon_epoch:?} is not owned by this daemon"
            )));
        }
        self.daemon_lease(lease_name)?.ok_or_else(|| {
            StateError::Invariant("daemon lease disappeared after update".to_owned())
        })
    }

    pub fn daemon_lease(&self, lease_name: &str) -> Result<Option<DaemonLeaseRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT lease_name,daemon_epoch,worker_epoch,owner_pid,owner_user_sid,status,started_at,heartbeat_at FROM daemon_leases WHERE lease_name=?1",
                [lease_name],
                map_daemon_lease,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub(crate) fn migrate_native(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_2)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v3(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_3)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v4(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_4)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v5(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_5)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v6(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_6)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v7(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_7)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v8(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_8)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v9(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_9)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v10(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_10)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v11(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_11)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v12(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_12)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v13(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_13)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v16(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_16)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v18(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_18)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v19(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_19)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v20(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_20)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v21(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_21)?;
        Ok(())
    }

    pub fn issue_api_plan(
        &self,
        plan_hash: &str,
        scope: &str,
        ttl_seconds: u64,
    ) -> Result<DateTime<Utc>, StateError> {
        if plan_hash.trim().is_empty() || scope.trim().is_empty() || ttl_seconds == 0 {
            return Err(StateError::Invariant(
                "PLAN_ISSUANCE_INVALID: plan hash, scope, and positive TTL are required".to_owned(),
            ));
        }
        let now = Utc::now();
        let ttl = i64::try_from(ttl_seconds).map_err(|_| {
            StateError::Invariant("PLAN_ISSUANCE_INVALID: TTL is too large".to_owned())
        })?;
        let expires_at = now
            .checked_add_signed(chrono::Duration::seconds(ttl))
            .ok_or_else(|| {
                StateError::Invariant("PLAN_ISSUANCE_INVALID: expiry overflows".to_owned())
            })?;
        self.connection.execute(
            "INSERT INTO api_plan_issuances(plan_hash,scope,issued_at,expires_at) VALUES(?1,?2,?3,?4)
             ON CONFLICT(plan_hash,scope) DO UPDATE SET issued_at=excluded.issued_at,expires_at=excluded.expires_at",
            params![plan_hash, scope, now.to_rfc3339(), expires_at.to_rfc3339()],
        )?;
        self.connection.execute(
            "DELETE FROM api_plan_issuances WHERE expires_at < ?1",
            [now.to_rfc3339()],
        )?;
        Ok(expires_at)
    }

    pub fn validate_api_plan(&self, plan_hash: &str, scope: &str) -> Result<(), StateError> {
        let expires_at = self
            .connection
            .query_row(
                "SELECT expires_at FROM api_plan_issuances WHERE plan_hash=?1 AND scope=?2",
                params![plan_hash, scope],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .ok_or_else(|| {
                StateError::Invariant(
                    "PLAN_NOT_ISSUED: request a fresh plan from the matching API endpoint"
                        .to_owned(),
                )
            })?;
        let expires_at = parse_date(expires_at)?;
        if expires_at <= Utc::now() {
            return Err(StateError::Invariant(
                "PLAN_EXPIRED: request a fresh plan before executing the mutation".to_owned(),
            ));
        }
        Ok(())
    }

    /// Binds a state database's VirtualBox control plane to one Windows user
    /// and one non-elevated integrity class.  This prevents two VBoxSVC
    /// instances launched from different security contexts from independently
    /// acting on the same registered VM and media files.
    pub fn claim_host_execution_context(
        &self,
        scope: &str,
        user_sid: &str,
        username: &str,
        integrity_level: &str,
        elevated: bool,
    ) -> Result<HostExecutionContextRecord, StateError> {
        self.validate_host_execution_context(scope, user_sid, integrity_level, elevated)?;
        if self.host_execution_context(scope)?.is_some() {
            self.connection.execute(
                "UPDATE host_execution_contexts SET username=?2,last_seen_at=?3 WHERE scope=?1",
                params![scope, username, Utc::now().to_rfc3339()],
            )?;
            return self.host_execution_context(scope)?.ok_or_else(|| {
                StateError::Invariant("execution context disappeared after refresh".to_owned())
            });
        }

        let now = Utc::now().to_rfc3339();
        self.connection.execute(
            "INSERT INTO host_execution_contexts(scope,user_sid,username,integrity_level,elevated,created_at,last_seen_at) VALUES(?1,?2,?3,?4,?5,?6,?6)",
            params![scope, user_sid, username, integrity_level, elevated, now],
        )?;
        self.host_execution_context(scope)?.ok_or_else(|| {
            StateError::Invariant("execution context insert returned no row".to_owned())
        })
    }

    pub fn validate_host_execution_context(
        &self,
        scope: &str,
        user_sid: &str,
        integrity_level: &str,
        elevated: bool,
    ) -> Result<(), StateError> {
        if let Some(existing) = self.host_execution_context(scope)?
            && (existing.user_sid != user_sid
                || existing.integrity_level != integrity_level
                || existing.elevated != elevated)
        {
            return Err(StateError::Invariant(format!(
                "EXECUTION_CONTEXT_MISMATCH: state scope {scope:?} is owned by {} ({}, elevated={}); current process is {} ({}, elevated={}). Use the same non-administrator Windows account that first claimed this state database",
                existing.user_sid,
                existing.integrity_level,
                existing.elevated,
                user_sid,
                integrity_level,
                elevated
            )));
        }
        Ok(())
    }

    pub fn host_execution_context(
        &self,
        scope: &str,
    ) -> Result<Option<HostExecutionContextRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT scope,user_sid,username,integrity_level,elevated,created_at,last_seen_at FROM host_execution_contexts WHERE scope=?1",
                [scope],
                |row| {
                    Ok(HostExecutionContextRecord {
                        scope: row.get(0)?,
                        user_sid: row.get(1)?,
                        username: row.get(2)?,
                        integrity_level: row.get(3)?,
                        elevated: row.get::<_, i64>(4)? != 0,
                        created_at: parse_date(row.get(5)?)?,
                        last_seen_at: parse_date(row.get(6)?)?,
                    })
                },
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn save_iso_fingerprint(
        &self,
        fingerprint: IsoFingerprint<'_>,
    ) -> Result<IsoResource, StateError> {
        let existing = self.iso_by_path(fingerprint.canonical_path)?;
        let now = Utc::now().to_rfc3339();
        if let Some(existing) = existing.as_ref()
            && existing.sha256 != fingerprint.sha256
        {
            let error = format!(
                "ISO content changed at the same canonical path: {} -> {}",
                existing.sha256, fingerprint.sha256
            );
            self.connection.execute(
                "UPDATE iso_resources SET status='DRIFTED',last_error=?2,updated_at=?3 WHERE canonical_path=?1",
                params![fingerprint.canonical_path, error, now],
            )?;
            return self
                .iso_by_path(fingerprint.canonical_path)?
                .ok_or_else(|| {
                    StateError::Io(std::io::Error::other("ISO drift update returned no row"))
                });
        }
        let (iso_id, created_at, status, last_error) = match existing {
            Some(existing) => (
                existing.iso_id,
                existing.created_at.to_rfc3339(),
                fingerprint.status,
                fingerprint.last_error.map(str::to_owned),
            ),
            None => (
                format!("iso-{}", Uuid::new_v4()),
                now.clone(),
                fingerprint.status,
                fingerprint.last_error.map(str::to_owned),
            ),
        };
        self.connection.execute(
            r#"INSERT INTO iso_resources(
                 iso_id, canonical_path, size_bytes, sha256, os_type_id, os_version,
                 os_flavor, languages, hints, unattended_supported, images_json,
                 status, last_error, created_at, updated_at
               ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
               ON CONFLICT(canonical_path) DO UPDATE SET
                 size_bytes=excluded.size_bytes, sha256=excluded.sha256,
                 os_type_id=excluded.os_type_id, os_version=excluded.os_version,
                 os_flavor=excluded.os_flavor, languages=excluded.languages,
                 hints=excluded.hints, unattended_supported=excluded.unattended_supported,
                 images_json=excluded.images_json, status=excluded.status,
                 last_error=excluded.last_error, updated_at=excluded.updated_at"#,
            params![
                iso_id,
                fingerprint.canonical_path,
                fingerprint.size_bytes,
                fingerprint.sha256,
                fingerprint.os_type_id,
                fingerprint.os_version,
                fingerprint.os_flavor,
                fingerprint.languages,
                fingerprint.hints,
                fingerprint.unattended_supported,
                serde_json::to_string(fingerprint.images)?,
                status,
                last_error,
                created_at,
                now,
            ],
        )?;
        self.iso_by_path(fingerprint.canonical_path)?
            .ok_or_else(|| StateError::Io(std::io::Error::other("ISO upsert returned no row")))
    }

    pub fn iso_by_path(&self, canonical_path: &str) -> Result<Option<IsoResource>, StateError> {
        self.connection
            .query_row(
                "SELECT iso_id,canonical_path,size_bytes,sha256,os_type_id,os_version,os_flavor,languages,hints,unattended_supported,images_json,status,last_error,created_at,updated_at FROM iso_resources WHERE canonical_path=?1",
                [canonical_path],
                map_iso,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn iso_resource(&self, iso_id: &str) -> Result<Option<IsoResource>, StateError> {
        self.connection
            .query_row(
                "SELECT iso_id,canonical_path,size_bytes,sha256,os_type_id,os_version,os_flavor,languages,hints,unattended_supported,images_json,status,last_error,created_at,updated_at FROM iso_resources WHERE iso_id=?1",
                [iso_id],
                map_iso,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn iso_resources(&self) -> Result<Vec<IsoResource>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT iso_id,canonical_path,size_bytes,sha256,os_type_id,os_version,os_flavor,languages,hints,unattended_supported,images_json,status,last_error,created_at,updated_at FROM iso_resources ORDER BY canonical_path",
        )?;
        statement
            .query_map([], map_iso)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn save_credential_ref(
        &self,
        credential_id: &str,
        store_target: &str,
        username: Option<&str>,
    ) -> Result<(), StateError> {
        self.connection.execute(
            r#"INSERT INTO credential_refs(credential_id,store_target,username,updated_at)
               VALUES(?1,?2,?3,?4) ON CONFLICT(credential_id) DO UPDATE SET
               store_target=excluded.store_target,username=excluded.username,updated_at=excluded.updated_at"#,
            params![credential_id, store_target, username, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn credential_ref(
        &self,
        credential_id: &str,
    ) -> Result<Option<(String, Option<String>)>, StateError> {
        self.connection
            .query_row(
                "SELECT store_target,username FROM credential_refs WHERE credential_id=?1",
                [credential_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn save_plaintext_credential(
        &self,
        credential_kind: &str,
        credential_id: &str,
        username: Option<&str>,
        secret: &str,
    ) -> Result<(), StateError> {
        self.connection.execute(
            r#"INSERT INTO plaintext_credentials(credential_kind,credential_id,username,secret,updated_at)
               VALUES(?1,?2,?3,?4,?5) ON CONFLICT(credential_kind,credential_id) DO UPDATE SET
               username=excluded.username,secret=excluded.secret,updated_at=excluded.updated_at"#,
            params![
                credential_kind,
                credential_id,
                username,
                secret,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn plaintext_credential(
        &self,
        credential_kind: &str,
        credential_id: &str,
    ) -> Result<Option<PlaintextCredentialRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT credential_kind,credential_id,username,secret,updated_at FROM plaintext_credentials WHERE credential_kind=?1 AND credential_id=?2",
                params![credential_kind, credential_id],
                |row| {
                    Ok(PlaintextCredentialRecord {
                        credential_kind: row.get(0)?,
                        credential_id: row.get(1)?,
                        username: row.get(2)?,
                        secret: row.get(3)?,
                        updated_at: parse_date(row.get(4)?)?,
                    })
                },
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn ensure_native_base(
        &self,
        base: NewNativeBase<'_>,
    ) -> Result<NativeBaseRecord, StateError> {
        let now = Utc::now().to_rfc3339();
        self.connection.execute(
            r#"INSERT INTO base_resources_v2(
                 project_id,base_id,spec_hash,spec_json,state,vm_name,snapshot_name,
                 iso_id,iso_sha256,ownership_marker,created_at,updated_at,spec_source_path)
               VALUES(?1,?2,?3,?4,'PLANNED',?5,?6,?7,?8,?9,?10,?10,?11)
               ON CONFLICT(project_id,base_id) DO UPDATE SET
                 spec_source_path=COALESCE(base_resources_v2.spec_source_path,excluded.spec_source_path)"#,
            params![
                base.project_id,
                base.base_id,
                base.spec_hash,
                serde_json::to_string(base.spec)?,
                base.vm_name,
                base.snapshot_name,
                base.iso_id,
                base.iso_sha256,
                base.ownership_marker,
                now,
                base.spec_source_path,
            ],
        )?;
        self.native_base(base.project_id, base.base_id)?
            .ok_or_else(|| StateError::Io(std::io::Error::other("base upsert returned no row")))
    }

    pub fn native_base(
        &self,
        project: &str,
        base_id: &str,
    ) -> Result<Option<NativeBaseRecord>, StateError> {
        self.connection.query_row(
            "SELECT project_id,base_id,spec_hash,spec_json,spec_source_path,state,vm_name,vm_uuid,medium_uuid,medium_path,snapshot_name,snapshot_uuid,iso_id,iso_sha256,ownership_marker,sealed,os_identity_json,guest_additions_version,agent_version,last_verified_step,last_error,retryable,created_at,updated_at FROM base_resources_v2 WHERE project_id=?1 AND base_id=?2",
            params![project, base_id],
            map_native_base,
        ).optional().map_err(StateError::from)
    }

    pub fn native_bases(&self, project: &str) -> Result<Vec<NativeBaseRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT project_id,base_id,spec_hash,spec_json,spec_source_path,state,vm_name,vm_uuid,medium_uuid,medium_path,snapshot_name,snapshot_uuid,iso_id,iso_sha256,ownership_marker,sealed,os_identity_json,guest_additions_version,agent_version,last_verified_step,last_error,retryable,created_at,updated_at FROM base_resources_v2 WHERE project_id=?1 ORDER BY base_id",
        )?;
        let rows = statement.query_map([project], map_native_base)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn update_native_base_state(
        &self,
        project: &str,
        base_id: &str,
        state: BaseState,
        verified_step: Option<&str>,
        error: Option<&str>,
        retryable: bool,
    ) -> Result<(), StateError> {
        let transaction = self.connection.unchecked_transaction()?;
        let current_text: String = transaction.query_row(
            "SELECT state FROM base_resources_v2 WHERE project_id=?1 AND base_id=?2",
            params![project, base_id],
            |row| row.get(0),
        )?;
        let current = BaseState::from_str(&current_text).map_err(StateError::Invariant)?;
        if !current.allows_transition_to(state) {
            return Err(StateError::Invariant(format!(
                "INVALID_LIFECYCLE_TRANSITION: base {project}/{base_id} cannot move from {current} to {state}"
            )));
        }
        let changed = transaction.execute(
            "UPDATE base_resources_v2 SET state=?3,last_verified_step=COALESCE(?4,last_verified_step),last_error=?5,retryable=?6,updated_at=?7 WHERE project_id=?1 AND base_id=?2 AND state=?8",
            params![project,base_id,state.to_string(),verified_step,error,retryable,Utc::now().to_rfc3339(),current_text],
        )?;
        if changed != 1 {
            return Err(StateError::Invariant(format!(
                "base lifecycle changed concurrently for {project}/{base_id}"
            )));
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn set_native_base_spec_source_path(
        &self,
        project: &str,
        base_id: &str,
        source_path: &str,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE base_resources_v2 SET spec_source_path=?3,updated_at=?4 WHERE project_id=?1 AND base_id=?2",
            params![project, base_id, source_path, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_native_base_resources(
        &self,
        project: &str,
        base_id: &str,
        vm_uuid: &str,
        medium_uuid: &str,
        medium_path: &str,
        snapshot_uuid: Option<&str>,
        sealed: bool,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE base_resources_v2 SET vm_uuid=?3,medium_uuid=?4,medium_path=?5,snapshot_uuid=COALESCE(?6,snapshot_uuid),sealed=?7,updated_at=?8 WHERE project_id=?1 AND base_id=?2",
            params![project,base_id,vm_uuid,medium_uuid,medium_path,snapshot_uuid,sealed,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn set_native_base_guest_metadata(
        &self,
        project: &str,
        base_id: &str,
        os_identity: &Value,
        guest_additions_version: &str,
        agent_version: &str,
    ) -> Result<(), StateError> {
        let identity = serde_json::to_string(os_identity)?;
        self.connection.execute(
            "UPDATE base_resources_v2 SET os_identity_json=?3,guest_additions_version=?4,agent_version=?5,updated_at=?6 WHERE project_id=?1 AND base_id=?2",
            params![
                project,
                base_id,
                identity,
                guest_additions_version,
                agent_version,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn ensure_native_branch(
        &self,
        branch: NewNativeBranch<'_>,
    ) -> Result<NativeBranchRecord, StateError> {
        let now = Utc::now().to_rfc3339();
        self.connection.execute(
            r#"INSERT INTO branch_resources_v2(
                 project_id,branch_id,base_id,clone_name,recipe_hash,kb_number,state,
                 last_verified_step,created_at,updated_at)
               VALUES(?1,?2,?3,?4,?5,?6,'PLANNED','branch_recipe_registered',?7,?7)
               ON CONFLICT(project_id,branch_id) DO NOTHING"#,
            params![
                branch.project_id,
                branch.branch_id,
                branch.base_id,
                branch.clone_name,
                branch.recipe_hash,
                branch.kb_number,
                now,
            ],
        )?;
        let record = self
            .native_branch(branch.project_id, branch.branch_id)?
            .ok_or_else(|| {
                StateError::Io(std::io::Error::other("branch upsert returned no row"))
            })?;
        self.ensure_active_branch_instance(branch.project_id, branch.branch_id, None)?;
        Ok(record)
    }

    pub fn native_branch(
        &self,
        project: &str,
        branch_id: &str,
    ) -> Result<Option<NativeBranchRecord>, StateError> {
        self.connection.query_row(
            "SELECT project_id,branch_id,base_id,clone_name,recipe_hash,kb_number,state,vm_uuid,base_vm_uuid,snapshot_uuid,root_medium_uuid,differencing_medium_uuid,mac_address,guest_debug_enabled,host_debugger_state,debug_pipe,windbg_pid,agent_identity_json,kb_state_json,last_verified_step,last_error,retryable,created_at,updated_at FROM branch_resources_v2 WHERE project_id=?1 AND branch_id=?2",
            params![project, branch_id],
            map_native_branch,
        ).optional().map_err(StateError::from)
    }

    pub fn native_branches(&self, project: &str) -> Result<Vec<NativeBranchRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT project_id,branch_id,base_id,clone_name,recipe_hash,kb_number,state,vm_uuid,base_vm_uuid,snapshot_uuid,root_medium_uuid,differencing_medium_uuid,mac_address,guest_debug_enabled,host_debugger_state,debug_pipe,windbg_pid,agent_identity_json,kb_state_json,last_verified_step,last_error,retryable,created_at,updated_at FROM branch_resources_v2 WHERE project_id=?1 ORDER BY branch_id",
        )?;
        let rows = statement.query_map([project], map_native_branch)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn native_branch_projects(&self, branch_id: &str) -> Result<Vec<String>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT DISTINCT project_id FROM branch_resources_v2 WHERE branch_id=?1 ORDER BY project_id",
        )?;
        let rows = statement.query_map([branch_id], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn destroy_native_branch_record(
        &self,
        project: &str,
        branch_id: &str,
        operation_id: &str,
    ) -> Result<(), StateError> {
        let transaction = self.connection.unchecked_transaction()?;
        let branch_instance_id: String = transaction.query_row(
            "SELECT branch_instance_id FROM branch_resources_v2 WHERE project_id=?1 AND branch_id=?2",
            params![project, branch_id],
            |row| row.get(0),
        )?;
        let active_source_dependencies: u64 = transaction.query_row(
            "SELECT COUNT(*) FROM branch_clone_edges WHERE source_branch_instance_id=?1 AND clone_mode='LINKED' AND dependency_state='ACTIVE'",
            [&branch_instance_id],
            |row| row.get(0),
        )?;
        if active_source_dependencies != 0 {
            return Err(StateError::Invariant(format!(
                "branch instance {branch_instance_id} still has {active_source_dependencies} active linked-clone dependencies"
            )));
        }
        let now = Utc::now().to_rfc3339();
        let marked = transaction.execute(
            "UPDATE branch_instances SET status='DESTROYED',destroyed_operation_id=?2,destroyed_at=?3 WHERE branch_instance_id=?1 AND status='ACTIVE'",
            params![branch_instance_id, operation_id, now],
        )?;
        if marked != 1 {
            return Err(StateError::Invariant(format!(
                "branch instance {branch_instance_id} is not active"
            )));
        }
        transaction.execute(
            "UPDATE branch_snapshots SET availability='DELETED',deleted_at=COALESCE(deleted_at,?2),delete_receipt_id=COALESCE(delete_receipt_id,?3) WHERE branch_instance_id=?1 AND availability<>'DELETED'",
            params![branch_instance_id, now, format!("operation:{operation_id}")],
        )?;
        transaction.execute(
            "DELETE FROM snapshot_protection_reasons WHERE reason='CLONE_DEPENDENCY' AND reference_id IN (SELECT clone_edge_id FROM branch_clone_edges WHERE target_branch_instance_id=?1 AND dependency_state='ACTIVE')",
            [&branch_instance_id],
        )?;
        transaction.execute(
            "UPDATE branch_clone_edges SET dependency_state='RELEASED',released_at=?2 WHERE target_branch_instance_id=?1 AND dependency_state='ACTIVE'",
            params![branch_instance_id, now],
        )?;
        transaction.execute(
            "DELETE FROM project_cursors WHERE project_id=?1 AND branch_id=?2",
            params![project, branch_id],
        )?;
        let deleted = transaction.execute(
            "DELETE FROM branch_resources_v2 WHERE project_id=?1 AND branch_id=?2",
            params![project, branch_id],
        )?;
        if deleted != 1 {
            return Err(StateError::Io(std::io::Error::other(format!(
                "branch record delete expected one row, deleted {deleted}"
            ))));
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn delete_native_base_record(
        &self,
        project: &str,
        base_id: &str,
    ) -> Result<(), StateError> {
        let branch_count: u64 = self.connection.query_row(
            "SELECT COUNT(*) FROM branch_resources_v2 WHERE project_id=?1 AND base_id=?2",
            params![project, base_id],
            |row| row.get(0),
        )?;
        if branch_count != 0 {
            return Err(StateError::Io(std::io::Error::other(format!(
                "base still owns {branch_count} branch records"
            ))));
        }
        let deleted = self.connection.execute(
            "DELETE FROM base_resources_v2 WHERE project_id=?1 AND base_id=?2",
            params![project, base_id],
        )?;
        if deleted != 1 {
            return Err(StateError::Io(std::io::Error::other(format!(
                "base record delete expected one row, deleted {deleted}"
            ))));
        }
        Ok(())
    }

    pub fn update_native_branch_state(
        &self,
        project: &str,
        branch_id: &str,
        state: NativeBranchState,
        verified_step: Option<&str>,
        error: Option<&str>,
        retryable: bool,
    ) -> Result<(), StateError> {
        let transaction = self.connection.unchecked_transaction()?;
        let current_text: String = transaction.query_row(
            "SELECT state FROM branch_resources_v2 WHERE project_id=?1 AND branch_id=?2",
            params![project, branch_id],
            |row| row.get(0),
        )?;
        let current = NativeBranchState::from_str(&current_text).map_err(StateError::Invariant)?;
        if !current.allows_transition_to(state) {
            return Err(StateError::Invariant(format!(
                "INVALID_LIFECYCLE_TRANSITION: branch {project}/{branch_id} cannot move from {current} to {state}"
            )));
        }
        let changed = transaction.execute(
            "UPDATE branch_resources_v2 SET state=?3,last_verified_step=COALESCE(?4,last_verified_step),last_error=?5,retryable=?6,updated_at=?7 WHERE project_id=?1 AND branch_id=?2 AND state=?8",
            params![project,branch_id,state.to_string(),verified_step,error,retryable,Utc::now().to_rfc3339(),current_text],
        )?;
        if changed != 1 {
            return Err(StateError::Invariant(format!(
                "branch lifecycle changed concurrently for {project}/{branch_id}"
            )));
        }
        transaction.commit()?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_native_branch_resources(
        &self,
        project: &str,
        branch_id: &str,
        vm_uuid: &str,
        base_vm_uuid: &str,
        snapshot_uuid: &str,
        root_medium_uuid: &str,
        differencing_medium_uuid: &str,
        mac_address: &str,
    ) -> Result<(), StateError> {
        let instance = self.ensure_active_branch_instance(project, branch_id, None)?;
        let transaction = self.connection.unchecked_transaction()?;
        let bound = transaction.execute(
            "UPDATE branch_instances SET vm_uuid=?2,source_base_snapshot_uuid=?3 WHERE branch_instance_id=?1 AND status='ACTIVE' AND (vm_uuid IS NULL OR vm_uuid=?2) AND (source_base_snapshot_uuid IS NULL OR source_base_snapshot_uuid=?3)",
            params![instance.branch_instance_id,vm_uuid,snapshot_uuid],
        )?;
        if bound != 1 {
            return Err(StateError::Invariant(format!(
                "branch instance {} cannot be rebound to a different VM or source snapshot",
                instance.branch_instance_id
            )));
        }
        let updated = transaction.execute(
            "UPDATE branch_resources_v2 SET vm_uuid=?3,base_vm_uuid=?4,snapshot_uuid=?5,root_medium_uuid=?6,differencing_medium_uuid=?7,mac_address=?8,branch_instance_id=?9,source_base_snapshot_uuid=?5,updated_at=?10 WHERE project_id=?1 AND branch_id=?2",
            params![project,branch_id,vm_uuid,base_vm_uuid,snapshot_uuid,root_medium_uuid,differencing_medium_uuid,mac_address,instance.branch_instance_id,Utc::now().to_rfc3339()],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "branch {project}/{branch_id} disappeared while binding native resources"
            )));
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn set_native_branch_agent_identity(
        &self,
        project: &str,
        branch_id: &str,
        identity: &Value,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE branch_resources_v2 SET agent_identity_json=?3,updated_at=?4 WHERE project_id=?1 AND branch_id=?2",
            params![project,branch_id,serde_json::to_string(identity)?,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn set_native_branch_kb_state(
        &self,
        project: &str,
        branch_id: &str,
        kb_state: &Value,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE branch_resources_v2 SET kb_state_json=?3,updated_at=?4 WHERE project_id=?1 AND branch_id=?2",
            params![project,branch_id,serde_json::to_string(kb_state)?,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn set_native_branch_debug_state(
        &self,
        project: &str,
        branch_id: &str,
        guest_enabled: bool,
        pipe: Option<&str>,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE branch_resources_v2 SET guest_debug_enabled=?3,debug_pipe=?4,updated_at=?5 WHERE project_id=?1 AND branch_id=?2",
            params![project,branch_id,guest_enabled,pipe,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_branch_agent_transport(
        &self,
        project: &str,
        branch_id: &str,
        enabled: bool,
        host_ip: &str,
        host_port: u16,
        guest_port: u16,
        nat_rule_name: &str,
        firewall_rule_name: &str,
        token_credential_id: &str,
        encrypted: bool,
        tls_server_name: &str,
        ca_certificate_sha256: &str,
        client_certificate_sha256: &str,
    ) -> Result<(), StateError> {
        self.connection.execute(
            r#"INSERT INTO branch_agent_transports(project_id,branch_id,enabled,host_ip,host_port,guest_port,nat_rule_name,firewall_rule_name,token_credential_id,encrypted,tls_server_name,ca_certificate_sha256,client_certificate_sha256,updated_at)
               VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
               ON CONFLICT(project_id,branch_id) DO UPDATE SET
                 enabled=excluded.enabled,host_ip=excluded.host_ip,host_port=excluded.host_port,
                 guest_port=excluded.guest_port,nat_rule_name=excluded.nat_rule_name,
                 firewall_rule_name=excluded.firewall_rule_name,
                 token_credential_id=excluded.token_credential_id,encrypted=excluded.encrypted,
                 tls_server_name=excluded.tls_server_name,
                 ca_certificate_sha256=excluded.ca_certificate_sha256,
                 client_certificate_sha256=excluded.client_certificate_sha256,
                 updated_at=excluded.updated_at"#,
            params![project,branch_id,enabled,host_ip,host_port,guest_port,nat_rule_name,firewall_rule_name,token_credential_id,encrypted,tls_server_name,ca_certificate_sha256,client_certificate_sha256,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn branch_agent_transport(
        &self,
        project: &str,
        branch_id: &str,
    ) -> Result<Option<BranchAgentTransportRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT project_id,branch_id,enabled,host_ip,host_port,guest_port,nat_rule_name,firewall_rule_name,token_credential_id,encrypted,tls_server_name,ca_certificate_sha256,client_certificate_sha256,updated_at FROM branch_agent_transports WHERE project_id=?1 AND branch_id=?2",
                params![project, branch_id],
                |row| {
                    Ok(BranchAgentTransportRecord {
                        project_id: row.get(0)?,
                        branch_id: row.get(1)?,
                        enabled: row.get::<_, i64>(2)? != 0,
                        host_ip: row.get(3)?,
                        host_port: row.get(4)?,
                        guest_port: row.get(5)?,
                        nat_rule_name: row.get(6)?,
                        firewall_rule_name: row.get(7)?,
                        token_credential_id: row.get(8)?,
                        encrypted: row.get::<_, i64>(9)? != 0,
                        tls_server_name: row.get(10)?,
                        ca_certificate_sha256: row.get(11)?,
                        client_certificate_sha256: row.get(12)?,
                        updated_at: parse_date(row.get(13)?)?,
                    })
                },
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn branch_agent_transport_by_vm_uuid(
        &self,
        vm_uuid: &str,
    ) -> Result<Option<BranchAgentTransportRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT t.project_id,t.branch_id,t.enabled,t.host_ip,t.host_port,t.guest_port,t.nat_rule_name,t.firewall_rule_name,t.token_credential_id,t.encrypted,t.tls_server_name,t.ca_certificate_sha256,t.client_certificate_sha256,t.updated_at FROM branch_agent_transports t JOIN branch_resources_v2 b ON b.project_id=t.project_id AND b.branch_id=t.branch_id WHERE b.vm_uuid=?1",
                [vm_uuid],
                |row| {
                    Ok(BranchAgentTransportRecord {
                        project_id: row.get(0)?,
                        branch_id: row.get(1)?,
                        enabled: row.get::<_, i64>(2)? != 0,
                        host_ip: row.get(3)?,
                        host_port: row.get(4)?,
                        guest_port: row.get(5)?,
                        nat_rule_name: row.get(6)?,
                        firewall_rule_name: row.get(7)?,
                        token_credential_id: row.get(8)?,
                        encrypted: row.get::<_, i64>(9)? != 0,
                        tls_server_name: row.get(10)?,
                        ca_certificate_sha256: row.get(11)?,
                        client_certificate_sha256: row.get(12)?,
                        updated_at: parse_date(row.get(13)?)?,
                    })
                },
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn set_cursor(&self, project: &str, branch: &str) -> Result<(), StateError> {
        self.connection.execute(
            "INSERT INTO project_cursors(project_id,branch_id,updated_at) VALUES(?1,?2,?3) ON CONFLICT(project_id) DO UPDATE SET branch_id=excluded.branch_id,updated_at=excluded.updated_at",
            params![project,branch,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn cursor(&self, project: &str) -> Result<Option<String>, StateError> {
        self.connection
            .query_row(
                "SELECT branch_id FROM project_cursors WHERE project_id=?1",
                [project],
                |row| row.get(0),
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn set_current_project(&self, project: &str) -> Result<(), StateError> {
        let exists = self
            .project_ids()?
            .iter()
            .any(|candidate| candidate == project);
        if !exists {
            return Err(StateError::Invariant(format!(
                "project {project:?} does not exist"
            )));
        }
        self.connection.execute(
            "INSERT INTO workspace_settings(setting_key,setting_value,updated_at) VALUES('current_project',?1,?2) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=excluded.updated_at",
            params![project,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn current_project(&self) -> Result<Option<String>, StateError> {
        self.connection
            .query_row(
                "SELECT setting_value FROM workspace_settings WHERE setting_key='current_project'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(StateError::from)
    }

    /// Permanently binds one state database to a hypervisor provider.
    ///
    /// Provider-specific machine and snapshot identifiers are intentionally
    /// not mixed in one database. A different provider must use a separate
    /// state database until an explicit migration exists.
    pub fn claim_hypervisor_provider(&self, provider_id: &str) -> Result<(), StateError> {
        if provider_id.is_empty()
            || provider_id.len() > 64
            || !provider_id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(StateError::Invariant(format!(
                "INVALID_HYPERVISOR_PROVIDER: provider id {provider_id:?} must contain only lowercase ASCII letters, digits, and hyphens"
            )));
        }
        self.connection.execute(
            "INSERT INTO workspace_settings(setting_key,setting_value,updated_at) VALUES('hypervisor_provider',?1,?2) ON CONFLICT(setting_key) DO NOTHING",
            params![provider_id, Utc::now().to_rfc3339()],
        )?;
        let bound: String = self.connection.query_row(
            "SELECT setting_value FROM workspace_settings WHERE setting_key='hypervisor_provider'",
            [],
            |row| row.get(0),
        )?;
        if bound != provider_id {
            return Err(StateError::Invariant(format!(
                "HYPERVISOR_PROVIDER_MISMATCH: this state database is bound to provider {bound:?}, not {provider_id:?}; use a separate state database or an explicit provider migration"
            )));
        }
        Ok(())
    }

    pub fn clear_cursor_if(&self, project: &str, branch: &str) -> Result<bool, StateError> {
        Ok(self.connection.execute(
            "DELETE FROM project_cursors WHERE project_id=?1 AND branch_id=?2",
            params![project, branch],
        )? > 0)
    }

    pub fn begin_operation(
        &self,
        operation: NewOperation<'_>,
        resource_keys: &[String],
    ) -> Result<OperationRecord, StateError> {
        match self.admit_operation(operation, resource_keys, None)? {
            AdmittedOperation::Started(operation) => Ok(operation),
            AdmittedOperation::Replayed(_) => Err(StateError::Invariant(
                "non-idempotent operation admission unexpectedly replayed".to_owned(),
            )),
        }
    }

    pub fn begin_idempotent_operation_session(
        &self,
        operation: NewOperation<'_>,
        resource_keys: &[String],
        idempotency_key: &str,
        request_sha256: &str,
    ) -> Result<OperationAdmission<'_>, StateError> {
        match self.admit_operation(
            operation,
            resource_keys,
            Some((idempotency_key, request_sha256)),
        )? {
            AdmittedOperation::Started(operation) => {
                let heartbeat = self
                    .database_path()?
                    .filter(|path| !path.as_os_str().is_empty())
                    .map(|path| OperationHeartbeat::spawn(path, operation.operation_id.clone()));
                Ok(OperationAdmission::Started(OperationSession {
                    store: self,
                    operation,
                    heartbeat,
                    finished: false,
                }))
            }
            AdmittedOperation::Replayed(operation) => Ok(OperationAdmission::Replayed(operation)),
        }
    }

    fn admit_operation(
        &self,
        operation: NewOperation<'_>,
        resource_keys: &[String],
        idempotency: Option<(&str, &str)>,
    ) -> Result<AdmittedOperation, StateError> {
        let operation_id = format!("op-{}", Uuid::new_v4().simple());
        let now = Utc::now().to_rfc3339();
        let request_json = serde_json::to_string(operation.request)?;
        let mut resources = resource_keys
            .iter()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        resources.sort_unstable();
        resources.dedup();
        if resources.is_empty() {
            return Err(StateError::Invariant(
                "tracked operation requires at least one resource key".to_owned(),
            ));
        }

        let transaction = self.connection.unchecked_transaction()?;
        if let Some((idempotency_key, request_sha256)) = idempotency {
            if idempotency_key.trim().is_empty() || idempotency_key.len() > 200 {
                return Err(StateError::Invariant(
                    "IDEMPOTENCY_KEY_INVALID: key must contain 1 to 200 bytes".to_owned(),
                ));
            }
            let existing = transaction
                .query_row(
                    "SELECT request_sha256,operation_id FROM operation_idempotency WHERE idempotency_key=?1",
                    [idempotency_key],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                )
                .optional()?;
            if let Some((existing_sha256, existing_operation_id)) = existing {
                if existing_sha256 != request_sha256 {
                    return Err(StateError::Invariant(format!(
                        "IDEMPOTENCY_CONFLICT: key {idempotency_key:?} was already used for a different normalized request"
                    )));
                }
                let replayed = transaction.query_row(
                    OPERATION_SELECT,
                    [&existing_operation_id],
                    map_operation,
                )?;
                transaction.commit()?;
                return Ok(AdmittedOperation::Replayed(replayed));
            }
        }
        let attempt: u32 = transaction.query_row(
            "SELECT COALESCE(MAX(attempt),0)+1 FROM tasks WHERE project_id=?1 AND branch_id IS ?2 AND operation=?3",
            params![operation.project_id, operation.branch_id, operation.operation],
            |row| row.get(0),
        )?;
        transaction.execute(
            r#"INSERT INTO tasks(
                 task_id,project_id,branch_id,operation,status,attempt,request_json,response_json,
                 error_code,retryable,started_at,finished_at,previous_lifecycle,checkpoint,
                 heartbeat_at,owner_pid,safe_state,cancellable,error_message,next_actions_json,updated_at,
                 owner_process_started_at,owner_user_sid)
               VALUES(?1,?2,?3,?4,'RUNNING',?5,?6,NULL,NULL,0,?7,NULL,?8,?9,?7,?10,?11,?12,NULL,'[]',?7,?13,?14)"#,
            params![
                operation_id,
                operation.project_id,
                operation.branch_id,
                operation.operation,
                attempt,
                request_json,
                now,
                operation.previous_lifecycle,
                operation.checkpoint,
                operation.owner_pid,
                operation.safe_state,
                operation.cancellable,
                operation.owner_process_started_at,
                operation.owner_user_sid,
            ],
        )?;

        for resource_key in resources {
            let busy = transaction
                .query_row(
                    "SELECT l.resource_key,l.operation_id,t.operation,l.owner_pid,t.started_at,l.heartbeat_at FROM resource_locks l JOIN tasks t ON t.task_id=l.operation_id WHERE l.resource_key=?1",
                    [resource_key],
                    |row| {
                        Ok(StateError::Busy(Box::new(ResourceBusy {
                            resource_key: row.get(0)?,
                            operation_id: row.get(1)?,
                            operation: row.get(2)?,
                            owner_pid: row.get::<_, i64>(3)? as u32,
                            started_at: row.get(4)?,
                            heartbeat_at: row.get(5)?,
                        })))
                    },
                )
                .optional()?;
            if let Some(busy) = busy {
                return Err(busy);
            }
            transaction.execute(
                "INSERT INTO resource_locks(resource_key,operation_id,owner_pid,acquired_at,heartbeat_at) VALUES(?1,?2,?3,?4,?4)",
                params![resource_key, operation_id, operation.owner_pid, now],
            )?;
        }
        if let Some((idempotency_key, request_sha256)) = idempotency {
            transaction.execute(
                "INSERT INTO operation_idempotency(idempotency_key,request_sha256,operation_id,created_at) VALUES(?1,?2,?3,?4)",
                params![idempotency_key, request_sha256, operation_id, now],
            )?;
        }
        transaction.commit()?;
        self.operation(&operation_id)?
            .map(AdmittedOperation::Started)
            .ok_or_else(|| {
                StateError::Invariant("operation disappeared after atomic acquire".to_owned())
            })
    }

    pub fn begin_operation_session(
        &self,
        operation: NewOperation<'_>,
        resource_keys: &[String],
    ) -> Result<OperationSession<'_>, StateError> {
        let operation = self.begin_operation(operation, resource_keys)?;
        let heartbeat = self
            .database_path()?
            .filter(|path| !path.as_os_str().is_empty())
            .map(|path| OperationHeartbeat::spawn(path, operation.operation_id.clone()));
        Ok(OperationSession {
            store: self,
            operation,
            heartbeat,
            finished: false,
        })
    }

    pub fn operation(&self, operation_id: &str) -> Result<Option<OperationRecord>, StateError> {
        self.connection
            .query_row(OPERATION_SELECT, [operation_id], map_operation)
            .optional()
            .map_err(StateError::from)
    }

    pub fn operation_for_idempotency(
        &self,
        idempotency_key: &str,
        request_sha256: &str,
    ) -> Result<Option<OperationRecord>, StateError> {
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 200 {
            return Err(StateError::Invariant(
                "IDEMPOTENCY_KEY_INVALID: key must contain 1 to 200 bytes".to_owned(),
            ));
        }
        let existing = self
            .connection
            .query_row(
                "SELECT request_sha256,operation_id FROM operation_idempotency WHERE idempotency_key=?1",
                [idempotency_key],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        let Some((existing_sha256, operation_id)) = existing else {
            return Ok(None);
        };
        if existing_sha256 != request_sha256 {
            return Err(StateError::Invariant(format!(
                "IDEMPOTENCY_CONFLICT: key {idempotency_key:?} was already used for a different normalized request"
            )));
        }
        self.operation(&operation_id)
    }

    pub fn operations(
        &self,
        project_id: &str,
        branch_id: Option<&str>,
    ) -> Result<Vec<OperationRecord>, StateError> {
        if let Some(branch_id) = branch_id {
            let mut statement = self
                .connection
                .prepare(OPERATION_SELECT_BY_PROJECT_BRANCH)?;
            let rows = statement.query_map(params![project_id, branch_id], map_operation)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StateError::from)
        } else {
            let mut statement = self.connection.prepare(OPERATION_SELECT_BY_PROJECT)?;
            let rows = statement.query_map([project_id], map_operation)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StateError::from)
        }
    }

    pub fn active_operations(&self) -> Result<Vec<OperationRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT task_id,project_id,branch_id,operation,status,attempt,request_json,response_json,error_code,retryable,started_at,finished_at,previous_lifecycle,checkpoint,heartbeat_at,owner_pid,safe_state,cancellable,error_message,next_actions_json,updated_at,owner_process_started_at,owner_user_sid FROM tasks WHERE status IN ('RUNNING','CANCEL_REQUESTED') ORDER BY started_at,task_id",
        )?;
        statement
            .query_map([], map_operation)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn recent_operations(
        &self,
        project_id: &str,
        limit: u32,
    ) -> Result<Vec<OperationRecord>, StateError> {
        let mut statement = self.connection.prepare(OPERATION_SELECT_RECENT)?;
        let rows = statement.query_map(params![project_id, limit], map_operation)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn operation_resource_locks(
        &self,
        operation_id: &str,
    ) -> Result<Vec<ResourceLockRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT resource_key,operation_id,owner_pid,acquired_at,heartbeat_at FROM resource_locks WHERE operation_id=?1 ORDER BY resource_key",
        )?;
        let rows = statement.query_map([operation_id], map_resource_lock)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn active_resource_locks(
        &self,
        project_id: &str,
    ) -> Result<Vec<ResourceLockRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT l.resource_key,l.operation_id,l.owner_pid,l.acquired_at,l.heartbeat_at FROM resource_locks l JOIN tasks t ON t.task_id=l.operation_id WHERE t.project_id=?1 ORDER BY l.resource_key",
        )?;
        let rows = statement.query_map([project_id], map_resource_lock)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn heartbeat_operation(
        &self,
        operation_id: &str,
        checkpoint: Option<&str>,
    ) -> Result<(), StateError> {
        let now = Utc::now().to_rfc3339();
        let updated = self.connection.execute(
            "UPDATE tasks SET checkpoint=COALESCE(?2,checkpoint),heartbeat_at=?3,updated_at=?3 WHERE task_id=?1 AND status IN ('RUNNING','CANCEL_REQUESTED')",
            params![operation_id, checkpoint, now],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "operation {operation_id:?} is not active"
            )));
        }
        self.connection.execute(
            "UPDATE resource_locks SET heartbeat_at=?2 WHERE operation_id=?1",
            params![operation_id, now],
        )?;
        Ok(())
    }

    pub fn request_operation_cancel(&self, operation_id: &str) -> Result<(), StateError> {
        let now = Utc::now().to_rfc3339();
        let updated = self.connection.execute(
            "UPDATE tasks SET status='CANCEL_REQUESTED',heartbeat_at=?2,updated_at=?2 WHERE task_id=?1 AND status='RUNNING' AND cancellable=1",
            params![operation_id, now],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "operation {operation_id:?} is not running and cancellable"
            )));
        }
        Ok(())
    }

    pub fn operation_cancel_requested(&self, operation_id: &str) -> Result<bool, StateError> {
        self.connection
            .query_row(
                "SELECT status='CANCEL_REQUESTED' FROM tasks WHERE task_id=?1",
                [operation_id],
                |row| row.get(0),
            )
            .optional()
            .map(|value| value.unwrap_or(false))
            .map_err(StateError::from)
    }

    pub fn complete_operation(
        &self,
        operation_id: &str,
        response: Option<&Value>,
    ) -> Result<(), StateError> {
        self.finish_operation(
            operation_id,
            OperationStatus::Succeeded,
            response,
            None,
            None,
            false,
            "COMPLETED",
            &Value::Array(Vec::new()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fail_operation(
        &self,
        operation_id: &str,
        error_code: &str,
        error_message: &str,
        retryable: bool,
        safe_state: &str,
        next_actions: &Value,
    ) -> Result<(), StateError> {
        self.finish_operation(
            operation_id,
            OperationStatus::Failed,
            None,
            Some(error_code),
            Some(error_message),
            retryable,
            safe_state,
            next_actions,
        )
    }

    pub fn interrupt_operation(
        &self,
        operation_id: &str,
        error_message: &str,
        safe_state: &str,
        next_actions: &Value,
    ) -> Result<(), StateError> {
        self.finish_operation(
            operation_id,
            OperationStatus::Interrupted,
            None,
            Some("HOST_PROCESS_INTERRUPTED"),
            Some(error_message),
            true,
            safe_state,
            next_actions,
        )
    }

    pub fn create_payload(&self, payload: NewPayload<'_>) -> Result<PayloadRecord, StateError> {
        let now = Utc::now().to_rfc3339();
        self.connection.execute(
            "INSERT INTO payloads(payload_id,project_id,branch_id,branch_instance_id,materialization_id,display_name,host_source_path,guest_root,entry_relative_path,entry_guest_path,entry_sha256,manifest_json,manifest_sha256,total_size_bytes,file_count,status,created_operation_id,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,'STAGED',?16,?17,?17)",
            params![
                payload.payload_id,
                payload.project_id,
                payload.branch_id,
                payload.branch_instance_id,
                payload.materialization_id,
                payload.display_name,
                payload.host_source_path,
                payload.guest_root,
                payload.entry_relative_path,
                payload.entry_guest_path,
                payload.entry_sha256,
                serde_json::to_string(payload.manifest)?,
                payload.manifest_sha256,
                payload.total_size_bytes,
                payload.file_count,
                payload.created_operation_id,
                now,
            ],
        )?;
        self.payload(payload.payload_id)?
            .ok_or_else(|| StateError::Invariant("payload disappeared after insert".to_owned()))
    }

    pub fn payload(&self, payload_id: &str) -> Result<Option<PayloadRecord>, StateError> {
        self.connection
            .query_row(PAYLOAD_SELECT, [payload_id], map_payload)
            .optional()
            .map_err(StateError::from)
    }

    pub fn payloads_for_instance(
        &self,
        branch_instance_id: &str,
    ) -> Result<Vec<PayloadRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT payload_id,project_id,branch_id,branch_instance_id,materialization_id,display_name,host_source_path,guest_root,entry_relative_path,entry_guest_path,entry_sha256,manifest_json,manifest_sha256,total_size_bytes,file_count,status,created_operation_id,created_at,updated_at FROM payloads WHERE branch_instance_id=?1 ORDER BY created_at DESC,payload_id DESC",
        )?;
        statement
            .query_map([branch_instance_id], map_payload)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn update_payload_status(
        &self,
        payload_id: &str,
        expected_status: &str,
        status: &str,
    ) -> Result<PayloadRecord, StateError> {
        let updated = self.connection.execute(
            "UPDATE payloads SET status=?3,updated_at=?4 WHERE payload_id=?1 AND status=?2",
            params![payload_id, expected_status, status, Utc::now().to_rfc3339()],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "payload {payload_id:?} is not in expected status {expected_status:?}"
            )));
        }
        self.payload(payload_id)?
            .ok_or_else(|| StateError::Invariant("payload disappeared after update".to_owned()))
    }

    pub fn create_payload_run(
        &self,
        run: NewPayloadRun<'_>,
    ) -> Result<PayloadRunRecord, StateError> {
        let now = Utc::now().to_rfc3339();
        self.connection.execute(
            "INSERT INTO payload_runs(run_id,payload_id,project_id,branch_id,branch_instance_id,materialization_id,execution_profile,argv_json,timeout_seconds,plan_hash,plan_json,agent_request_id,status,created_operation_id,created_at,started_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'RUNNING',?13,?14,?14)",
            params![
                run.run_id,
                run.payload_id,
                run.project_id,
                run.branch_id,
                run.branch_instance_id,
                run.materialization_id,
                run.execution_profile,
                serde_json::to_string(run.argv)?,
                run.timeout_seconds,
                run.plan_hash,
                serde_json::to_string(run.plan)?,
                run.agent_request_id,
                run.created_operation_id,
                now,
            ],
        )?;
        self.payload_run(run.run_id)?
            .ok_or_else(|| StateError::Invariant("payload run disappeared after insert".to_owned()))
    }

    pub fn payload_run(&self, run_id: &str) -> Result<Option<PayloadRunRecord>, StateError> {
        self.connection
            .query_row(PAYLOAD_RUN_SELECT, [run_id], map_payload_run)
            .optional()
            .map_err(StateError::from)
    }

    pub fn payload_runs_for_payload(
        &self,
        payload_id: &str,
    ) -> Result<Vec<PayloadRunRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT run_id,payload_id,project_id,branch_id,branch_instance_id,materialization_id,execution_profile,argv_json,timeout_seconds,plan_hash,plan_json,agent_request_id,process_id,status,termination_kind,exit_code,result_json,receipt_id,created_operation_id,created_at,started_at,finished_at FROM payload_runs WHERE payload_id=?1 ORDER BY created_at DESC,run_id DESC",
        )?;
        statement
            .query_map([payload_id], map_payload_run)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn payload_run_for_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<PayloadRunRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT run_id,payload_id,project_id,branch_id,branch_instance_id,materialization_id,execution_profile,argv_json,timeout_seconds,plan_hash,plan_json,agent_request_id,process_id,status,termination_kind,exit_code,result_json,receipt_id,created_operation_id,created_at,started_at,finished_at FROM payload_runs WHERE created_operation_id=?1",
                [operation_id],
                map_payload_run,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn set_payload_run_process_id(
        &self,
        run_id: &str,
        process_id: u32,
    ) -> Result<PayloadRunRecord, StateError> {
        let updated = self.connection.execute(
            "UPDATE payload_runs SET process_id=?2 WHERE run_id=?1 AND status='RUNNING' AND process_id IS NULL",
            params![run_id, process_id],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "payload run {run_id:?} cannot bind process ID"
            )));
        }
        self.payload_run(run_id)?.ok_or_else(|| {
            StateError::Invariant("payload run disappeared after process binding".to_owned())
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_payload_run(
        &self,
        run_id: &str,
        status: &str,
        termination_kind: &str,
        exit_code: Option<u32>,
        result: &Value,
        receipt_id: Option<&str>,
    ) -> Result<PayloadRunRecord, StateError> {
        let updated = self.connection.execute(
            "UPDATE payload_runs SET status=?2,termination_kind=?3,exit_code=?4,result_json=?5,receipt_id=?6,finished_at=?7 WHERE run_id=?1 AND status='RUNNING'",
            params![
                run_id,
                status,
                termination_kind,
                exit_code,
                serde_json::to_string(result)?,
                receipt_id,
                Utc::now().to_rfc3339(),
            ],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "payload run {run_id:?} is not running"
            )));
        }
        self.payload_run(run_id)?
            .ok_or_else(|| StateError::Invariant("payload run disappeared after update".to_owned()))
    }

    pub fn attach_payload_run_receipt(
        &self,
        run_id: &str,
        receipt_id: &str,
    ) -> Result<PayloadRunRecord, StateError> {
        let updated = self.connection.execute(
            "UPDATE payload_runs SET receipt_id=?2 WHERE run_id=?1 AND receipt_id IS NULL",
            params![run_id, receipt_id],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "payload run {run_id:?} cannot attach receipt"
            )));
        }
        self.payload_run(run_id)?.ok_or_else(|| {
            StateError::Invariant("payload run disappeared after receipt update".to_owned())
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_operation(
        &self,
        operation_id: &str,
        status: OperationStatus,
        response: Option<&Value>,
        error_code: Option<&str>,
        error_message: Option<&str>,
        retryable: bool,
        safe_state: &str,
        next_actions: &Value,
    ) -> Result<(), StateError> {
        let now = Utc::now().to_rfc3339();
        let response_json = response.map(serde_json::to_string).transpose()?;
        let next_actions_json = serde_json::to_string(next_actions)?;
        let transaction = self.connection.unchecked_transaction()?;
        let (request_value, operation_name, project_id, branch_id): (
            String,
            String,
            String,
            Option<String>,
        ) = transaction.query_row(
            "SELECT request_json,operation,project_id,branch_id FROM tasks WHERE task_id=?1",
            [operation_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        let updated = transaction.execute(
            "UPDATE tasks SET status=?2,response_json=?3,error_code=?4,error_message=?5,retryable=?6,safe_state=?7,next_actions_json=?8,heartbeat_at=?9,updated_at=?9,finished_at=?9 WHERE task_id=?1 AND status IN ('RUNNING','CANCEL_REQUESTED')",
            params![operation_id,status.to_string(),response_json,error_code,error_message,retryable,safe_state,next_actions_json,now],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "operation {operation_id:?} is not active"
            )));
        }
        transaction.execute(
            "DELETE FROM resource_locks WHERE operation_id=?1",
            [operation_id],
        )?;
        let sequence: u32 = transaction.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM operation_events WHERE operation_id=?1",
            [operation_id],
            |row| row.get(0),
        )?;
        let terminal_payload = serde_json::json!({
            "status":status,
            "safe_state":safe_state,
            "error_code":error_code,
            "error_message":error_message,
            "response":response,
        });
        transaction.execute(
            "INSERT INTO operation_events(operation_id,sequence,event_type,checkpoint,payload_schema_version,payload_json,idempotency_key,created_at) VALUES(?1,?2,'TERMINAL',?3,1,?4,'terminal',?5)",
            params![operation_id,sequence,status.to_string(),serde_json::to_string(&terminal_payload)?,now],
        )?;
        let receipt_exists: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM operation_receipts WHERE operation_id=?1)",
            [operation_id],
            |row| row.get(0),
        )?;
        if !receipt_exists {
            let request: Value = serde_json::from_str(&request_value)?;
            let request_hash = content_hash(&request)?;
            let before = serde_json::json!({});
            let after = response.cloned().unwrap_or_else(|| serde_json::json!({}));
            let changes = serde_json::json!({
                "operation":operation_name,
                "project_id":project_id,
                "branch_id":branch_id,
                "error_code":error_code,
                "error_message":error_message,
            });
            let warnings = serde_json::json!([]);
            let receipt_hash_payload = serde_json::json!({
                "schema_version":1,
                "operation_id":operation_id,
                "outcome":status,
                "subject_status":safe_state,
                "request_hash":request_hash,
                "plan_hash":Value::Null,
                "before":before,
                "after":after,
                "changes":changes,
                "warnings":warnings,
                "next_actions":next_actions,
            });
            let payload_sha256 = content_hash(&receipt_hash_payload)?;
            transaction.execute(
                "INSERT INTO operation_receipts(receipt_id,operation_id,schema_version,outcome,subject_status,request_hash,plan_hash,before_json,after_json,changes_json,warnings_json,next_actions_json,payload_sha256,created_at) VALUES(?1,?2,1,?3,?4,?5,NULL,?6,?7,?8,?9,?10,?11,?12)",
                params![format!("receipt-{}",Uuid::new_v4()),operation_id,status.to_string(),safe_state,request_hash,serde_json::to_string(&before)?,serde_json::to_string(&after)?,serde_json::to_string(&changes)?,serde_json::to_string(&warnings)?,serde_json::to_string(next_actions)?,payload_sha256,now],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    fn database_path(&self) -> Result<Option<PathBuf>, StateError> {
        self.connection
            .query_row(
                "SELECT file FROM pragma_database_list WHERE name='main'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map(|value| value.map(PathBuf::from))
            .map_err(StateError::from)
    }
}

const OPERATION_SELECT: &str = "SELECT task_id,project_id,branch_id,operation,status,attempt,request_json,response_json,error_code,retryable,started_at,finished_at,previous_lifecycle,checkpoint,heartbeat_at,owner_pid,safe_state,cancellable,error_message,next_actions_json,updated_at,owner_process_started_at,owner_user_sid FROM tasks WHERE task_id=?1";
const OPERATION_SELECT_BY_PROJECT: &str = "SELECT task_id,project_id,branch_id,operation,status,attempt,request_json,response_json,error_code,retryable,started_at,finished_at,previous_lifecycle,checkpoint,heartbeat_at,owner_pid,safe_state,cancellable,error_message,next_actions_json,updated_at,owner_process_started_at,owner_user_sid FROM tasks WHERE project_id=?1 ORDER BY started_at DESC,task_id DESC";
const OPERATION_SELECT_BY_PROJECT_BRANCH: &str = "SELECT task_id,project_id,branch_id,operation,status,attempt,request_json,response_json,error_code,retryable,started_at,finished_at,previous_lifecycle,checkpoint,heartbeat_at,owner_pid,safe_state,cancellable,error_message,next_actions_json,updated_at,owner_process_started_at,owner_user_sid FROM tasks WHERE project_id=?1 AND branch_id=?2 ORDER BY started_at DESC,task_id DESC";
const OPERATION_SELECT_RECENT: &str = "SELECT task_id,project_id,branch_id,operation,status,attempt,request_json,response_json,error_code,retryable,started_at,finished_at,previous_lifecycle,checkpoint,heartbeat_at,owner_pid,safe_state,cancellable,error_message,next_actions_json,updated_at,owner_process_started_at,owner_user_sid FROM tasks WHERE project_id=?1 ORDER BY started_at DESC,task_id DESC LIMIT ?2";
const PAYLOAD_SELECT: &str = "SELECT payload_id,project_id,branch_id,branch_instance_id,materialization_id,display_name,host_source_path,guest_root,entry_relative_path,entry_guest_path,entry_sha256,manifest_json,manifest_sha256,total_size_bytes,file_count,status,created_operation_id,created_at,updated_at FROM payloads WHERE payload_id=?1";
const PAYLOAD_RUN_SELECT: &str = "SELECT run_id,payload_id,project_id,branch_id,branch_instance_id,materialization_id,execution_profile,argv_json,timeout_seconds,plan_hash,plan_json,agent_request_id,process_id,status,termination_kind,exit_code,result_json,receipt_id,created_operation_id,created_at,started_at,finished_at FROM payload_runs WHERE run_id=?1";

fn map_payload(row: &rusqlite::Row<'_>) -> rusqlite::Result<PayloadRecord> {
    let manifest: String = row.get(11)?;
    Ok(PayloadRecord {
        payload_id: row.get(0)?,
        project_id: row.get(1)?,
        branch_id: row.get(2)?,
        branch_instance_id: row.get(3)?,
        materialization_id: row.get(4)?,
        display_name: row.get(5)?,
        host_source_path: PathBuf::from(row.get::<_, String>(6)?),
        guest_root: row.get(7)?,
        entry_relative_path: row.get(8)?,
        entry_guest_path: row.get(9)?,
        entry_sha256: row.get(10)?,
        manifest: serde_json::from_str(&manifest).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                11,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        manifest_sha256: row.get(12)?,
        total_size_bytes: row.get(13)?,
        file_count: row.get(14)?,
        status: row.get(15)?,
        created_operation_id: row.get(16)?,
        created_at: parse_date(row.get::<_, String>(17)?)?,
        updated_at: parse_date(row.get::<_, String>(18)?)?,
    })
}

fn map_payload_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<PayloadRunRecord> {
    let argv: String = row.get(7)?;
    let plan: String = row.get(10)?;
    let result: Option<String> = row.get(16)?;
    Ok(PayloadRunRecord {
        run_id: row.get(0)?,
        payload_id: row.get(1)?,
        project_id: row.get(2)?,
        branch_id: row.get(3)?,
        branch_instance_id: row.get(4)?,
        materialization_id: row.get(5)?,
        execution_profile: row.get(6)?,
        argv: serde_json::from_str(&argv).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                7,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        timeout_seconds: row.get(8)?,
        plan_hash: row.get(9)?,
        plan: serde_json::from_str(&plan).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                10,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        agent_request_id: row.get(11)?,
        process_id: row.get(12)?,
        status: row.get(13)?,
        termination_kind: row.get(14)?,
        exit_code: row.get(15)?,
        result: result
            .map(|value| {
                serde_json::from_str(&value).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        16,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })
            })
            .transpose()?,
        receipt_id: row.get(17)?,
        created_operation_id: row.get(18)?,
        created_at: parse_date(row.get::<_, String>(19)?)?,
        started_at: parse_date(row.get::<_, String>(20)?)?,
        finished_at: row
            .get::<_, Option<String>>(21)?
            .map(parse_date)
            .transpose()?,
    })
}

impl<'a> OperationSession<'a> {
    pub fn record(&self) -> &OperationRecord {
        &self.operation
    }

    pub fn checkpoint(&self, checkpoint: &str) -> Result<(), StateError> {
        self.store
            .heartbeat_operation(&self.operation.operation_id, Some(checkpoint))
    }

    pub fn cancel_requested(&self) -> Result<bool, StateError> {
        self.store
            .operation_cancel_requested(&self.operation.operation_id)
    }

    pub fn succeed(mut self, response: Option<&Value>) -> Result<(), StateError> {
        self.stop_heartbeat();
        self.store
            .complete_operation(&self.operation.operation_id, response)?;
        self.finished = true;
        Ok(())
    }

    pub fn fail(
        mut self,
        error_code: &str,
        error_message: &str,
        retryable: bool,
        safe_state: &str,
        next_actions: &Value,
    ) -> Result<(), StateError> {
        self.stop_heartbeat();
        self.store.fail_operation(
            &self.operation.operation_id,
            error_code,
            error_message,
            retryable,
            safe_state,
            next_actions,
        )?;
        self.finished = true;
        Ok(())
    }

    pub fn interrupt(
        mut self,
        error_message: &str,
        safe_state: &str,
        next_actions: &Value,
    ) -> Result<(), StateError> {
        self.stop_heartbeat();
        self.store.interrupt_operation(
            &self.operation.operation_id,
            error_message,
            safe_state,
            next_actions,
        )?;
        self.finished = true;
        Ok(())
    }

    fn stop_heartbeat(&mut self) {
        if let Some(heartbeat) = &mut self.heartbeat {
            heartbeat.stop();
        }
    }
}

impl Drop for OperationSession<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.stop_heartbeat();
        let next_actions = serde_json::json!([
            format!("winbranch operation show {}", self.operation.operation_id),
            "inspect status and live resource state before retrying"
        ]);
        let _ = self.store.interrupt_operation(
            &self.operation.operation_id,
            "operation session ended without an explicit success or failure result",
            "CHECK_STATUS_BEFORE_RETRY",
            &next_actions,
        );
        self.finished = true;
    }
}

impl OperationHeartbeat {
    fn spawn(database_path: PathBuf, operation_id: String) -> Self {
        let (stop, receiver) = mpsc::channel();
        let worker = thread::spawn(move || {
            let Ok(connection) = rusqlite::Connection::open(database_path) else {
                return;
            };
            let _ = connection.busy_timeout(Duration::from_secs(2));
            loop {
                match receiver.recv_timeout(Duration::from_secs(5)) {
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
                    Err(RecvTimeoutError::Timeout) => {
                        let now = Utc::now().to_rfc3339();
                        let updated = connection.execute(
                            "UPDATE tasks SET heartbeat_at=?2,updated_at=?2 WHERE task_id=?1 AND status IN ('RUNNING','CANCEL_REQUESTED')",
                            params![operation_id, now],
                        );
                        if !matches!(updated, Ok(1)) {
                            return;
                        }
                        let _ = connection.execute(
                            "UPDATE resource_locks SET heartbeat_at=?2 WHERE operation_id=?1",
                            params![operation_id, now],
                        );
                    }
                }
            }
        });
        Self {
            stop,
            worker: Some(worker),
        }
    }

    fn stop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn map_operation(row: &rusqlite::Row<'_>) -> Result<OperationRecord, rusqlite::Error> {
    let status: String = row.get(4)?;
    let request: String = row.get(6)?;
    let response: Option<String> = row.get(7)?;
    let next_actions: String = row.get(19)?;
    Ok(OperationRecord {
        operation_id: row.get(0)?,
        project_id: row.get(1)?,
        branch_id: row.get(2)?,
        operation: row.get(3)?,
        status: OperationStatus::from_str(&status).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                4,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
            )
        })?,
        attempt: row.get(5)?,
        request: serde_json::from_str(&request).map_err(super::json_sql_error)?,
        response: response
            .map(|value| serde_json::from_str(&value).map_err(super::json_sql_error))
            .transpose()?,
        error_code: row.get(8)?,
        retryable: row.get::<_, i64>(9)? != 0,
        started_at: parse_date(row.get(10)?)?,
        finished_at: row
            .get::<_, Option<String>>(11)?
            .map(parse_date)
            .transpose()?,
        previous_lifecycle: row.get(12)?,
        checkpoint: row.get(13)?,
        heartbeat_at: parse_date(row.get(14)?)?,
        owner_pid: row.get::<_, Option<i64>>(15)?.map(|value| value as u32),
        safe_state: row.get(16)?,
        cancellable: row.get::<_, i64>(17)? != 0,
        error_message: row.get(18)?,
        next_actions: serde_json::from_str(&next_actions).map_err(super::json_sql_error)?,
        updated_at: parse_date(row.get(20)?)?,
        owner_process_started_at: row.get::<_, Option<i64>>(21)?.map(|value| value as u64),
        owner_user_sid: row.get(22)?,
    })
}

fn map_resource_lock(row: &rusqlite::Row<'_>) -> Result<ResourceLockRecord, rusqlite::Error> {
    Ok(ResourceLockRecord {
        resource_key: row.get(0)?,
        operation_id: row.get(1)?,
        owner_pid: row.get::<_, i64>(2)? as u32,
        acquired_at: parse_date(row.get(3)?)?,
        heartbeat_at: parse_date(row.get(4)?)?,
    })
}

fn map_daemon_lease(row: &rusqlite::Row<'_>) -> Result<DaemonLeaseRecord, rusqlite::Error> {
    Ok(DaemonLeaseRecord {
        lease_name: row.get(0)?,
        daemon_epoch: row.get(1)?,
        worker_epoch: row.get(2)?,
        owner_pid: row.get::<_, i64>(3)? as u32,
        owner_user_sid: row.get(4)?,
        status: row.get(5)?,
        started_at: parse_date(row.get(6)?)?,
        heartbeat_at: parse_date(row.get(7)?)?,
    })
}

fn map_iso(row: &rusqlite::Row<'_>) -> Result<IsoResource, rusqlite::Error> {
    let images: String = row.get(10)?;
    Ok(IsoResource {
        iso_id: row.get(0)?,
        canonical_path: row.get(1)?,
        size_bytes: row.get(2)?,
        sha256: row.get(3)?,
        os_type_id: row.get(4)?,
        os_version: row.get(5)?,
        os_flavor: row.get(6)?,
        languages: row.get(7)?,
        hints: row.get(8)?,
        unattended_supported: row.get::<_, Option<i64>>(9)?.map(|value| value != 0),
        images: serde_json::from_str(&images).map_err(super::json_sql_error)?,
        status: row.get(11)?,
        last_error: row.get(12)?,
        created_at: parse_date(row.get(13)?)?,
        updated_at: parse_date(row.get(14)?)?,
    })
}

fn map_native_base(row: &rusqlite::Row<'_>) -> Result<NativeBaseRecord, rusqlite::Error> {
    let spec: String = row.get(3)?;
    let state: String = row.get(5)?;
    let identity: Option<String> = row.get(16)?;
    Ok(NativeBaseRecord {
        project_id: row.get(0)?,
        base_id: row.get(1)?,
        spec_hash: row.get(2)?,
        spec: serde_json::from_str(&spec).map_err(super::json_sql_error)?,
        spec_source_path: row.get(4)?,
        state: BaseState::from_str(&state).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
            )
        })?,
        vm_name: row.get(6)?,
        vm_uuid: row.get(7)?,
        medium_uuid: row.get(8)?,
        medium_path: row.get(9)?,
        snapshot_name: row.get(10)?,
        snapshot_uuid: row.get(11)?,
        iso_id: row.get(12)?,
        iso_sha256: row.get(13)?,
        ownership_marker: row.get(14)?,
        sealed: row.get::<_, i64>(15)? != 0,
        os_identity: identity
            .map(|value| serde_json::from_str(&value).map_err(super::json_sql_error))
            .transpose()?,
        guest_additions_version: row.get(17)?,
        agent_version: row.get(18)?,
        last_verified_step: row.get(19)?,
        last_error: row.get(20)?,
        retryable: row.get::<_, i64>(21)? != 0,
        created_at: parse_date(row.get(22)?)?,
        updated_at: parse_date(row.get(23)?)?,
    })
}

fn map_native_branch(row: &rusqlite::Row<'_>) -> Result<NativeBranchRecord, rusqlite::Error> {
    let state: String = row.get(6)?;
    let identity: Option<String> = row.get(17)?;
    let kb_state: Option<String> = row.get(18)?;
    Ok(NativeBranchRecord {
        project_id: row.get(0)?,
        branch_id: row.get(1)?,
        base_id: row.get(2)?,
        clone_name: row.get(3)?,
        recipe_hash: row.get(4)?,
        kb_number: row.get(5)?,
        state: NativeBranchState::from_str(&state).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
            )
        })?,
        vm_uuid: row.get(7)?,
        base_vm_uuid: row.get(8)?,
        snapshot_uuid: row.get(9)?,
        root_medium_uuid: row.get(10)?,
        differencing_medium_uuid: row.get(11)?,
        mac_address: row.get(12)?,
        guest_debug_enabled: row.get::<_, i64>(13)? != 0,
        legacy_host_debugger_state: row.get(14)?,
        debug_pipe: row.get(15)?,
        legacy_windbg_pid: row.get::<_, Option<i64>>(16)?.map(|value| value as u32),
        agent_identity: identity
            .map(|value| serde_json::from_str(&value).map_err(super::json_sql_error))
            .transpose()?,
        kb_state: kb_state
            .map(|value| serde_json::from_str(&value).map_err(super::json_sql_error))
            .transpose()?,
        last_verified_step: row.get(19)?,
        last_error: row.get(20)?,
        retryable: row.get::<_, i64>(21)? != 0,
        created_at: parse_date(row.get(22)?)?,
        updated_at: parse_date(row.get(23)?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_database_is_bound_to_exactly_one_hypervisor_provider() {
        let store = StateStore::open_memory().unwrap();
        store.claim_hypervisor_provider("virtualbox").unwrap();
        store.claim_hypervisor_provider("virtualbox").unwrap();

        let mismatch = store.claim_hypervisor_provider("hyper-v").unwrap_err();
        assert!(
            mismatch
                .to_string()
                .contains("HYPERVISOR_PROVIDER_MISMATCH")
        );
        assert!(
            store
                .claim_hypervisor_provider("VMware Workstation")
                .unwrap_err()
                .to_string()
                .contains("INVALID_HYPERVISOR_PROVIDER")
        );
    }

    #[test]
    fn same_iso_path_with_new_hash_is_drifted() {
        let store = StateStore::open_memory().unwrap();
        let images = serde_json::json!([]);
        let first = store
            .save_iso_fingerprint(IsoFingerprint {
                canonical_path: "C:\\windows.iso",
                size_bytes: 1,
                sha256: "aa",
                os_type_id: Some("Windows10_64"),
                os_version: None,
                os_flavor: None,
                languages: None,
                hints: None,
                unattended_supported: Some(true),
                images: &images,
                status: "READY",
                last_error: None,
            })
            .unwrap();
        let second = store
            .save_iso_fingerprint(IsoFingerprint {
                canonical_path: "C:\\windows.iso",
                size_bytes: 2,
                sha256: "bb",
                os_type_id: Some("Windows10_64"),
                os_version: None,
                os_flavor: None,
                languages: None,
                hints: None,
                unattended_supported: Some(true),
                images: &images,
                status: "READY",
                last_error: None,
            })
            .unwrap();
        assert_eq!(first.iso_id, second.iso_id);
        assert_eq!(second.status, "DRIFTED");
        assert_eq!(second.sha256, "aa");
        let repeated = store
            .save_iso_fingerprint(IsoFingerprint {
                canonical_path: "C:\\windows.iso",
                size_bytes: 2,
                sha256: "bb",
                os_type_id: Some("Windows10_64"),
                os_version: None,
                os_flavor: None,
                languages: None,
                hints: None,
                unattended_supported: Some(true),
                images: &images,
                status: "READY",
                last_error: None,
            })
            .unwrap();
        assert_eq!(repeated.status, "DRIFTED");
        assert_eq!(repeated.sha256, "aa");
    }

    #[test]
    fn migration_v14_preserves_core_metadata_and_removes_deferred_network_transport() {
        let store = StateStore::open_memory().unwrap();
        let version: u32 = store
            .connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 21);
        let context = store
            .claim_host_execution_context(
                "virtualbox-control",
                "S-1-5-21-1000",
                "DESKTOP\\operator",
                "medium",
                false,
            )
            .unwrap();
        assert_eq!(context.user_sid, "S-1-5-21-1000");
        assert!(!context.elevated);
        let repeated = store
            .claim_host_execution_context(
                "virtualbox-control",
                "S-1-5-21-1000",
                "DESKTOP\\operator",
                "medium",
                false,
            )
            .unwrap();
        assert_eq!(repeated.created_at, context.created_at);
        let mismatch = store
            .claim_host_execution_context(
                "virtualbox-control",
                "S-1-5-21-2000",
                "DESKTOP\\other",
                "medium",
                false,
            )
            .unwrap_err()
            .to_string();
        assert!(mismatch.contains("EXECUTION_CONTEXT_MISMATCH"));
        store
            .save_plaintext_credential("guest-admin", "lab-admin", Some("winbranch"), "secret")
            .unwrap();
        let credential = store
            .plaintext_credential("guest-admin", "lab-admin")
            .unwrap()
            .unwrap();
        assert_eq!(credential.username.as_deref(), Some("winbranch"));
        assert_eq!(credential.secret, "secret");
        store
            .save_project("lab", "spec", &serde_json::json!({"base": "base"}))
            .unwrap();
        let images = serde_json::json!([]);
        let iso = store
            .save_iso_fingerprint(IsoFingerprint {
                canonical_path: "C:\\windows.iso",
                size_bytes: 1,
                sha256: "aa",
                os_type_id: Some("Windows10_64"),
                os_version: None,
                os_flavor: None,
                languages: None,
                hints: None,
                unattended_supported: Some(true),
                images: &images,
                status: "READY",
                last_error: None,
            })
            .unwrap();
        let spec = serde_json::json!({"project":"lab","base_id":"base"});
        let base = store
            .ensure_native_base(NewNativeBase {
                project_id: "lab",
                base_id: "base",
                spec_hash: "spec",
                spec: &spec,
                spec_source_path: "C:\\recipes\\base.yaml",
                vm_name: "[SEALED] base",
                snapshot_name: "frozen-base",
                iso_id: &iso.iso_id,
                iso_sha256: &iso.sha256,
                ownership_marker: "winbranch/lab/base/spec",
            })
            .unwrap();
        assert_eq!(
            base.spec_source_path.as_deref(),
            Some("C:\\recipes\\base.yaml")
        );
        store
            .ensure_native_branch(NewNativeBranch {
                project_id: "lab",
                branch_id: "branch",
                base_id: "base",
                clone_name: "branch",
                recipe_hash: "recipe",
                kb_number: Some("KB1"),
            })
            .unwrap();
        assert_eq!(
            store.native_branch_projects("branch").unwrap(),
            vec!["lab".to_owned()]
        );
        let invalid_base = store
            .update_native_base_state("lab", "base", BaseState::Sealed, None, None, false)
            .unwrap_err()
            .to_string();
        assert!(invalid_base.contains("INVALID_LIFECYCLE_TRANSITION"));
        let invalid_branch = store
            .update_native_branch_state(
                "lab",
                "branch",
                NativeBranchState::Ready,
                None,
                None,
                false,
            )
            .unwrap_err()
            .to_string();
        assert!(invalid_branch.contains("INVALID_LIFECYCLE_TRANSITION"));
        store
            .update_native_branch_state(
                "lab",
                "branch",
                NativeBranchState::Cloning,
                Some("clone_start"),
                None,
                true,
            )
            .unwrap();
        for removed_table in [
            "base_classic_debug_tools",
            "branch_kdnet_relays",
            "host_network_resources",
        ] {
            let count: u32 = store
                .connection
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    [removed_table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 0, "removed transport table must not remain");
        }
    }

    #[test]
    fn workspace_project_cursor_is_explicit_persistent_and_validated() {
        let store = StateStore::open_memory().unwrap();
        assert_eq!(store.current_project().unwrap(), None);
        assert!(store.set_current_project("missing").is_err());
        store
            .save_project("alpha", "recipe-a", &serde_json::json!({}))
            .unwrap();
        store
            .save_project("beta", "recipe-b", &serde_json::json!({}))
            .unwrap();
        store.set_current_project("beta").unwrap();
        assert_eq!(store.current_project().unwrap().as_deref(), Some("beta"));
        store.set_cursor("beta", "branch-b").unwrap();
        assert!(!store.clear_cursor_if("beta", "other").unwrap());
        assert!(store.clear_cursor_if("beta", "branch-b").unwrap());
        assert_eq!(store.cursor("beta").unwrap(), None);
    }

    #[test]
    fn operations_atomically_lock_resources_and_release_them_on_success() {
        let store = StateStore::open_memory().unwrap();
        let request = serde_json::json!({"branch": "branch-a"});
        let resources = vec![
            "project/lab/branch/branch-a".to_owned(),
            "vm/11111111-1111-1111-1111-111111111111".to_owned(),
        ];
        let first = store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch-a"),
                    operation: "branch.start",
                    request: &request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: 41,
                    owner_process_started_at: Some(4100),
                    owner_user_sid: Some("S-1-5-21-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &resources,
            )
            .unwrap();
        assert_eq!(first.status, OperationStatus::Running);
        assert_eq!(first.attempt, 1);
        assert_eq!(first.owner_process_started_at, Some(4100));
        assert_eq!(first.owner_user_sid.as_deref(), Some("S-1-5-21-test"));
        assert_eq!(
            store
                .operation_resource_locks(&first.operation_id)
                .unwrap()
                .len(),
            2
        );

        let busy = store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch-a"),
                    operation: "debug.guest.enable",
                    request: &request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: 42,
                    owner_process_started_at: Some(4200),
                    owner_user_sid: Some("S-1-5-21-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &resources[..1],
            )
            .unwrap_err();
        assert!(matches!(busy, StateError::Busy(_)));
        assert!(busy.to_string().contains(&first.operation_id));
        assert_eq!(store.operations("lab", Some("branch-a")).unwrap().len(), 1);

        store
            .complete_operation(&first.operation_id, Some(&serde_json::json!({"ok": true})))
            .unwrap();
        let completed = store.operation(&first.operation_id).unwrap().unwrap();
        assert_eq!(completed.status, OperationStatus::Succeeded);
        assert_eq!(completed.response, Some(serde_json::json!({"ok": true})));
        assert!(
            store
                .operation_resource_locks(&first.operation_id)
                .unwrap()
                .is_empty()
        );

        let second = store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch-a"),
                    operation: "branch.start",
                    request: &request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: 43,
                    owner_process_started_at: Some(4300),
                    owner_user_sid: Some("S-1-5-21-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &resources,
            )
            .unwrap();
        assert_eq!(second.attempt, 2);
    }

    #[test]
    fn unclosed_operation_session_is_interrupted_and_unlocks_resources() {
        let store = StateStore::open_memory().unwrap();
        let request = serde_json::json!({});
        let operation_id = {
            let session = store
                .begin_operation_session(
                    NewOperation {
                        project_id: "lab",
                        branch_id: Some("branch-a"),
                        operation: "collect",
                        request: &request,
                        previous_lifecycle: Some("NEEDS_USER_ACTION"),
                        checkpoint: "accepted",
                        owner_pid: 99,
                        owner_process_started_at: Some(9900),
                        owner_user_sid: Some("S-1-5-21-test"),
                        safe_state: "NO_SIDE_EFFECTS_STARTED",
                        cancellable: true,
                    },
                    &["project/lab/branch/branch-a".to_owned()],
                )
                .unwrap();
            session.record().operation_id.clone()
        };
        let interrupted = store.operation(&operation_id).unwrap().unwrap();
        assert_eq!(interrupted.status, OperationStatus::Interrupted);
        assert_eq!(
            interrupted.previous_lifecycle.as_deref(),
            Some("NEEDS_USER_ACTION")
        );
        assert!(
            store
                .operation_resource_locks(&operation_id)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn cancellation_request_keeps_locks_until_a_checkpoint_interrupts() {
        let store = StateStore::open_memory().unwrap();
        let request = serde_json::json!({});
        let operation = store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch-a"),
                    operation: "branch.start",
                    request: &request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: 99,
                    owner_process_started_at: Some(9900),
                    owner_user_sid: Some("S-1-5-21-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &["project/lab/branch/branch-a".to_owned()],
            )
            .unwrap();
        store
            .request_operation_cancel(&operation.operation_id)
            .unwrap();
        let requested = store.operation(&operation.operation_id).unwrap().unwrap();
        assert_eq!(requested.status, OperationStatus::CancelRequested);
        assert_eq!(
            store
                .operation_resource_locks(&operation.operation_id)
                .unwrap()
                .len(),
            1
        );
        store
            .heartbeat_operation(&operation.operation_id, Some("branch_start_preflight"))
            .unwrap();
        assert!(
            store
                .operation_cancel_requested(&operation.operation_id)
                .unwrap()
        );
        store
            .interrupt_operation(
                &operation.operation_id,
                "cancelled at checkpoint",
                "STOPPED_AT_PERSISTED_CHECKPOINT",
                &serde_json::json!([]),
            )
            .unwrap();
        assert!(
            store
                .operation_resource_locks(&operation.operation_id)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn separate_process_connections_observe_the_same_atomic_lock() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("state.db");
        let first_store = StateStore::open(&database).unwrap();
        let second_store = StateStore::open(&database).unwrap();
        let request = serde_json::json!({});
        let resource = vec!["project/lab/branch/shared".to_owned()];
        let first = first_store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("shared"),
                    operation: "branch.start",
                    request: &request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: 100,
                    owner_process_started_at: Some(10000),
                    owner_user_sid: Some("S-1-5-21-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &resource,
            )
            .unwrap();
        let conflict = second_store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("shared"),
                    operation: "branch.stop",
                    request: &request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: 200,
                    owner_process_started_at: Some(20000),
                    owner_user_sid: Some("S-1-5-21-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &resource,
            )
            .unwrap_err();
        assert!(matches!(
            conflict,
            StateError::Busy(details) if details.owner_pid == 100
        ));

        first_store
            .complete_operation(&first.operation_id, None)
            .unwrap();
        let second = second_store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("shared"),
                    operation: "branch.stop",
                    request: &request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: 200,
                    owner_process_started_at: Some(20000),
                    owner_user_sid: Some("S-1-5-21-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &resource,
            )
            .unwrap();
        assert_eq!(second.status, OperationStatus::Running);
    }

    #[test]
    fn payload_records_are_materialization_bound_and_runs_are_terminally_updated() {
        let store = StateStore::open_memory().unwrap();
        let request = serde_json::json!({"payload":"stage"});
        let stage_operation = store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch"),
                    operation: "payload.stage",
                    request: &request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: 1,
                    owner_process_started_at: Some(1),
                    owner_user_sid: Some("S-1-5-21-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &["payload-stage".to_owned()],
            )
            .unwrap();
        store
            .connection
            .execute(
                "INSERT INTO branch_instances(branch_instance_id,project_id,branch_id,base_id,vm_uuid,source_base_snapshot_uuid,recipe_hash,status,created_operation_id,created_at) VALUES('instance','lab','branch','base','vm','snapshot','recipe','ACTIVE',?1,?2)",
                params![stage_operation.operation_id,Utc::now().to_rfc3339()],
            )
            .unwrap();
        store
            .connection
            .execute(
                "INSERT INTO branch_materializations(materialization_id,branch_instance_id,origin,initial_verification_state,working_fingerprint,created_at) VALUES('materialization','instance','CAPTURE','VERIFIED','fingerprint',?1)",
                [Utc::now().to_rfc3339()],
            )
            .unwrap();
        let manifest = serde_json::json!({
            "schema_version":1,
            "files":[{"relative_path":"test.exe","size_bytes":4,"sha256":"abcd"}]
        });
        let payload = store
            .create_payload(NewPayload {
                payload_id: "payload-1",
                project_id: "lab",
                branch_id: "branch",
                branch_instance_id: "instance",
                materialization_id: "materialization",
                display_name: "test.exe",
                host_source_path: "C:\\test.exe",
                guest_root: "C:\\ProgramData\\WinBranch\\exchange\\lab\\branch\\payloads\\payload-1",
                entry_relative_path: "test.exe",
                entry_guest_path: "C:\\ProgramData\\WinBranch\\exchange\\lab\\branch\\payloads\\payload-1\\test.exe",
                entry_sha256: "abcd",
                manifest: &manifest,
                manifest_sha256: "manifest-hash",
                total_size_bytes: 4,
                file_count: 1,
                created_operation_id: &stage_operation.operation_id,
            })
            .unwrap();
        assert_eq!(payload.materialization_id, "materialization");
        assert_eq!(
            store.payloads_for_instance("instance").unwrap(),
            vec![payload.clone()]
        );

        let run_request = serde_json::json!({"payload":"run"});
        let run_operation = store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch"),
                    operation: "payload.run",
                    request: &run_request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: 1,
                    owner_process_started_at: Some(1),
                    owner_user_sid: Some("S-1-5-21-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &["payload-run".to_owned()],
            )
            .unwrap();
        let argv = serde_json::json!(["one", "--two"]);
        let plan = serde_json::json!({"profile":"UNRESTRICTED_USER"});
        let run = store
            .create_payload_run(NewPayloadRun {
                run_id: "run-1",
                payload_id: "payload-1",
                project_id: "lab",
                branch_id: "branch",
                branch_instance_id: "instance",
                materialization_id: "materialization",
                execution_profile: "UNRESTRICTED_USER",
                argv: &argv,
                timeout_seconds: 30,
                plan_hash: "plan-hash",
                plan: &plan,
                agent_request_id: None,
                created_operation_id: &run_operation.operation_id,
            })
            .unwrap();
        assert_eq!(run.status, "RUNNING");
        assert_eq!(run.plan, plan);
        assert_eq!(run.agent_request_id, None);
        assert_eq!(
            store
                .payload_run_for_operation(&run_operation.operation_id)
                .unwrap()
                .unwrap()
                .run_id,
            "run-1"
        );
        let run = store.set_payload_run_process_id("run-1", 4242).unwrap();
        assert_eq!(run.process_id, Some(4242));
        assert_eq!(
            store.payload_runs_for_payload("payload-1").unwrap(),
            vec![run]
        );
        let result = serde_json::json!({"stdout":"ok","stderr":""});
        let run = store
            .finish_payload_run("run-1", "EXITED", "EXITED", Some(0), &result, None)
            .unwrap();
        assert_eq!(run.exit_code, Some(0));
        assert_eq!(run.result, Some(result));
        assert!(run.finished_at.is_some());
    }

    #[test]
    fn schema_v17_is_additively_migrated_to_payload_and_api_schema_v21() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("state.db");
        {
            let store = StateStore::open(&database).unwrap();
            store
                .connection
                .execute_batch(
                    "DROP TABLE payload_runs; DROP TABLE payloads; PRAGMA user_version=17;",
                )
                .unwrap();
        }
        let migrated = StateStore::open(&database).unwrap();
        let version: u32 = migrated
            .connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 21);
        for table in [
            "payloads",
            "payload_runs",
            "operation_idempotency",
            "daemon_leases",
            "api_plan_issuances",
        ] {
            let present: bool = migrated
                .connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(present, "{table} was not recreated by migration v21");
        }
    }

    #[test]
    fn idempotent_admission_replays_and_conflicts_atomically() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("state.db");
        let request = serde_json::json!({"project":"lab","action":"test"});
        let operation = || NewOperation {
            project_id: "lab",
            branch_id: None,
            operation: "api.test",
            request: &request,
            previous_lifecycle: None,
            checkpoint: "accepted",
            owner_pid: 7,
            owner_process_started_at: Some(1),
            owner_user_sid: Some("S-1-test"),
            safe_state: "NO_SIDE_EFFECTS_STARTED",
            cancellable: true,
        };
        let resources = vec!["project/lab".to_owned()];
        let operation_id = {
            let store = StateStore::open(&database).unwrap();
            let first = store
                .begin_idempotent_operation_session(operation(), &resources, "same-key", "hash-a")
                .unwrap();
            match first {
                OperationAdmission::Started(session) => {
                    let operation_id = session.record().operation_id.clone();
                    session
                        .succeed(Some(&serde_json::json!({"kind":"receipt"})))
                        .unwrap();
                    operation_id
                }
                OperationAdmission::Replayed(_) => panic!("first admission must start"),
            }
        };
        let store = StateStore::open(&database).unwrap();
        match store
            .begin_idempotent_operation_session(operation(), &resources, "same-key", "hash-a")
            .unwrap()
        {
            OperationAdmission::Replayed(operation) => {
                assert_eq!(operation.operation_id, operation_id)
            }
            OperationAdmission::Started(_) => panic!("same request must replay"),
        }
        let error = match store.begin_idempotent_operation_session(
            operation(),
            &resources,
            "same-key",
            "hash-b",
        ) {
            Ok(_) => panic!("different request hash must conflict"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("IDEMPOTENCY_CONFLICT"));
        assert_eq!(store.operations("lab", None).unwrap().len(), 1);
    }

    #[test]
    fn api_plan_issuance_is_scope_bound_and_expires() {
        let store = StateStore::open_memory().unwrap();
        let expires_at = store
            .issue_api_plan("plan-a", "branch.destroy/lab/test", 300)
            .unwrap();
        assert!(expires_at > Utc::now());
        store
            .validate_api_plan("plan-a", "branch.destroy/lab/test")
            .unwrap();
        assert!(
            store
                .validate_api_plan("plan-a", "branch.destroy/lab/other")
                .unwrap_err()
                .to_string()
                .contains("PLAN_NOT_ISSUED")
        );
        store
            .connection
            .execute(
                "UPDATE api_plan_issuances SET expires_at=?1 WHERE plan_hash='plan-a'",
                ["2000-01-01T00:00:00+00:00"],
            )
            .unwrap();
        assert!(
            store
                .validate_api_plan("plan-a", "branch.destroy/lab/test")
                .unwrap_err()
                .to_string()
                .contains("PLAN_EXPIRED")
        );
    }

    #[test]
    fn daemon_epoch_replacement_rejects_stale_heartbeats() {
        let store = StateStore::open_memory().unwrap();
        let first = store
            .claim_daemon_lease("control-plane", "daemon-a", "worker-a", 10, "S-1-test")
            .unwrap();
        assert_eq!(first.daemon_epoch, "daemon-a");
        let second = store
            .claim_daemon_lease("control-plane", "daemon-b", "worker-b", 11, "S-1-test")
            .unwrap();
        assert_eq!(second.daemon_epoch, "daemon-b");
        assert_eq!(second.worker_epoch, "worker-b");
        assert!(
            store
                .update_daemon_lease("control-plane", "daemon-a", "READY")
                .unwrap_err()
                .to_string()
                .contains("DAEMON_LEASE_LOST")
        );
        assert_eq!(
            store
                .update_daemon_lease("control-plane", "daemon-b", "READY")
                .unwrap()
                .status,
            "READY"
        );
    }
}
