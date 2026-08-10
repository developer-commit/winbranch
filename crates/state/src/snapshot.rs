use super::{MigrationBackup, StateError, StateStore, json_sql_error, parse_date};
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::HashMap, fmt, str::FromStr};
use uuid::Uuid;
use winbranch_domain::content_hash;

pub(crate) const MIGRATION_14: &str = r#"
CREATE TABLE IF NOT EXISTS branch_instances (
    branch_instance_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    branch_id TEXT NOT NULL,
    base_id TEXT NOT NULL,
    vm_uuid TEXT,
    source_base_snapshot_uuid TEXT,
    recipe_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('ACTIVE','DESTROYED','ORPHANED')),
    created_operation_id TEXT REFERENCES tasks(task_id) ON DELETE RESTRICT,
    destroyed_operation_id TEXT REFERENCES tasks(task_id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL,
    destroyed_at TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_branch_instances_one_active
ON branch_instances(project_id, branch_id)
WHERE status='ACTIVE';

CREATE INDEX IF NOT EXISTS idx_branch_instances_vm
ON branch_instances(vm_uuid);

ALTER TABLE branch_resources_v2 ADD COLUMN branch_instance_id TEXT;
ALTER TABLE branch_resources_v2 ADD COLUMN source_base_snapshot_uuid TEXT;

INSERT INTO branch_instances(
    branch_instance_id,project_id,branch_id,base_id,vm_uuid,
    source_base_snapshot_uuid,recipe_hash,status,created_at
)
SELECT
    'branch-instance-' || lower(hex(randomblob(16))),
    project_id,branch_id,base_id,vm_uuid,snapshot_uuid,recipe_hash,'ACTIVE',created_at
FROM branch_resources_v2;

UPDATE branch_resources_v2
SET branch_instance_id=(
        SELECT branch_instance_id FROM branch_instances i
        WHERE i.project_id=branch_resources_v2.project_id
          AND i.branch_id=branch_resources_v2.branch_id
          AND i.status='ACTIVE'
    ),
    source_base_snapshot_uuid=snapshot_uuid;

CREATE UNIQUE INDEX IF NOT EXISTS idx_branch_resources_instance
ON branch_resources_v2(branch_instance_id);

CREATE TABLE IF NOT EXISTS branch_snapshots (
    snapshot_uuid TEXT PRIMARY KEY,
    branch_instance_id TEXT NOT NULL REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    vm_uuid TEXT NOT NULL,
    parent_snapshot_uuid TEXT,
    name TEXT NOT NULL COLLATE NOCASE,
    vbox_name_at_create TEXT NOT NULL,
    user_description TEXT,
    role TEXT NOT NULL CHECK(role IN ('NORMAL','BASELINE','CLONE_ANCHOR','TEST_RETURN_POINT')),
    availability TEXT NOT NULL CHECK(availability IN ('AVAILABLE','MISSING','DELETED')),
    online INTEGER NOT NULL CHECK(online=0),
    state_bundle_schema_version INTEGER NOT NULL,
    state_bundle_json TEXT NOT NULL,
    attachment_chains_json TEXT NOT NULL,
    created_operation_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL,
    deleted_at TEXT,
    delete_receipt_id TEXT,
    UNIQUE(branch_instance_id, snapshot_uuid),
    UNIQUE(branch_instance_id, name),
    CHECK(parent_snapshot_uuid IS NULL OR parent_snapshot_uuid <> snapshot_uuid),
    FOREIGN KEY(branch_instance_id, parent_snapshot_uuid)
        REFERENCES branch_snapshots(branch_instance_id, snapshot_uuid) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_branch_snapshots_parent
ON branch_snapshots(branch_instance_id,parent_snapshot_uuid);

CREATE TRIGGER IF NOT EXISTS branch_snapshots_no_delete
BEFORE DELETE ON branch_snapshots
BEGIN SELECT RAISE(ABORT, 'branch snapshots are tombstoned, not deleted'); END;

CREATE TABLE IF NOT EXISTS branch_materializations (
    materialization_id TEXT PRIMARY KEY,
    branch_instance_id TEXT NOT NULL REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    snapshot_uuid TEXT,
    source_snapshot_uuid TEXT,
    origin TEXT NOT NULL CHECK(origin IN ('CAPTURE','CHECKOUT','CLONE','EXTERNAL_RECONCILE')),
    initial_verification_state TEXT NOT NULL CHECK(initial_verification_state IN ('PENDING','VERIFIED','DRIFTED')),
    captured_lifecycle TEXT,
    restored_by_operation_id TEXT REFERENCES tasks(task_id) ON DELETE RESTRICT,
    working_fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS branch_materialization_verifications (
    verification_id TEXT PRIMARY KEY,
    materialization_id TEXT NOT NULL REFERENCES branch_materializations(materialization_id) ON DELETE RESTRICT,
    verification_state TEXT NOT NULL CHECK(verification_state IN ('PENDING','VERIFIED','DRIFTED')),
    evidence_json TEXT NOT NULL,
    operation_id TEXT REFERENCES tasks(task_id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_materialization_verifications
ON branch_materialization_verifications(materialization_id,created_at,verification_id);

CREATE TRIGGER IF NOT EXISTS branch_materializations_no_update
BEFORE UPDATE ON branch_materializations
BEGIN SELECT RAISE(ABORT, 'materializations are append-only'); END;
CREATE TRIGGER IF NOT EXISTS branch_materializations_no_delete
BEFORE DELETE ON branch_materializations
BEGIN SELECT RAISE(ABORT, 'materializations are append-only'); END;
CREATE TRIGGER IF NOT EXISTS materialization_verifications_no_update
BEFORE UPDATE ON branch_materialization_verifications
BEGIN SELECT RAISE(ABORT, 'materialization verifications are append-only'); END;
CREATE TRIGGER IF NOT EXISTS materialization_verifications_no_delete
BEFORE DELETE ON branch_materialization_verifications
BEGIN SELECT RAISE(ABORT, 'materialization verifications are append-only'); END;

CREATE TABLE IF NOT EXISTS snapshot_observations (
    observation_id TEXT PRIMARY KEY,
    branch_instance_id TEXT NOT NULL REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    observed_at TEXT NOT NULL,
    topology_fingerprint TEXT,
    metadata_fingerprint TEXT,
    working_fingerprint TEXT,
    current_snapshot_uuid TEXT,
    current_state_modified INTEGER,
    power_state TEXT,
    session_state TEXT,
    attachment_chains_json TEXT,
    live_tree_json TEXT,
    backend_version TEXT,
    classification TEXT NOT NULL,
    error_json TEXT
);

CREATE TRIGGER IF NOT EXISTS snapshot_observations_no_update
BEFORE UPDATE ON snapshot_observations
BEGIN SELECT RAISE(ABORT, 'snapshot observations are append-only'); END;
CREATE TRIGGER IF NOT EXISTS snapshot_observations_no_delete
BEFORE DELETE ON snapshot_observations
BEGIN SELECT RAISE(ABORT, 'snapshot observations are append-only'); END;

CREATE TABLE IF NOT EXISTS branch_instance_heads (
    branch_instance_id TEXT PRIMARY KEY REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    current_materialization_id TEXT REFERENCES branch_materializations(materialization_id) ON DELETE RESTRICT,
    last_observation_id TEXT REFERENCES snapshot_observations(observation_id) ON DELETE RESTRICT,
    updated_at TEXT NOT NULL
);

INSERT INTO branch_instance_heads(branch_instance_id,updated_at)
SELECT branch_instance_id,created_at FROM branch_instances;

CREATE TABLE IF NOT EXISTS operation_events (
    operation_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT,
    sequence INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    checkpoint TEXT NOT NULL,
    payload_schema_version INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    live_fingerprint TEXT,
    idempotency_key TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY(operation_id,sequence),
    UNIQUE(operation_id,idempotency_key)
);

CREATE TRIGGER IF NOT EXISTS operation_events_no_update
BEFORE UPDATE ON operation_events
BEGIN SELECT RAISE(ABORT, 'operation events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS operation_events_no_delete
BEFORE DELETE ON operation_events
BEGIN SELECT RAISE(ABORT, 'operation events are append-only'); END;

CREATE TABLE IF NOT EXISTS operation_receipts (
    receipt_id TEXT PRIMARY KEY,
    operation_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id) ON DELETE RESTRICT,
    schema_version INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    subject_status TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    plan_hash TEXT,
    before_json TEXT NOT NULL,
    after_json TEXT NOT NULL,
    changes_json TEXT NOT NULL,
    warnings_json TEXT NOT NULL,
    next_actions_json TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS operation_receipts_no_update
BEFORE UPDATE ON operation_receipts
BEGIN SELECT RAISE(ABORT, 'operation receipts are immutable'); END;
CREATE TRIGGER IF NOT EXISTS operation_receipts_no_delete
BEFORE DELETE ON operation_receipts
BEGIN SELECT RAISE(ABORT, 'operation receipts are immutable'); END;

CREATE TABLE IF NOT EXISTS branch_clone_edges (
    clone_edge_id TEXT PRIMARY KEY,
    source_branch_instance_id TEXT NOT NULL REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    target_branch_instance_id TEXT NOT NULL UNIQUE REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    source_snapshot_uuid TEXT NOT NULL,
    clone_mode TEXT NOT NULL CHECK(clone_mode IN ('LINKED','FULL')),
    source_chain_json TEXT NOT NULL,
    target_chain_json TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    dependency_state TEXT NOT NULL CHECK(dependency_state IN ('ACTIVE','RELEASED','DRIFTED')),
    created_operation_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL,
    released_at TEXT
);

CREATE TABLE IF NOT EXISTS snapshot_protection_reasons (
    snapshot_uuid TEXT NOT NULL REFERENCES branch_snapshots(snapshot_uuid) ON DELETE RESTRICT,
    reason TEXT NOT NULL CHECK(reason IN ('USER','ROLE','CLONE_DEPENDENCY','BACKUP_REQUIRED')),
    reference_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY(snapshot_uuid,reason,reference_id)
);

ALTER TABLE artifacts ADD COLUMN branch_instance_id TEXT;
ALTER TABLE artifacts ADD COLUMN snapshot_uuid TEXT;
ALTER TABLE artifacts ADD COLUMN materialization_id TEXT;
ALTER TABLE artifacts ADD COLUMN provenance_namespace TEXT;
ALTER TABLE artifacts ADD COLUMN legacy_unscoped INTEGER NOT NULL DEFAULT 1;

UPDATE artifacts
SET branch_instance_id=(
        SELECT branch_instance_id FROM branch_instances i
        WHERE i.project_id=artifacts.project_id
          AND i.branch_id=artifacts.branch_id
          AND i.status='ACTIVE'
    ),
    provenance_namespace='legacy/' || relative_path;

CREATE TABLE IF NOT EXISTS snapshot_test_runs (
    test_run_id TEXT PRIMARY KEY,
    source_branch_instance_id TEXT NOT NULL REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    source_snapshot_uuid TEXT NOT NULL,
    ephemeral_branch_instance_id TEXT REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    return_snapshot_uuid TEXT,
    status TEXT NOT NULL,
    result_manifest_json TEXT,
    created_operation_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS snapshot_backups (
    backup_id TEXT PRIMARY KEY,
    branch_instance_id TEXT NOT NULL REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    snapshot_uuid TEXT NOT NULL,
    source_fingerprint TEXT NOT NULL,
    destination_failure_domain TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    verified_at TEXT,
    restore_drill_json TEXT,
    created_operation_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL
);

PRAGMA user_version = 14;
"#;

const MIGRATION_15_BRANCH_CREATE: &str = r#"
CREATE TABLE branch_resources_v2_v15 (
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
    branch_instance_id TEXT REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    source_base_snapshot_uuid TEXT,
    PRIMARY KEY(project_id, branch_id),
    UNIQUE(project_id, clone_name),
    UNIQUE(vm_uuid),
    FOREIGN KEY(project_id, base_id) REFERENCES base_resources_v2(project_id, base_id) ON DELETE RESTRICT,
    CHECK(
        vm_uuid IS NULL OR
        (branch_instance_id IS NOT NULL AND source_base_snapshot_uuid IS NOT NULL)
    )
);

INSERT INTO branch_resources_v2_v15(
    project_id,branch_id,base_id,clone_name,recipe_hash,kb_number,state,vm_uuid,
    base_vm_uuid,snapshot_uuid,root_medium_uuid,differencing_medium_uuid,mac_address,
    guest_debug_enabled,host_debugger_state,debug_pipe,windbg_pid,agent_identity_json,
    kb_state_json,last_verified_step,last_error,retryable,created_at,updated_at,
    branch_instance_id,source_base_snapshot_uuid
)
SELECT
    project_id,branch_id,base_id,clone_name,recipe_hash,kb_number,state,vm_uuid,
    base_vm_uuid,snapshot_uuid,root_medium_uuid,differencing_medium_uuid,mac_address,
    guest_debug_enabled,host_debugger_state,debug_pipe,windbg_pid,agent_identity_json,
    kb_state_json,last_verified_step,last_error,retryable,created_at,updated_at,
    COALESCE(
        branch_instance_id,
        (
            SELECT i.branch_instance_id FROM branch_instances i
            WHERE i.project_id=branch_resources_v2.project_id
              AND i.branch_id=branch_resources_v2.branch_id
              AND i.status='ACTIVE'
        )
    ),
    COALESCE(
        source_base_snapshot_uuid,
        (
            SELECT i.source_base_snapshot_uuid FROM branch_instances i
            WHERE i.branch_instance_id=branch_resources_v2.branch_instance_id
            LIMIT 1
        ),
        (
            SELECT i.source_base_snapshot_uuid FROM branch_instances i
            WHERE i.project_id=branch_resources_v2.project_id
              AND i.branch_id=branch_resources_v2.branch_id
              AND i.status='ACTIVE'
            LIMIT 1
        ),
        snapshot_uuid
    )
FROM branch_resources_v2;
"#;

const MIGRATION_15_BRANCH_SWAP: &str = r#"
DROP TABLE branch_resources_v2;
ALTER TABLE branch_resources_v2_v15 RENAME TO branch_resources_v2;
CREATE UNIQUE INDEX idx_branch_resources_instance
ON branch_resources_v2(branch_instance_id);
"#;

const MIGRATION_15_ARTIFACT_CREATE: &str = r#"
CREATE TABLE artifacts_v15 (
    artifact_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    branch_id TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    source_branch_uuid TEXT NOT NULL,
    recipe_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    branch_instance_id TEXT REFERENCES branch_instances(branch_instance_id) ON DELETE RESTRICT,
    snapshot_uuid TEXT REFERENCES branch_snapshots(snapshot_uuid) ON DELETE RESTRICT,
    materialization_id TEXT REFERENCES branch_materializations(materialization_id) ON DELETE RESTRICT,
    provenance_namespace TEXT,
    legacy_unscoped INTEGER NOT NULL CHECK(legacy_unscoped IN (0,1)),
    UNIQUE(branch_instance_id, provenance_namespace, relative_path),
    CHECK(
        legacy_unscoped=1 OR
        (branch_instance_id IS NOT NULL AND materialization_id IS NOT NULL AND provenance_namespace IS NOT NULL)
    )
);

INSERT INTO artifacts_v15(
    artifact_id,project_id,branch_id,relative_path,sha256,size_bytes,
    source_branch_uuid,recipe_hash,created_at,branch_instance_id,snapshot_uuid,
    materialization_id,provenance_namespace,legacy_unscoped
)
SELECT
    'artifact-legacy-' || lower(hex(randomblob(16))),project_id,branch_id,
    relative_path,sha256,size_bytes,source_branch_uuid,recipe_hash,created_at,
    branch_instance_id,snapshot_uuid,NULL,
    COALESCE(provenance_namespace,'legacy/' || relative_path),1
FROM artifacts;
"#;

const MIGRATION_15_ARTIFACT_SWAP: &str = r#"
DROP TABLE artifacts;
ALTER TABLE artifacts_v15 RENAME TO artifacts;

CREATE INDEX idx_artifacts_branch_history
ON artifacts(project_id,branch_id,created_at,artifact_id);
CREATE INDEX idx_artifacts_materialization
ON artifacts(materialization_id,provenance_namespace,relative_path);

CREATE TRIGGER artifacts_scope_insert
BEFORE INSERT ON artifacts
WHEN NEW.legacy_unscoped=0
BEGIN
    SELECT CASE WHEN NOT EXISTS(
        SELECT 1 FROM branch_materializations m
        WHERE m.materialization_id=NEW.materialization_id
          AND m.branch_instance_id=NEW.branch_instance_id
    ) THEN RAISE(ABORT, 'artifact materialization provenance mismatch') END;
    SELECT CASE WHEN NEW.snapshot_uuid IS NOT NULL AND NOT EXISTS(
        SELECT 1 FROM branch_snapshots s
        WHERE s.snapshot_uuid=NEW.snapshot_uuid
          AND s.branch_instance_id=NEW.branch_instance_id
    ) THEN RAISE(ABORT, 'artifact snapshot provenance mismatch') END;
END;

CREATE TRIGGER artifacts_no_update
BEFORE UPDATE ON artifacts
BEGIN SELECT RAISE(ABORT, 'artifacts are immutable'); END;
CREATE TRIGGER artifacts_no_delete
BEFORE DELETE ON artifacts
BEGIN SELECT RAISE(ABORT, 'artifacts are preserved audit evidence'); END;
"#;

const MIGRATION_15_FINAL: &str = r#"
CREATE TABLE schema_migration_audits (
    audit_id TEXT PRIMARY KEY,
    source_version INTEGER NOT NULL,
    target_version INTEGER NOT NULL,
    backup_path TEXT NOT NULL,
    backup_sha256 TEXT NOT NULL,
    backup_integrity TEXT NOT NULL CHECK(backup_integrity='ok'),
    branch_rows_before INTEGER NOT NULL,
    branch_rows_after INTEGER NOT NULL,
    artifact_rows_before INTEGER NOT NULL,
    artifact_rows_after INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(target_version,backup_path,backup_sha256)
);
PRAGMA user_version = 15;
"#;

const MIGRATION_17: &str = r#"
ALTER TABLE snapshot_backups ADD COLUMN deleted_at TEXT;
ALTER TABLE snapshot_backups ADD COLUMN deleted_operation_id TEXT REFERENCES tasks(task_id) ON DELETE RESTRICT;
ALTER TABLE snapshot_backups ADD COLUMN delete_receipt_id TEXT REFERENCES operation_receipts(receipt_id) ON DELETE RESTRICT;
PRAGMA user_version = 17;
"#;

macro_rules! string_enum {
    ($name:ident { $($variant:ident => $value:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
        #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
        pub enum $name { $($variant),+ }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(match self { $(Self::$variant => $value),+ })
            }
        }

        impl FromStr for $name {
            type Err = String;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value.to_ascii_uppercase().as_str() {
                    $($value => Ok(Self::$variant),)+
                    _ => Err(format!("unknown {} {value:?}", stringify!($name))),
                }
            }
        }
    };
}

string_enum!(BranchInstanceStatus {
    Active => "ACTIVE",
    Destroyed => "DESTROYED",
    Orphaned => "ORPHANED",
});
string_enum!(SnapshotRole {
    Normal => "NORMAL",
    Baseline => "BASELINE",
    CloneAnchor => "CLONE_ANCHOR",
    TestReturnPoint => "TEST_RETURN_POINT",
});
string_enum!(SnapshotAvailability {
    Available => "AVAILABLE",
    Missing => "MISSING",
    Deleted => "DELETED",
});
string_enum!(MaterializationOrigin {
    Capture => "CAPTURE",
    Checkout => "CHECKOUT",
    Clone => "CLONE",
    ExternalReconcile => "EXTERNAL_RECONCILE",
});
string_enum!(VerificationState {
    Pending => "PENDING",
    Verified => "VERIFIED",
    Drifted => "DRIFTED",
});
string_enum!(ReconcileClassification {
    Matched => "MATCHED",
    MissingManaged => "MISSING_MANAGED",
    ManagedDrift => "MANAGED_DRIFT",
    Recoverable => "RECOVERABLE",
    OrphanedMarked => "ORPHANED_MARKED",
    Foreign => "FOREIGN",
    DriftedExternal => "DRIFTED_EXTERNAL",
    Unknown => "UNKNOWN",
});

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchInstanceRecord {
    pub branch_instance_id: String,
    pub project_id: String,
    pub branch_id: String,
    pub base_id: String,
    pub vm_uuid: Option<String>,
    pub source_base_snapshot_uuid: Option<String>,
    pub recipe_hash: String,
    pub status: BranchInstanceStatus,
    pub created_operation_id: Option<String>,
    pub destroyed_operation_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub destroyed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct NewManagedSnapshot<'a> {
    pub snapshot_uuid: &'a str,
    pub branch_instance_id: &'a str,
    pub vm_uuid: &'a str,
    pub parent_snapshot_uuid: Option<&'a str>,
    pub name: &'a str,
    pub vbox_name_at_create: &'a str,
    pub user_description: Option<&'a str>,
    pub role: SnapshotRole,
    pub state_bundle: &'a Value,
    pub attachment_chains: &'a Value,
    pub created_operation_id: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ManagedSnapshotRecord {
    pub snapshot_uuid: String,
    pub branch_instance_id: String,
    pub vm_uuid: String,
    pub parent_snapshot_uuid: Option<String>,
    pub name: String,
    pub vbox_name_at_create: String,
    pub user_description: Option<String>,
    pub role: SnapshotRole,
    pub availability: SnapshotAvailability,
    pub online: bool,
    pub state_bundle_schema_version: u32,
    pub state_bundle: Value,
    pub attachment_chains: Value,
    pub created_operation_id: String,
    pub created_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub delete_receipt_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewMaterialization<'a> {
    pub branch_instance_id: &'a str,
    pub snapshot_uuid: Option<&'a str>,
    pub source_snapshot_uuid: Option<&'a str>,
    pub origin: MaterializationOrigin,
    pub verification_state: VerificationState,
    pub captured_lifecycle: Option<&'a str>,
    pub restored_by_operation_id: Option<&'a str>,
    pub working_fingerprint: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MaterializationRecord {
    pub materialization_id: String,
    pub branch_instance_id: String,
    pub snapshot_uuid: Option<String>,
    pub source_snapshot_uuid: Option<String>,
    pub origin: MaterializationOrigin,
    pub initial_verification_state: VerificationState,
    pub verification_state: VerificationState,
    pub captured_lifecycle: Option<String>,
    pub restored_by_operation_id: Option<String>,
    pub working_fingerprint: String,
    pub created_at: DateTime<Utc>,
    pub latest_verification_evidence: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct NewSnapshotObservation<'a> {
    pub branch_instance_id: &'a str,
    pub topology_fingerprint: Option<&'a str>,
    pub metadata_fingerprint: Option<&'a str>,
    pub working_fingerprint: Option<&'a str>,
    pub current_snapshot_uuid: Option<&'a str>,
    pub current_state_modified: Option<bool>,
    pub power_state: Option<&'a str>,
    pub session_state: Option<&'a str>,
    pub attachment_chains: Option<&'a Value>,
    pub live_tree: Option<&'a Value>,
    pub backend_version: Option<&'a str>,
    pub classification: ReconcileClassification,
    pub error: Option<&'a Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapshotObservationRecord {
    pub observation_id: String,
    pub branch_instance_id: String,
    pub observed_at: DateTime<Utc>,
    pub topology_fingerprint: Option<String>,
    pub metadata_fingerprint: Option<String>,
    pub working_fingerprint: Option<String>,
    pub current_snapshot_uuid: Option<String>,
    pub current_state_modified: Option<bool>,
    pub power_state: Option<String>,
    pub session_state: Option<String>,
    pub attachment_chains: Option<Value>,
    pub live_tree: Option<Value>,
    pub backend_version: Option<String>,
    pub classification: ReconcileClassification,
    pub error: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OperationEventRecord {
    pub operation_id: String,
    pub sequence: u32,
    pub event_type: String,
    pub checkpoint: String,
    pub payload_schema_version: u32,
    pub payload: Value,
    pub live_fingerprint: Option<String>,
    pub idempotency_key: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OperationReceiptRecord {
    pub receipt_id: String,
    pub operation_id: String,
    pub schema_version: u32,
    pub outcome: String,
    pub subject_status: String,
    pub request_hash: String,
    pub plan_hash: Option<String>,
    pub before: Value,
    pub after: Value,
    pub changes: Value,
    pub warnings: Value,
    pub next_actions: Value,
    pub payload_sha256: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotDeleteBlockers {
    pub protection_reasons: Vec<String>,
    pub active_linked_clone_edges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchDestroyAudit {
    pub branch_instance_id: String,
    pub managed_snapshot_count: u64,
    pub snapshot_record_count: u64,
    pub materialization_count: u64,
    pub verification_count: u64,
    pub artifact_count: u64,
    pub protection_reason_count: u64,
    pub clone_edge_record_count: u64,
    pub test_run_count: u64,
    pub backup_count: u64,
    pub active_source_clone_edges: Vec<String>,
    pub active_target_clone_edges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BranchCloneEdgeRecord {
    pub clone_edge_id: String,
    pub source_branch_instance_id: String,
    pub target_branch_instance_id: String,
    pub source_snapshot_uuid: String,
    pub clone_mode: String,
    pub source_chain: Value,
    pub target_chain: Value,
    pub policy_version: String,
    pub dependency_state: String,
    pub created_operation_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapshotBackupRecord {
    pub backup_id: String,
    pub branch_instance_id: String,
    pub snapshot_uuid: String,
    pub source_fingerprint: String,
    pub destination_failure_domain: String,
    pub manifest: Value,
    pub manifest_sha256: String,
    pub verified_at: Option<DateTime<Utc>>,
    pub restore_drill: Option<Value>,
    pub created_operation_id: String,
    pub created_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub deleted_operation_id: Option<String>,
    pub delete_receipt_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapshotTestRunRecord {
    pub test_run_id: String,
    pub source_branch_instance_id: String,
    pub source_snapshot_uuid: String,
    pub ephemeral_branch_instance_id: Option<String>,
    pub return_snapshot_uuid: Option<String>,
    pub status: String,
    pub result_manifest: Option<Value>,
    pub created_operation_id: String,
    pub created_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

impl SnapshotDeleteBlockers {
    pub fn is_empty(&self) -> bool {
        self.protection_reasons.is_empty() && self.active_linked_clone_edges.is_empty()
    }
}

#[derive(Debug, Clone, Serialize)]
struct ReceiptHashPayload<'a> {
    schema_version: u32,
    operation_id: &'a str,
    outcome: &'a str,
    subject_status: &'a str,
    request_hash: &'a str,
    plan_hash: Option<&'a str>,
    before: &'a Value,
    after: &'a Value,
    changes: &'a Value,
    warnings: &'a Value,
    next_actions: &'a Value,
}

#[derive(Debug, Clone)]
pub struct NewOperationReceipt<'a> {
    pub operation_id: &'a str,
    pub outcome: &'a str,
    pub subject_status: &'a str,
    pub request_hash: &'a str,
    pub plan_hash: Option<&'a str>,
    pub before: &'a Value,
    pub after: &'a Value,
    pub changes: &'a Value,
    pub warnings: &'a Value,
    pub next_actions: &'a Value,
}

impl StateStore {
    pub(crate) fn migrate_snapshot_v14(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_14)?;
        self.verify_snapshot_schema()?;
        Ok(())
    }

    pub(crate) fn migrate_snapshot_v17(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_17)?;
        self.verify_snapshot_schema()?;
        Ok(())
    }

    pub(crate) fn migrate_snapshot_v15(
        &self,
        backup: Option<&MigrationBackup>,
    ) -> Result<(), StateError> {
        self.migrate_snapshot_v15_with_fault(backup, None)
    }

    fn migrate_snapshot_v15_with_fault(
        &self,
        backup: Option<&MigrationBackup>,
        fault_after: Option<&str>,
    ) -> Result<(), StateError> {
        let branch_rows_before: u64 =
            self.connection
                .query_row("SELECT COUNT(*) FROM branch_resources_v2", [], |row| {
                    row.get(0)
                })?;
        let artifact_rows_before: u64 =
            self.connection
                .query_row("SELECT COUNT(*) FROM artifacts", [], |row| row.get(0))?;

        // SQLite cannot toggle foreign-key enforcement inside a transaction.
        // It is disabled only for the parent-table rebuild and every constraint
        // is rechecked before commit and again after enforcement is restored.
        self.connection.execute_batch("PRAGMA foreign_keys=OFF;")?;
        let migration = (|| -> Result<(), StateError> {
            let transaction = self.connection.unchecked_transaction()?;
            transaction.execute_batch(MIGRATION_15_BRANCH_CREATE)?;
            inject_migration_fault(fault_after, "branch_copy")?;
            transaction.execute_batch(MIGRATION_15_BRANCH_SWAP)?;
            inject_migration_fault(fault_after, "branch_swap")?;
            transaction.execute_batch(MIGRATION_15_ARTIFACT_CREATE)?;
            inject_migration_fault(fault_after, "artifact_copy")?;
            transaction.execute_batch(MIGRATION_15_ARTIFACT_SWAP)?;
            inject_migration_fault(fault_after, "artifact_swap")?;
            transaction.execute_batch(MIGRATION_15_FINAL)?;

            let branch_rows_after: u64 =
                transaction.query_row("SELECT COUNT(*) FROM branch_resources_v2", [], |row| {
                    row.get(0)
                })?;
            let artifact_rows_after: u64 =
                transaction.query_row("SELECT COUNT(*) FROM artifacts", [], |row| row.get(0))?;
            if branch_rows_before != branch_rows_after
                || artifact_rows_before != artifact_rows_after
            {
                return Err(StateError::Invariant(format!(
                    "v15 migration row-count mismatch: branches {branch_rows_before}->{branch_rows_after}, artifacts {artifact_rows_before}->{artifact_rows_after}"
                )));
            }
            if let Some(backup) = backup {
                transaction.execute(
                    "INSERT INTO schema_migration_audits(audit_id,source_version,target_version,backup_path,backup_sha256,backup_integrity,branch_rows_before,branch_rows_after,artifact_rows_before,artifact_rows_after,created_at) VALUES(?1,?2,?3,?4,?5,'ok',?6,?7,?8,?9,?10)",
                    params![format!("migration-audit-{}",Uuid::new_v4()),backup.source_version,backup.target_version,backup.path.to_string_lossy(),backup.sha256,branch_rows_before,branch_rows_after,artifact_rows_before,artifact_rows_after,backup.created_at.to_rfc3339()],
                )?;
            }

            let mut foreign_key_check = transaction.prepare("PRAGMA foreign_key_check")?;
            if foreign_key_check.query([])?.next()?.is_some() {
                return Err(StateError::Invariant(
                    "v15 migration produced a foreign-key violation".to_owned(),
                ));
            }
            drop(foreign_key_check);
            let integrity: String =
                transaction.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
            if integrity != "ok" {
                return Err(StateError::Invariant(format!(
                    "v15 migration integrity check failed: {integrity}"
                )));
            }
            inject_migration_fault(fault_after, "before_commit")?;
            transaction.commit()?;
            Ok(())
        })();
        self.connection.execute_batch("PRAGMA foreign_keys=ON;")?;
        migration?;
        self.verify_snapshot_schema()?;
        Ok(())
    }

    fn verify_snapshot_schema(&self) -> Result<(), StateError> {
        let integrity: String = self
            .connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if integrity != "ok" {
            return Err(StateError::Invariant(format!(
                "snapshot migration integrity check failed: {integrity}"
            )));
        }
        let foreign_keys = self.foreign_key_violations()?;
        if foreign_keys != 0 {
            return Err(StateError::Invariant(format!(
                "snapshot migration left {foreign_keys} foreign-key violations"
            )));
        }
        Ok(())
    }

    pub fn foreign_key_violations(&self) -> Result<u64, StateError> {
        let mut statement = self.connection.prepare("PRAGMA foreign_key_check")?;
        let mut rows = statement.query([])?;
        let mut count = 0;
        while rows.next()?.is_some() {
            count += 1;
        }
        Ok(count)
    }

    pub fn ensure_active_branch_instance(
        &self,
        project_id: &str,
        branch_id: &str,
        created_operation_id: Option<&str>,
    ) -> Result<BranchInstanceRecord, StateError> {
        if let Some(existing) = self.active_branch_instance(project_id, branch_id)? {
            return Ok(existing);
        }
        let branch = self.native_branch(project_id, branch_id)?.ok_or_else(|| {
            StateError::Invariant(format!("branch {project_id}/{branch_id} does not exist"))
        })?;
        let branch_instance_id = format!("branch-instance-{}", Uuid::new_v4());
        let now = Utc::now().to_rfc3339();
        let transaction = self.connection.unchecked_transaction()?;
        transaction.execute(
            "INSERT INTO branch_instances(branch_instance_id,project_id,branch_id,base_id,vm_uuid,source_base_snapshot_uuid,recipe_hash,status,created_operation_id,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,'ACTIVE',?8,?9)",
            params![branch_instance_id,project_id,branch_id,branch.base_id,branch.vm_uuid,branch.snapshot_uuid,branch.recipe_hash,created_operation_id,now],
        )?;
        transaction.execute(
            "INSERT INTO branch_instance_heads(branch_instance_id,updated_at) VALUES(?1,?2)",
            params![branch_instance_id, now],
        )?;
        transaction.execute(
            "UPDATE branch_resources_v2 SET branch_instance_id=?3,source_base_snapshot_uuid=COALESCE(source_base_snapshot_uuid,snapshot_uuid),updated_at=?4 WHERE project_id=?1 AND branch_id=?2",
            params![project_id,branch_id,branch_instance_id,now],
        )?;
        transaction.commit()?;
        self.branch_instance(&branch_instance_id)?.ok_or_else(|| {
            StateError::Invariant("branch instance disappeared after insert".to_owned())
        })
    }

    pub fn active_branch_instance(
        &self,
        project_id: &str,
        branch_id: &str,
    ) -> Result<Option<BranchInstanceRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT branch_instance_id,project_id,branch_id,base_id,vm_uuid,source_base_snapshot_uuid,recipe_hash,status,created_operation_id,destroyed_operation_id,created_at,destroyed_at FROM branch_instances WHERE project_id=?1 AND branch_id=?2 AND status='ACTIVE'",
                params![project_id,branch_id],
                map_branch_instance,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn branch_instance(
        &self,
        branch_instance_id: &str,
    ) -> Result<Option<BranchInstanceRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT branch_instance_id,project_id,branch_id,base_id,vm_uuid,source_base_snapshot_uuid,recipe_hash,status,created_operation_id,destroyed_operation_id,created_at,destroyed_at FROM branch_instances WHERE branch_instance_id=?1",
                [branch_instance_id],
                map_branch_instance,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn branch_instances(
        &self,
        project_id: &str,
        branch_id: &str,
    ) -> Result<Vec<BranchInstanceRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT branch_instance_id,project_id,branch_id,base_id,vm_uuid,source_base_snapshot_uuid,recipe_hash,status,created_operation_id,destroyed_operation_id,created_at,destroyed_at FROM branch_instances WHERE project_id=?1 AND branch_id=?2 ORDER BY created_at,branch_instance_id",
        )?;
        statement
            .query_map(params![project_id, branch_id], map_branch_instance)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn bind_branch_instance_machine(
        &self,
        branch_instance_id: &str,
        vm_uuid: &str,
        source_base_snapshot_uuid: &str,
    ) -> Result<(), StateError> {
        let updated = self.connection.execute(
            "UPDATE branch_instances SET vm_uuid=?2,source_base_snapshot_uuid=?3 WHERE branch_instance_id=?1 AND status='ACTIVE' AND (vm_uuid IS NULL OR vm_uuid=?2) AND (source_base_snapshot_uuid IS NULL OR source_base_snapshot_uuid=?3)",
            params![branch_instance_id,vm_uuid,source_base_snapshot_uuid],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "branch instance {branch_instance_id} cannot be rebound to a different VM or source snapshot"
            )));
        }
        Ok(())
    }

    pub fn mark_branch_instance_destroyed(
        &self,
        branch_instance_id: &str,
        operation_id: &str,
    ) -> Result<(), StateError> {
        let updated = self.connection.execute(
            "UPDATE branch_instances SET status='DESTROYED',destroyed_operation_id=?2,destroyed_at=?3 WHERE branch_instance_id=?1 AND status='ACTIVE'",
            params![branch_instance_id,operation_id,Utc::now().to_rfc3339()],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "branch instance {branch_instance_id} is not active"
            )));
        }
        Ok(())
    }

    pub fn insert_managed_snapshot(
        &self,
        snapshot: NewManagedSnapshot<'_>,
    ) -> Result<ManagedSnapshotRecord, StateError> {
        validate_snapshot_name(snapshot.name)?;
        let snapshot_uuid = normalize_uuid(snapshot.snapshot_uuid)?;
        let parent_uuid = snapshot
            .parent_snapshot_uuid
            .map(normalize_uuid)
            .transpose()?;
        if parent_uuid.as_deref() == Some(&snapshot_uuid) {
            return Err(StateError::Invariant(
                "snapshot cannot be its own parent".to_owned(),
            ));
        }
        let transaction = self.connection.unchecked_transaction()?;
        validate_new_snapshot_parent(
            &transaction,
            snapshot.branch_instance_id,
            parent_uuid.as_deref(),
        )?;
        transaction.execute(
            "INSERT INTO branch_snapshots(snapshot_uuid,branch_instance_id,vm_uuid,parent_snapshot_uuid,name,vbox_name_at_create,user_description,role,availability,online,state_bundle_schema_version,state_bundle_json,attachment_chains_json,created_operation_id,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'AVAILABLE',0,1,?9,?10,?11,?12)",
            params![snapshot_uuid,snapshot.branch_instance_id,snapshot.vm_uuid,parent_uuid,snapshot.name,snapshot.vbox_name_at_create,snapshot.user_description,snapshot.role.to_string(),serde_json::to_string(snapshot.state_bundle)?,serde_json::to_string(snapshot.attachment_chains)?,snapshot.created_operation_id,Utc::now().to_rfc3339()],
        )?;
        validate_snapshot_topology_transaction(&transaction, snapshot.branch_instance_id)?;
        transaction.commit()?;
        self.managed_snapshot(&snapshot_uuid)?.ok_or_else(|| {
            StateError::Invariant("managed snapshot disappeared after insert".to_owned())
        })
    }

    pub fn recover_snapshot_capture(
        &self,
        snapshot: NewManagedSnapshot<'_>,
        working_fingerprint: &str,
    ) -> Result<(ManagedSnapshotRecord, MaterializationRecord), StateError> {
        validate_snapshot_name(snapshot.name)?;
        let snapshot_uuid = normalize_uuid(snapshot.snapshot_uuid)?;
        let parent_uuid = snapshot
            .parent_snapshot_uuid
            .map(normalize_uuid)
            .transpose()?;
        let transaction = self.connection.unchecked_transaction()?;
        let existing_snapshot: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM branch_snapshots WHERE snapshot_uuid=?1)",
            [&snapshot_uuid],
            |row| row.get(0),
        )?;
        if !existing_snapshot {
            validate_new_snapshot_parent(
                &transaction,
                snapshot.branch_instance_id,
                parent_uuid.as_deref(),
            )?;
        }
        transaction.execute(
            "INSERT OR IGNORE INTO branch_snapshots(snapshot_uuid,branch_instance_id,vm_uuid,parent_snapshot_uuid,name,vbox_name_at_create,user_description,role,availability,online,state_bundle_schema_version,state_bundle_json,attachment_chains_json,created_operation_id,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'AVAILABLE',0,1,?9,?10,?11,?12)",
            params![snapshot_uuid,snapshot.branch_instance_id,snapshot.vm_uuid,parent_uuid,snapshot.name,snapshot.vbox_name_at_create,snapshot.user_description,snapshot.role.to_string(),serde_json::to_string(snapshot.state_bundle)?,serde_json::to_string(snapshot.attachment_chains)?,snapshot.created_operation_id,Utc::now().to_rfc3339()],
        )?;
        let stored: (String, String, String, Option<String>, String, String) = transaction
            .query_row(
                "SELECT branch_instance_id,vm_uuid,name,parent_snapshot_uuid,role,created_operation_id FROM branch_snapshots WHERE snapshot_uuid=?1",
                [&snapshot_uuid],
                |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?)),
            )?;
        if stored.0 != snapshot.branch_instance_id
            || stored.1 != snapshot.vm_uuid
            || !stored.2.eq_ignore_ascii_case(snapshot.name)
            || stored.3 != parent_uuid
            || stored.4 != snapshot.role.to_string()
            || stored.5 != snapshot.created_operation_id
        {
            return Err(StateError::Invariant(
                "RECOVERY_EVIDENCE_CONFLICT: live snapshot UUID is already bound to different durable provenance"
                    .to_owned(),
            ));
        }
        if snapshot.role != SnapshotRole::Normal {
            transaction.execute(
                "INSERT OR IGNORE INTO snapshot_protection_reasons(snapshot_uuid,reason,reference_id,created_at) VALUES(?1,'ROLE',?2,?3)",
                params![snapshot_uuid,snapshot.role.to_string(),Utc::now().to_rfc3339()],
            )?;
        }
        let existing_materialization: Option<String> = transaction
            .query_row(
                "SELECT materialization_id FROM branch_materializations WHERE branch_instance_id=?1 AND snapshot_uuid=?2 AND origin='CAPTURE' AND restored_by_operation_id=?3 ORDER BY created_at,materialization_id LIMIT 1",
                params![snapshot.branch_instance_id,snapshot_uuid,snapshot.created_operation_id],
                |row| row.get(0),
            )
            .optional()?;
        let materialization_id = if let Some(existing) = existing_materialization {
            existing
        } else {
            let materialization_id = format!("materialization-{}", Uuid::new_v4());
            let captured_lifecycle = snapshot
                .state_bundle
                .get("state")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    StateError::Invariant(
                        "recovered snapshot state bundle has no captured lifecycle".to_owned(),
                    )
                })?;
            let now = Utc::now().to_rfc3339();
            transaction.execute(
                "INSERT INTO branch_materializations(materialization_id,branch_instance_id,snapshot_uuid,source_snapshot_uuid,origin,initial_verification_state,captured_lifecycle,restored_by_operation_id,working_fingerprint,created_at) VALUES(?1,?2,?3,NULL,'CAPTURE','VERIFIED',?4,?5,?6,?7)",
                params![materialization_id,snapshot.branch_instance_id,snapshot_uuid,captured_lifecycle,snapshot.created_operation_id,working_fingerprint,now],
            )?;
            let changed = transaction.execute(
                "UPDATE branch_instance_heads SET current_materialization_id=?2,updated_at=?3 WHERE branch_instance_id=?1",
                params![snapshot.branch_instance_id,materialization_id,now],
            )?;
            if changed != 1 {
                return Err(StateError::Invariant(
                    "branch instance head is missing during snapshot recovery".to_owned(),
                ));
            }
            materialization_id
        };
        validate_snapshot_topology_transaction(&transaction, snapshot.branch_instance_id)?;
        transaction.commit()?;
        let snapshot = self.managed_snapshot(&snapshot_uuid)?.ok_or_else(|| {
            StateError::Invariant("recovered snapshot disappeared after commit".to_owned())
        })?;
        let materialization = self.materialization(&materialization_id)?.ok_or_else(|| {
            StateError::Invariant("recovered materialization disappeared after commit".to_owned())
        })?;
        Ok((snapshot, materialization))
    }

    pub fn managed_snapshot(
        &self,
        snapshot_uuid: &str,
    ) -> Result<Option<ManagedSnapshotRecord>, StateError> {
        let normalized = normalize_uuid(snapshot_uuid)?;
        self.connection
            .query_row(MANAGED_SNAPSHOT_SELECT, [normalized], map_managed_snapshot)
            .optional()
            .map_err(StateError::from)
    }

    pub fn managed_snapshots(
        &self,
        branch_instance_id: &str,
    ) -> Result<Vec<ManagedSnapshotRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT snapshot_uuid,branch_instance_id,vm_uuid,parent_snapshot_uuid,name,vbox_name_at_create,user_description,role,availability,online,state_bundle_schema_version,state_bundle_json,attachment_chains_json,created_operation_id,created_at,deleted_at,delete_receipt_id FROM branch_snapshots WHERE branch_instance_id=?1 ORDER BY created_at,snapshot_uuid",
        )?;
        statement
            .query_map([branch_instance_id], map_managed_snapshot)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn managed_snapshots_created_by_operation(
        &self,
        operation_id: &str,
    ) -> Result<Vec<ManagedSnapshotRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT snapshot_uuid,branch_instance_id,vm_uuid,parent_snapshot_uuid,name,vbox_name_at_create,user_description,role,availability,online,state_bundle_schema_version,state_bundle_json,attachment_chains_json,created_operation_id,created_at,deleted_at,delete_receipt_id FROM branch_snapshots WHERE created_operation_id=?1 ORDER BY created_at,snapshot_uuid",
        )?;
        statement
            .query_map([operation_id], map_managed_snapshot)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn resolve_snapshot_ref(
        &self,
        branch_instance_id: &str,
        reference: &str,
    ) -> Result<ManagedSnapshotRecord, StateError> {
        let snapshots = self.managed_snapshots(branch_instance_id)?;
        if let Some(snapshot) = snapshots
            .iter()
            .find(|snapshot| snapshot.name.eq_ignore_ascii_case(reference))
        {
            return Ok(snapshot.clone());
        }
        let compact = reference
            .trim()
            .trim_start_matches('{')
            .trim_end_matches('}')
            .to_ascii_lowercase();
        let candidates = snapshots
            .iter()
            .filter(|snapshot| snapshot.snapshot_uuid.starts_with(&compact))
            .cloned()
            .collect::<Vec<_>>();
        match candidates.as_slice() {
            [snapshot] => Ok(snapshot.clone()),
            [] => Err(StateError::Invariant(format!(
                "SNAPSHOT_NOT_FOUND: no managed snapshot matches {reference:?}"
            ))),
            _ => Err(StateError::Invariant(format!(
                "SNAPSHOT_REF_AMBIGUOUS: {reference:?} matches {}",
                candidates
                    .iter()
                    .map(|snapshot| format!(
                        "{} (parent={})",
                        snapshot.snapshot_uuid,
                        snapshot.parent_snapshot_uuid.as_deref().unwrap_or("root")
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    pub fn set_snapshot_availability(
        &self,
        snapshot_uuid: &str,
        availability: SnapshotAvailability,
        delete_receipt_id: Option<&str>,
    ) -> Result<(), StateError> {
        let normalized = normalize_uuid(snapshot_uuid)?;
        let deleted_at =
            (availability == SnapshotAvailability::Deleted).then(|| Utc::now().to_rfc3339());
        let updated = self.connection.execute(
            "UPDATE branch_snapshots SET availability=?2,deleted_at=COALESCE(?3,deleted_at),delete_receipt_id=COALESCE(?4,delete_receipt_id) WHERE snapshot_uuid=?1 AND availability<>'DELETED'",
            params![normalized,availability.to_string(),deleted_at,delete_receipt_id],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "snapshot {normalized} is already deleted or missing"
            )));
        }
        Ok(())
    }

    pub fn append_materialization(
        &self,
        materialization: NewMaterialization<'_>,
    ) -> Result<MaterializationRecord, StateError> {
        if let Some(snapshot_uuid) = materialization.snapshot_uuid {
            let snapshot = self.managed_snapshot(snapshot_uuid)?.ok_or_else(|| {
                StateError::Invariant(format!("managed snapshot {snapshot_uuid:?} does not exist"))
            })?;
            if snapshot.branch_instance_id != materialization.branch_instance_id {
                return Err(StateError::Invariant(
                    "materialization snapshot belongs to another branch instance".to_owned(),
                ));
            }
        }
        let materialization_id = format!("materialization-{}", Uuid::new_v4());
        let snapshot_uuid = materialization
            .snapshot_uuid
            .map(normalize_uuid)
            .transpose()?;
        let source_snapshot_uuid = materialization
            .source_snapshot_uuid
            .map(normalize_uuid)
            .transpose()?;
        if let Some(operation_id) = materialization.restored_by_operation_id {
            let mut statement = self.connection.prepare(
                "SELECT materialization_id FROM branch_materializations WHERE branch_instance_id=?1 AND origin=?2 AND restored_by_operation_id=?3 ORDER BY created_at,materialization_id",
            )?;
            let ids = statement
                .query_map(
                    params![
                        materialization.branch_instance_id,
                        materialization.origin.to_string(),
                        operation_id
                    ],
                    |row| row.get::<_, String>(0),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            if ids.len() > 1 {
                return Err(StateError::Invariant(format!(
                    "operation {operation_id:?} already created multiple {} materializations for branch instance {}",
                    materialization.origin, materialization.branch_instance_id
                )));
            }
            if let Some(materialization_id) = ids.first() {
                let existing = self.materialization(materialization_id)?.ok_or_else(|| {
                    StateError::Invariant(
                        "operation materialization disappeared during idempotency check".to_owned(),
                    )
                })?;
                if existing.snapshot_uuid != snapshot_uuid
                    || existing.source_snapshot_uuid != source_snapshot_uuid
                    || existing.initial_verification_state != materialization.verification_state
                    || existing.captured_lifecycle.as_deref() != materialization.captured_lifecycle
                    || existing.working_fingerprint != materialization.working_fingerprint
                {
                    return Err(StateError::Invariant(format!(
                        "operation {operation_id:?} attempted to reuse a materialization identity with different evidence"
                    )));
                }
                return Ok(existing);
            }
        }
        let now = Utc::now().to_rfc3339();
        let transaction = self.connection.unchecked_transaction()?;
        transaction.execute(
            "INSERT INTO branch_materializations(materialization_id,branch_instance_id,snapshot_uuid,source_snapshot_uuid,origin,initial_verification_state,captured_lifecycle,restored_by_operation_id,working_fingerprint,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![materialization_id,materialization.branch_instance_id,snapshot_uuid,source_snapshot_uuid,materialization.origin.to_string(),materialization.verification_state.to_string(),materialization.captured_lifecycle,materialization.restored_by_operation_id,materialization.working_fingerprint,now],
        )?;
        let changed = transaction.execute(
            "UPDATE branch_instance_heads SET current_materialization_id=?2,updated_at=?3 WHERE branch_instance_id=?1",
            params![materialization.branch_instance_id,materialization_id,now],
        )?;
        if changed != 1 {
            return Err(StateError::Invariant(
                "branch instance head is missing".to_owned(),
            ));
        }
        transaction.commit()?;
        self.materialization(&materialization_id)?.ok_or_else(|| {
            StateError::Invariant("materialization disappeared after append".to_owned())
        })
    }

    pub fn verify_materialization(
        &self,
        branch_instance_id: &str,
        materialization_id: &str,
        verification_state: VerificationState,
        evidence: &Value,
        operation_id: Option<&str>,
    ) -> Result<MaterializationRecord, StateError> {
        let current: Option<String> = self.connection.query_row(
            "SELECT current_materialization_id FROM branch_instance_heads WHERE branch_instance_id=?1",
            [branch_instance_id],
            |row| row.get(0),
        )?;
        if current.as_deref() != Some(materialization_id) {
            return Err(StateError::Invariant(
                "MATERIALIZATION_HEAD_CHANGED: verification target is no longer current".to_owned(),
            ));
        }
        let existing = self.materialization(materialization_id)?.ok_or_else(|| {
            StateError::Invariant("materialization disappeared before verification".to_owned())
        })?;
        if existing.verification_state == VerificationState::Drifted
            && verification_state != VerificationState::Drifted
        {
            return Err(StateError::Invariant(
                "MATERIALIZATION_DRIFT_STICKY: a DRIFTED materialization cannot be changed to PENDING or VERIFIED; create a new head"
                    .to_owned(),
            ));
        }
        if existing.verification_state == VerificationState::Verified
            && verification_state != VerificationState::Verified
        {
            return Err(StateError::Invariant(
                "MATERIALIZATION_VERIFIED_IMMUTABLE: verified evidence cannot be downgraded"
                    .to_owned(),
            ));
        }
        self.connection.execute(
            "INSERT INTO branch_materialization_verifications(verification_id,materialization_id,verification_state,evidence_json,operation_id,created_at) VALUES(?1,?2,?3,?4,?5,?6)",
            params![format!("verification-{}",Uuid::new_v4()),materialization_id,verification_state.to_string(),serde_json::to_string(evidence)?,operation_id,Utc::now().to_rfc3339()],
        )?;
        self.materialization(materialization_id)?.ok_or_else(|| {
            StateError::Invariant("materialization disappeared after verification".to_owned())
        })
    }

    pub fn materialization(
        &self,
        materialization_id: &str,
    ) -> Result<Option<MaterializationRecord>, StateError> {
        self.connection
            .query_row(
                MATERIALIZATION_SELECT,
                [materialization_id],
                map_materialization,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn current_materialization(
        &self,
        branch_instance_id: &str,
    ) -> Result<Option<MaterializationRecord>, StateError> {
        let materialization_id: Option<String> = self.connection.query_row(
            "SELECT current_materialization_id FROM branch_instance_heads WHERE branch_instance_id=?1",
            [branch_instance_id],
            |row| row.get(0),
        )?;
        materialization_id
            .map(|value| self.materialization(&value))
            .transpose()
            .map(Option::flatten)
    }

    pub fn materializations_for_instance(
        &self,
        branch_instance_id: &str,
    ) -> Result<Vec<MaterializationRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT materialization_id FROM branch_materializations WHERE branch_instance_id=?1 ORDER BY created_at,materialization_id",
        )?;
        let ids = statement
            .query_map([branch_instance_id], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.into_iter()
            .map(|id| {
                self.materialization(&id)?.ok_or_else(|| {
                    StateError::Invariant(
                        "branch materialization disappeared during history read".to_owned(),
                    )
                })
            })
            .collect()
    }

    pub fn materializations_restored_by_operation(
        &self,
        operation_id: &str,
    ) -> Result<Vec<MaterializationRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT materialization_id FROM branch_materializations WHERE restored_by_operation_id=?1 ORDER BY created_at,materialization_id",
        )?;
        let ids = statement
            .query_map([operation_id], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.into_iter()
            .map(|id| {
                self.materialization(&id)?.ok_or_else(|| {
                    StateError::Invariant(
                        "operation materialization disappeared during recovery read".to_owned(),
                    )
                })
            })
            .collect()
    }

    pub fn materializations_verified_by_operation(
        &self,
        operation_id: &str,
    ) -> Result<Vec<MaterializationRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT DISTINCT materialization_id FROM branch_materialization_verifications WHERE operation_id=?1 ORDER BY materialization_id",
        )?;
        let ids = statement
            .query_map([operation_id], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.into_iter()
            .map(|id| {
                self.materialization(&id)?.ok_or_else(|| {
                    StateError::Invariant(
                        "verified operation materialization disappeared during recovery read"
                            .to_owned(),
                    )
                })
            })
            .collect()
    }

    pub fn append_snapshot_observation(
        &self,
        observation: NewSnapshotObservation<'_>,
    ) -> Result<SnapshotObservationRecord, StateError> {
        let observation_id = format!("observation-{}", Uuid::new_v4());
        let now = Utc::now().to_rfc3339();
        let transaction = self.connection.unchecked_transaction()?;
        transaction.execute(
            "INSERT INTO snapshot_observations(observation_id,branch_instance_id,observed_at,topology_fingerprint,metadata_fingerprint,working_fingerprint,current_snapshot_uuid,current_state_modified,power_state,session_state,attachment_chains_json,live_tree_json,backend_version,classification,error_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            params![observation_id,observation.branch_instance_id,now,observation.topology_fingerprint,observation.metadata_fingerprint,observation.working_fingerprint,observation.current_snapshot_uuid,observation.current_state_modified,observation.power_state,observation.session_state,observation.attachment_chains.map(serde_json::to_string).transpose()?,observation.live_tree.map(serde_json::to_string).transpose()?,observation.backend_version,observation.classification.to_string(),observation.error.map(serde_json::to_string).transpose()?],
        )?;
        transaction.execute(
            "UPDATE branch_instance_heads SET last_observation_id=?2,updated_at=?3 WHERE branch_instance_id=?1",
            params![observation.branch_instance_id,observation_id,now],
        )?;
        transaction.commit()?;
        self.snapshot_observation(&observation_id)?.ok_or_else(|| {
            StateError::Invariant("snapshot observation disappeared after append".to_owned())
        })
    }

    pub fn snapshot_observation(
        &self,
        observation_id: &str,
    ) -> Result<Option<SnapshotObservationRecord>, StateError> {
        self.connection
            .query_row(OBSERVATION_SELECT, [observation_id], map_observation)
            .optional()
            .map_err(StateError::from)
    }

    pub fn last_snapshot_observation(
        &self,
        branch_instance_id: &str,
    ) -> Result<Option<SnapshotObservationRecord>, StateError> {
        let observation_id: Option<String> = self.connection.query_row(
            "SELECT last_observation_id FROM branch_instance_heads WHERE branch_instance_id=?1",
            [branch_instance_id],
            |row| row.get(0),
        )?;
        observation_id
            .map(|value| self.snapshot_observation(&value))
            .transpose()
            .map(Option::flatten)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_operation_event(
        &self,
        operation_id: &str,
        event_type: &str,
        checkpoint: &str,
        payload: &Value,
        live_fingerprint: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<OperationEventRecord, StateError> {
        let payload_json = serde_json::to_string(payload)?;
        let transaction = self.connection.unchecked_transaction()?;
        if let Some(idempotency_key) = idempotency_key
            && let Some(existing) =
                operation_event_by_key(&transaction, operation_id, idempotency_key)?
        {
            if existing.event_type != event_type
                || existing.checkpoint != checkpoint
                || existing.payload != *payload
                || existing.live_fingerprint.as_deref() != live_fingerprint
            {
                return Err(StateError::Invariant(format!(
                    "operation event idempotency key {idempotency_key:?} was reused with different evidence"
                )));
            }
            return Ok(existing);
        }
        let sequence: u32 = transaction.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM operation_events WHERE operation_id=?1",
            [operation_id],
            |row| row.get(0),
        )?;
        let now = Utc::now().to_rfc3339();
        transaction.execute(
            "INSERT INTO operation_events(operation_id,sequence,event_type,checkpoint,payload_schema_version,payload_json,live_fingerprint,idempotency_key,created_at) VALUES(?1,?2,?3,?4,1,?5,?6,?7,?8)",
            params![operation_id,sequence,event_type,checkpoint,payload_json,live_fingerprint,idempotency_key,now],
        )?;
        let updated = transaction.execute(
            "UPDATE tasks SET checkpoint=?2,heartbeat_at=?3,updated_at=?3 WHERE task_id=?1 AND status IN ('RUNNING','CANCEL_REQUESTED')",
            params![operation_id,checkpoint,now],
        )?;
        if updated != 1 {
            return Err(StateError::Invariant(format!(
                "operation {operation_id:?} is not active"
            )));
        }
        transaction.execute(
            "UPDATE resource_locks SET heartbeat_at=?2 WHERE operation_id=?1",
            params![operation_id, now],
        )?;
        transaction.commit()?;
        let event = self
            .operation_events(operation_id)?
            .into_iter()
            .find(|event| event.sequence == sequence)
            .ok_or_else(|| {
                StateError::Invariant("operation event disappeared after append".to_owned())
            })?;
        #[cfg(all(debug_assertions, any(test, feature = "fault-injection")))]
        if std::env::var("WINBRANCH_TEST_ABORT_AFTER_OPERATION_EVENT")
            .ok()
            .as_deref()
            == Some(checkpoint)
        {
            std::process::abort();
        }
        Ok(event)
    }

    pub fn operation_events(
        &self,
        operation_id: &str,
    ) -> Result<Vec<OperationEventRecord>, StateError> {
        self.operation_events_after(operation_id, 0, u32::MAX)
    }

    pub fn operation_events_after(
        &self,
        operation_id: &str,
        after_sequence: u32,
        limit: u32,
    ) -> Result<Vec<OperationEventRecord>, StateError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut statement = self.connection.prepare(
            "SELECT operation_id,sequence,event_type,checkpoint,payload_schema_version,payload_json,live_fingerprint,idempotency_key,created_at FROM operation_events WHERE operation_id=?1 AND sequence>?2 ORDER BY sequence LIMIT ?3",
        )?;
        statement
            .query_map(
                params![operation_id, after_sequence, limit],
                map_operation_event,
            )?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn create_operation_receipt(
        &self,
        receipt: NewOperationReceipt<'_>,
    ) -> Result<OperationReceiptRecord, StateError> {
        let hash_payload = ReceiptHashPayload {
            schema_version: 1,
            operation_id: receipt.operation_id,
            outcome: receipt.outcome,
            subject_status: receipt.subject_status,
            request_hash: receipt.request_hash,
            plan_hash: receipt.plan_hash,
            before: receipt.before,
            after: receipt.after,
            changes: receipt.changes,
            warnings: receipt.warnings,
            next_actions: receipt.next_actions,
        };
        let payload_sha256 = content_hash(&hash_payload)?;
        if let Some(existing) = self.operation_receipt(receipt.operation_id)? {
            if existing.payload_sha256 != payload_sha256 {
                return Err(StateError::Invariant(format!(
                    "operation {} already has a different terminal receipt",
                    receipt.operation_id
                )));
            }
            return Ok(existing);
        }
        self.connection.execute(
            "INSERT INTO operation_receipts(receipt_id,operation_id,schema_version,outcome,subject_status,request_hash,plan_hash,before_json,after_json,changes_json,warnings_json,next_actions_json,payload_sha256,created_at) VALUES(?1,?2,1,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![format!("receipt-{}",Uuid::new_v4()),receipt.operation_id,receipt.outcome,receipt.subject_status,receipt.request_hash,receipt.plan_hash,serde_json::to_string(receipt.before)?,serde_json::to_string(receipt.after)?,serde_json::to_string(receipt.changes)?,serde_json::to_string(receipt.warnings)?,serde_json::to_string(receipt.next_actions)?,payload_sha256,Utc::now().to_rfc3339()],
        )?;
        self.operation_receipt(receipt.operation_id)?
            .ok_or_else(|| {
                StateError::Invariant("operation receipt disappeared after insert".to_owned())
            })
    }

    pub fn operation_receipt(
        &self,
        operation_id: &str,
    ) -> Result<Option<OperationReceiptRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT receipt_id,operation_id,schema_version,outcome,subject_status,request_hash,plan_hash,before_json,after_json,changes_json,warnings_json,next_actions_json,payload_sha256,created_at FROM operation_receipts WHERE operation_id=?1",
                [operation_id],
                map_operation_receipt,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn operation_receipt_by_id(
        &self,
        receipt_id: &str,
    ) -> Result<Option<OperationReceiptRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT receipt_id,operation_id,schema_version,outcome,subject_status,request_hash,plan_hash,before_json,after_json,changes_json,warnings_json,next_actions_json,payload_sha256,created_at FROM operation_receipts WHERE receipt_id=?1",
                [receipt_id],
                map_operation_receipt,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn snapshot_delete_blockers(
        &self,
        snapshot_uuid: &str,
    ) -> Result<SnapshotDeleteBlockers, StateError> {
        let snapshot_uuid = normalize_uuid(snapshot_uuid)?;
        let mut protections = self.connection.prepare(
            "SELECT reason || CASE WHEN reference_id='' THEN '' ELSE ':' || reference_id END FROM snapshot_protection_reasons WHERE snapshot_uuid=?1 ORDER BY reason,reference_id",
        )?;
        let protection_reasons = protections
            .query_map([&snapshot_uuid], |row| row.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        let mut edges = self.connection.prepare(
            "SELECT clone_edge_id FROM branch_clone_edges WHERE source_snapshot_uuid=?1 AND clone_mode='LINKED' AND dependency_state='ACTIVE' ORDER BY clone_edge_id",
        )?;
        let active_linked_clone_edges = edges
            .query_map([&snapshot_uuid], |row| row.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(SnapshotDeleteBlockers {
            protection_reasons,
            active_linked_clone_edges,
        })
    }

    pub fn branch_destroy_audit(
        &self,
        branch_instance_id: &str,
    ) -> Result<BranchDestroyAudit, StateError> {
        let managed_snapshot_count = self.connection.query_row(
            "SELECT COUNT(*) FROM branch_snapshots WHERE branch_instance_id=?1 AND availability<>'DELETED'",
            [branch_instance_id],
            |row| row.get(0),
        )?;
        let snapshot_record_count = self.connection.query_row(
            "SELECT COUNT(*) FROM branch_snapshots WHERE branch_instance_id=?1",
            [branch_instance_id],
            |row| row.get(0),
        )?;
        let materialization_count = self.connection.query_row(
            "SELECT COUNT(*) FROM branch_materializations WHERE branch_instance_id=?1",
            [branch_instance_id],
            |row| row.get(0),
        )?;
        let verification_count = self.connection.query_row(
            "SELECT COUNT(*) FROM branch_materialization_verifications WHERE materialization_id IN (SELECT materialization_id FROM branch_materializations WHERE branch_instance_id=?1)",
            [branch_instance_id],
            |row| row.get(0),
        )?;
        let artifact_count = self.connection.query_row(
            "SELECT COUNT(*) FROM artifacts WHERE branch_instance_id=?1",
            [branch_instance_id],
            |row| row.get(0),
        )?;
        let protection_reason_count = self.connection.query_row(
            "SELECT COUNT(*) FROM snapshot_protection_reasons WHERE snapshot_uuid IN (SELECT snapshot_uuid FROM branch_snapshots WHERE branch_instance_id=?1)",
            [branch_instance_id],
            |row| row.get(0),
        )?;
        let clone_edge_record_count = self.connection.query_row(
            "SELECT COUNT(*) FROM branch_clone_edges WHERE source_branch_instance_id=?1 OR target_branch_instance_id=?1",
            [branch_instance_id],
            |row| row.get(0),
        )?;
        let test_run_count = self.connection.query_row(
            "SELECT COUNT(*) FROM snapshot_test_runs WHERE source_branch_instance_id=?1 OR ephemeral_branch_instance_id=?1",
            [branch_instance_id],
            |row| row.get(0),
        )?;
        let backup_count = self.connection.query_row(
            "SELECT COUNT(*) FROM snapshot_backups WHERE branch_instance_id=?1",
            [branch_instance_id],
            |row| row.get(0),
        )?;
        let mut source_statement = self.connection.prepare(
            "SELECT clone_edge_id FROM branch_clone_edges WHERE source_branch_instance_id=?1 AND clone_mode='LINKED' AND dependency_state='ACTIVE' ORDER BY clone_edge_id",
        )?;
        let active_source_clone_edges = source_statement
            .query_map([branch_instance_id], |row| row.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        let mut target_statement = self.connection.prepare(
            "SELECT clone_edge_id FROM branch_clone_edges WHERE target_branch_instance_id=?1 AND dependency_state='ACTIVE' ORDER BY clone_edge_id",
        )?;
        let active_target_clone_edges = target_statement
            .query_map([branch_instance_id], |row| row.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(BranchDestroyAudit {
            branch_instance_id: branch_instance_id.to_owned(),
            managed_snapshot_count,
            snapshot_record_count,
            materialization_count,
            verification_count,
            artifact_count,
            protection_reason_count,
            clone_edge_record_count,
            test_run_count,
            backup_count,
            active_source_clone_edges,
            active_target_clone_edges,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_branch_clone_edge(
        &self,
        source_branch_instance_id: &str,
        target_branch_instance_id: &str,
        source_snapshot_uuid: &str,
        clone_mode: &str,
        source_chain: &Value,
        target_chain: &Value,
        policy_version: &str,
        created_operation_id: &str,
    ) -> Result<BranchCloneEdgeRecord, StateError> {
        if !matches!(clone_mode, "LINKED" | "FULL") {
            return Err(StateError::Invariant(format!(
                "unknown branch clone mode {clone_mode:?}"
            )));
        }
        let snapshot_uuid = normalize_uuid(source_snapshot_uuid)?;
        if let Some(existing) = self.branch_clone_edge_for_target(target_branch_instance_id)? {
            if existing.source_branch_instance_id != source_branch_instance_id
                || existing.source_snapshot_uuid != snapshot_uuid
                || existing.clone_mode != clone_mode
                || existing.source_chain != *source_chain
                || existing.target_chain != *target_chain
                || existing.policy_version != policy_version
                || existing.created_operation_id != created_operation_id
            {
                return Err(StateError::Invariant(format!(
                    "clone target {target_branch_instance_id} is already bound to different durable evidence"
                )));
            }
            return Ok(existing);
        }
        let source_owned: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM branch_snapshots WHERE branch_instance_id=?1 AND snapshot_uuid=?2 AND availability='AVAILABLE')",
            params![source_branch_instance_id, snapshot_uuid],
            |row| row.get(0),
        )?;
        if !source_owned {
            return Err(StateError::Invariant(format!(
                "source snapshot {snapshot_uuid} is not an available managed snapshot of {source_branch_instance_id}"
            )));
        }
        let clone_edge_id = format!("clone-edge-{}", Uuid::new_v4());
        let dependency_state = if clone_mode == "LINKED" {
            "ACTIVE"
        } else {
            "RELEASED"
        };
        let now = Utc::now().to_rfc3339();
        let transaction = self.connection.unchecked_transaction()?;
        transaction.execute(
            "INSERT INTO branch_clone_edges(clone_edge_id,source_branch_instance_id,target_branch_instance_id,source_snapshot_uuid,clone_mode,source_chain_json,target_chain_json,policy_version,dependency_state,created_operation_id,created_at,released_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,CASE WHEN ?9='RELEASED' THEN ?11 END)",
            params![clone_edge_id,source_branch_instance_id,target_branch_instance_id,snapshot_uuid,clone_mode,serde_json::to_string(source_chain)?,serde_json::to_string(target_chain)?,policy_version,dependency_state,created_operation_id,now],
        )?;
        if clone_mode == "LINKED" {
            transaction.execute(
                "INSERT INTO snapshot_protection_reasons(snapshot_uuid,reason,reference_id,created_at) VALUES(?1,'CLONE_DEPENDENCY',?2,?3)",
                params![snapshot_uuid, clone_edge_id, now],
            )?;
        }
        transaction.commit()?;
        Ok(BranchCloneEdgeRecord {
            clone_edge_id,
            source_branch_instance_id: source_branch_instance_id.to_owned(),
            target_branch_instance_id: target_branch_instance_id.to_owned(),
            source_snapshot_uuid: snapshot_uuid,
            clone_mode: clone_mode.to_owned(),
            source_chain: source_chain.clone(),
            target_chain: target_chain.clone(),
            policy_version: policy_version.to_owned(),
            dependency_state: dependency_state.to_owned(),
            created_operation_id: created_operation_id.to_owned(),
        })
    }

    pub fn branch_clone_edge_for_target(
        &self,
        target_branch_instance_id: &str,
    ) -> Result<Option<BranchCloneEdgeRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT clone_edge_id,source_branch_instance_id,target_branch_instance_id,source_snapshot_uuid,clone_mode,source_chain_json,target_chain_json,policy_version,dependency_state,created_operation_id FROM branch_clone_edges WHERE target_branch_instance_id=?1",
                [target_branch_instance_id],
                map_branch_clone_edge,
            )
            .optional()
            .map_err(StateError::from)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_snapshot_backup(
        &self,
        branch_instance_id: &str,
        snapshot_uuid: &str,
        source_fingerprint: &str,
        destination_failure_domain: &str,
        manifest: &Value,
        created_operation_id: &str,
    ) -> Result<SnapshotBackupRecord, StateError> {
        if source_fingerprint.is_empty() || destination_failure_domain.is_empty() {
            return Err(StateError::Invariant(
                "snapshot backup fingerprint and failure domain must not be empty".to_owned(),
            ));
        }
        let snapshot_uuid = normalize_uuid(snapshot_uuid)?;
        let source_owned: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM branch_snapshots WHERE branch_instance_id=?1 AND snapshot_uuid=?2 AND availability='AVAILABLE')",
            params![branch_instance_id, snapshot_uuid],
            |row| row.get(0),
        )?;
        if !source_owned {
            return Err(StateError::Invariant(format!(
                "backup source snapshot {snapshot_uuid} is not available for {branch_instance_id}"
            )));
        }
        let backup_id = format!("snapshot-backup-{}", Uuid::new_v4());
        let manifest_sha256 = content_hash(manifest)?;
        let created_at = Utc::now();
        self.connection.execute(
            "INSERT INTO snapshot_backups(backup_id,branch_instance_id,snapshot_uuid,source_fingerprint,destination_failure_domain,manifest_json,manifest_sha256,verified_at,restore_drill_json,created_operation_id,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,NULL,NULL,?8,?9)",
            params![
                backup_id,
                branch_instance_id,
                snapshot_uuid,
                source_fingerprint,
                destination_failure_domain,
                serde_json::to_string(manifest)?,
                manifest_sha256,
                created_operation_id,
                created_at.to_rfc3339(),
            ],
        )?;
        self.snapshot_backup(&backup_id)?.ok_or_else(|| {
            StateError::Invariant("snapshot backup disappeared after insert".to_owned())
        })
    }

    pub fn snapshot_backup(
        &self,
        backup_id: &str,
    ) -> Result<Option<SnapshotBackupRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT backup_id,branch_instance_id,snapshot_uuid,source_fingerprint,destination_failure_domain,manifest_json,manifest_sha256,verified_at,restore_drill_json,created_operation_id,created_at,deleted_at,deleted_operation_id,delete_receipt_id FROM snapshot_backups WHERE backup_id=?1",
                [backup_id],
                map_snapshot_backup,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn snapshot_backups_created_by_operation(
        &self,
        operation_id: &str,
    ) -> Result<Vec<SnapshotBackupRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT backup_id FROM snapshot_backups WHERE created_operation_id=?1 ORDER BY created_at,backup_id",
        )?;
        let ids = statement
            .query_map([operation_id], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.into_iter()
            .map(|id| {
                self.snapshot_backup(&id)?.ok_or_else(|| {
                    StateError::Invariant(
                        "operation backup disappeared during recovery read".to_owned(),
                    )
                })
            })
            .collect()
    }

    pub fn verify_snapshot_backup(
        &self,
        backup_id: &str,
        manifest: &Value,
        restore_drill: Option<&Value>,
    ) -> Result<SnapshotBackupRecord, StateError> {
        let stored = self.snapshot_backup(backup_id)?.ok_or_else(|| {
            StateError::Invariant(format!("snapshot backup {backup_id:?} does not exist"))
        })?;
        if stored.deleted_at.is_some() {
            return Err(StateError::Invariant(format!(
                "snapshot backup {backup_id:?} has been deleted"
            )));
        }
        let actual_hash = content_hash(manifest)?;
        if actual_hash != stored.manifest_sha256 || *manifest != stored.manifest {
            return Err(StateError::Invariant(format!(
                "snapshot backup manifest mismatch: expected {}, got {}",
                stored.manifest_sha256, actual_hash
            )));
        }
        if let (Some(existing), Some(requested)) = (&stored.restore_drill, restore_drill)
            && existing != requested
        {
            return Err(StateError::Invariant(
                "snapshot backup restore drill evidence is immutable once recorded".to_owned(),
            ));
        }
        let restore_drill = restore_drill.or(stored.restore_drill.as_ref());
        self.connection.execute(
            "UPDATE snapshot_backups SET verified_at=?2,restore_drill_json=?3 WHERE backup_id=?1",
            params![
                backup_id,
                Utc::now().to_rfc3339(),
                restore_drill.map(serde_json::to_string).transpose()?,
            ],
        )?;
        self.snapshot_backup(backup_id)?.ok_or_else(|| {
            StateError::Invariant("snapshot backup disappeared after verification".to_owned())
        })
    }

    pub fn mark_snapshot_backup_deleted(
        &self,
        backup_id: &str,
        expected_manifest_sha256: &str,
        deleted_operation_id: &str,
        delete_receipt_id: &str,
    ) -> Result<SnapshotBackupRecord, StateError> {
        if expected_manifest_sha256.is_empty()
            || deleted_operation_id.is_empty()
            || delete_receipt_id.is_empty()
        {
            return Err(StateError::Invariant(
                "backup deletion evidence must not be empty".to_owned(),
            ));
        }
        let changed = self.connection.execute(
            "UPDATE snapshot_backups SET deleted_at=?2,deleted_operation_id=?3,delete_receipt_id=?4 WHERE backup_id=?1 AND manifest_sha256=?5 AND deleted_at IS NULL",
            params![
                backup_id,
                Utc::now().to_rfc3339(),
                deleted_operation_id,
                delete_receipt_id,
                expected_manifest_sha256,
            ],
        )?;
        if changed != 1 {
            return Err(StateError::Invariant(format!(
                "snapshot backup {backup_id:?} changed before deletion commit"
            )));
        }
        self.snapshot_backup(backup_id)?.ok_or_else(|| {
            StateError::Invariant("snapshot backup disappeared after delete tombstone".to_owned())
        })
    }

    pub fn create_snapshot_test_run(
        &self,
        source_branch_instance_id: &str,
        source_snapshot_uuid: &str,
        ephemeral_branch_instance_id: &str,
        created_operation_id: &str,
    ) -> Result<SnapshotTestRunRecord, StateError> {
        let source_snapshot_uuid = normalize_uuid(source_snapshot_uuid)?;
        let valid_source: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM branch_snapshots WHERE branch_instance_id=?1 AND snapshot_uuid=?2 AND availability='AVAILABLE')",
            params![source_branch_instance_id, source_snapshot_uuid],
            |row| row.get(0),
        )?;
        if !valid_source {
            return Err(StateError::Invariant(
                "snapshot test source must be an available managed snapshot".to_owned(),
            ));
        }
        let target_active: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM branch_instances WHERE branch_instance_id=?1 AND status='ACTIVE')",
            [ephemeral_branch_instance_id],
            |row| row.get(0),
        )?;
        if !target_active {
            return Err(StateError::Invariant(
                "snapshot test ephemeral branch instance must be ACTIVE".to_owned(),
            ));
        }
        let test_run_id = format!("snapshot-test-run-{}", Uuid::new_v4());
        let created_at = Utc::now();
        self.connection.execute(
            "INSERT INTO snapshot_test_runs(test_run_id,source_branch_instance_id,source_snapshot_uuid,ephemeral_branch_instance_id,return_snapshot_uuid,status,result_manifest_json,created_operation_id,created_at,finished_at) VALUES(?1,?2,?3,?4,NULL,'CLONED_PENDING_RETURN_POINT',NULL,?5,?6,NULL)",
            params![test_run_id,source_branch_instance_id,source_snapshot_uuid,ephemeral_branch_instance_id,created_operation_id,created_at.to_rfc3339()],
        )?;
        self.snapshot_test_run(&test_run_id)?.ok_or_else(|| {
            StateError::Invariant("snapshot test run disappeared after insert".to_owned())
        })
    }

    pub fn update_snapshot_test_run(
        &self,
        test_run_id: &str,
        status: &str,
        return_snapshot_uuid: Option<&str>,
        result_manifest: Option<&Value>,
        terminal: bool,
    ) -> Result<SnapshotTestRunRecord, StateError> {
        if !matches!(
            status,
            "CLONED_PENDING_RETURN_POINT"
                | "RETURN_POINT_READY"
                | "RUNNING"
                | "RESULT_COMMITTED"
                | "RESULT_EXPORT_REQUIRED"
                | "REVERT_REQUIRED"
                | "CLEANUP_REQUIRED"
                | "SUCCEEDED"
                | "TEST_FAILED"
        ) {
            return Err(StateError::Invariant(format!(
                "unknown snapshot test status {status:?}"
            )));
        }
        let return_snapshot_uuid = return_snapshot_uuid.map(normalize_uuid).transpose()?;
        self.connection.execute(
            "UPDATE snapshot_test_runs SET status=?2,return_snapshot_uuid=COALESCE(?3,return_snapshot_uuid),result_manifest_json=COALESCE(?4,result_manifest_json),finished_at=CASE WHEN ?5 THEN COALESCE(finished_at,?6) ELSE finished_at END WHERE test_run_id=?1",
            params![test_run_id,status,return_snapshot_uuid,result_manifest.map(serde_json::to_string).transpose()?,terminal,Utc::now().to_rfc3339()],
        )?;
        self.snapshot_test_run(test_run_id)?.ok_or_else(|| {
            StateError::Invariant(format!("snapshot test run {test_run_id:?} does not exist"))
        })
    }

    pub fn snapshot_test_run(
        &self,
        test_run_id: &str,
    ) -> Result<Option<SnapshotTestRunRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT test_run_id,source_branch_instance_id,source_snapshot_uuid,ephemeral_branch_instance_id,return_snapshot_uuid,status,result_manifest_json,created_operation_id,created_at,finished_at FROM snapshot_test_runs WHERE test_run_id=?1",
                [test_run_id],
                map_snapshot_test_run,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn protect_snapshot(
        &self,
        snapshot_uuid: &str,
        reason: &str,
        reference_id: Option<&str>,
    ) -> Result<(), StateError> {
        let snapshot_uuid = normalize_uuid(snapshot_uuid)?;
        if !matches!(
            reason,
            "USER" | "ROLE" | "CLONE_DEPENDENCY" | "BACKUP_REQUIRED"
        ) {
            return Err(StateError::Invariant(format!(
                "unknown snapshot protection reason {reason:?}"
            )));
        }
        self.connection.execute(
            "INSERT OR IGNORE INTO snapshot_protection_reasons(snapshot_uuid,reason,reference_id,created_at) VALUES(?1,?2,?3,?4)",
            params![snapshot_uuid,reason,reference_id.unwrap_or_default(),Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn protect_snapshot_for_user(
        &self,
        snapshot_uuid: &str,
        backup_id: Option<&str>,
    ) -> Result<(), StateError> {
        let snapshot_uuid = normalize_uuid(snapshot_uuid)?;
        let transaction = self.connection.unchecked_transaction()?;
        let now = Utc::now().to_rfc3339();
        transaction.execute(
            "INSERT OR IGNORE INTO snapshot_protection_reasons(snapshot_uuid,reason,reference_id,created_at) VALUES(?1,'USER','',?2)",
            params![snapshot_uuid, now],
        )?;
        if let Some(backup_id) = backup_id {
            transaction.execute(
                "INSERT OR IGNORE INTO snapshot_protection_reasons(snapshot_uuid,reason,reference_id,created_at) VALUES(?1,'BACKUP_REQUIRED',?2,?3)",
                params![snapshot_uuid, backup_id, now],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn remove_user_snapshot_protection(
        &self,
        snapshot_uuid: &str,
        expected_blockers: &SnapshotDeleteBlockers,
    ) -> Result<bool, StateError> {
        let snapshot_uuid = normalize_uuid(snapshot_uuid)?;
        let transaction = self.connection.unchecked_transaction()?;
        let protection_reasons = {
            let mut protections = transaction.prepare(
                "SELECT reason || CASE WHEN reference_id='' THEN '' ELSE ':' || reference_id END FROM snapshot_protection_reasons WHERE snapshot_uuid=?1 ORDER BY reason,reference_id",
            )?;
            protections
                .query_map([&snapshot_uuid], |row| row.get(0))?
                .collect::<Result<Vec<String>, _>>()?
        };
        let active_linked_clone_edges = {
            let mut edges = transaction.prepare(
                "SELECT clone_edge_id FROM branch_clone_edges WHERE source_snapshot_uuid=?1 AND clone_mode='LINKED' AND dependency_state='ACTIVE' ORDER BY clone_edge_id",
            )?;
            edges
                .query_map([&snapshot_uuid], |row| row.get(0))?
                .collect::<Result<Vec<String>, _>>()?
        };
        let current_blockers = SnapshotDeleteBlockers {
            protection_reasons,
            active_linked_clone_edges,
        };
        if &current_blockers != expected_blockers {
            return Ok(false);
        }
        let removed = transaction.execute(
            "DELETE FROM snapshot_protection_reasons WHERE snapshot_uuid=?1 AND reason='USER' AND reference_id=''",
            [&snapshot_uuid],
        )?;
        transaction.commit()?;
        Ok(removed == 1)
    }

    pub fn remove_backup_required_snapshot_protection(
        &self,
        snapshot_uuid: &str,
        backup_id: &str,
        expected_blockers: &SnapshotDeleteBlockers,
    ) -> Result<bool, StateError> {
        let snapshot_uuid = normalize_uuid(snapshot_uuid)?;
        if backup_id.is_empty() {
            return Err(StateError::Invariant(
                "backup protection reference must not be empty".to_owned(),
            ));
        }
        let transaction = self.connection.unchecked_transaction()?;
        let protection_reasons = {
            let mut protections = transaction.prepare(
                "SELECT reason || CASE WHEN reference_id='' THEN '' ELSE ':' || reference_id END FROM snapshot_protection_reasons WHERE snapshot_uuid=?1 ORDER BY reason,reference_id",
            )?;
            protections
                .query_map([&snapshot_uuid], |row| row.get(0))?
                .collect::<Result<Vec<String>, _>>()?
        };
        let active_linked_clone_edges = {
            let mut edges = transaction.prepare(
                "SELECT clone_edge_id FROM branch_clone_edges WHERE source_snapshot_uuid=?1 AND clone_mode='LINKED' AND dependency_state='ACTIVE' ORDER BY clone_edge_id",
            )?;
            edges
                .query_map([&snapshot_uuid], |row| row.get(0))?
                .collect::<Result<Vec<String>, _>>()?
        };
        let current_blockers = SnapshotDeleteBlockers {
            protection_reasons,
            active_linked_clone_edges,
        };
        if &current_blockers != expected_blockers {
            return Ok(false);
        }
        let removed = transaction.execute(
            "DELETE FROM snapshot_protection_reasons WHERE snapshot_uuid=?1 AND reason='BACKUP_REQUIRED' AND reference_id=?2",
            params![snapshot_uuid, backup_id],
        )?;
        transaction.commit()?;
        Ok(removed == 1)
    }

    pub fn materialize_verified_branch_lifecycle(
        &self,
        branch_instance_id: &str,
        materialization_id: &str,
    ) -> Result<String, StateError> {
        let transaction = self.connection.unchecked_transaction()?;
        let (head, captured, verification): (Option<String>, Option<String>, String) = transaction
            .query_row(
                "SELECT h.current_materialization_id,m.captured_lifecycle,COALESCE((SELECT v.verification_state FROM branch_materialization_verifications v WHERE v.materialization_id=m.materialization_id ORDER BY v.created_at DESC,v.verification_id DESC LIMIT 1),m.initial_verification_state) FROM branch_instance_heads h JOIN branch_materializations m ON m.materialization_id=h.current_materialization_id WHERE h.branch_instance_id=?1 AND m.materialization_id=?2",
                params![branch_instance_id,materialization_id],
                |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
            )?;
        if head.as_deref() != Some(materialization_id) || verification != "VERIFIED" {
            return Err(StateError::Invariant(
                "materialization lifecycle CAS requires the current VERIFIED head".to_owned(),
            ));
        }
        let captured = captured.ok_or_else(|| {
            StateError::Invariant("verified materialization has no captured lifecycle".to_owned())
        })?;
        if !matches!(captured.as_str(), "READY" | "FAILED" | "NEEDS_USER_ACTION") {
            return Err(StateError::Invariant(format!(
                "captured lifecycle {captured:?} is not stable and cannot be materialized"
            )));
        }
        let changed = transaction.execute(
            "UPDATE branch_resources_v2 SET state=?2,last_verified_step='snapshot_materialization_verified',last_error=NULL,retryable=0,updated_at=?3 WHERE branch_instance_id=?1",
            params![branch_instance_id,captured,Utc::now().to_rfc3339()],
        )?;
        if changed != 1 {
            return Err(StateError::Invariant(
                "active branch record disappeared during lifecycle materialization".to_owned(),
            ));
        }
        transaction.commit()?;
        Ok(captured)
    }
}

fn inject_migration_fault(requested: Option<&str>, checkpoint: &str) -> Result<(), StateError> {
    if requested == Some(checkpoint) {
        return Err(StateError::Invariant(format!(
            "injected v15 migration failure after {checkpoint}"
        )));
    }
    Ok(())
}

const MANAGED_SNAPSHOT_SELECT: &str = "SELECT snapshot_uuid,branch_instance_id,vm_uuid,parent_snapshot_uuid,name,vbox_name_at_create,user_description,role,availability,online,state_bundle_schema_version,state_bundle_json,attachment_chains_json,created_operation_id,created_at,deleted_at,delete_receipt_id FROM branch_snapshots WHERE snapshot_uuid=?1";
const MATERIALIZATION_SELECT: &str = "SELECT m.materialization_id,m.branch_instance_id,m.snapshot_uuid,m.source_snapshot_uuid,m.origin,m.initial_verification_state,m.captured_lifecycle,m.restored_by_operation_id,m.working_fingerprint,m.created_at,(SELECT verification_state FROM branch_materialization_verifications v WHERE v.materialization_id=m.materialization_id ORDER BY v.created_at DESC,v.verification_id DESC LIMIT 1),(SELECT evidence_json FROM branch_materialization_verifications v WHERE v.materialization_id=m.materialization_id ORDER BY v.created_at DESC,v.verification_id DESC LIMIT 1) FROM branch_materializations m WHERE m.materialization_id=?1";
const OBSERVATION_SELECT: &str = "SELECT observation_id,branch_instance_id,observed_at,topology_fingerprint,metadata_fingerprint,working_fingerprint,current_snapshot_uuid,current_state_modified,power_state,session_state,attachment_chains_json,live_tree_json,backend_version,classification,error_json FROM snapshot_observations WHERE observation_id=?1";

fn validate_snapshot_name(name: &str) -> Result<(), StateError> {
    let valid = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid {
        return Err(StateError::Invariant(
            "INVALID_SNAPSHOT_NAME: use 1-64 ASCII letters, digits, '.', '_' or '-'".to_owned(),
        ));
    }
    Ok(())
}

pub fn normalize_uuid(value: &str) -> Result<String, StateError> {
    let compact = value
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_ascii_lowercase();
    Uuid::parse_str(&compact)
        .map(|uuid| uuid.hyphenated().to_string())
        .map_err(|_| StateError::Invariant(format!("invalid UUID {value:?}")))
}

fn validate_new_snapshot_parent(
    transaction: &Transaction<'_>,
    branch_instance_id: &str,
    parent_snapshot_uuid: Option<&str>,
) -> Result<(), StateError> {
    let count: u32 = transaction.query_row(
        "SELECT COUNT(*) FROM branch_snapshots WHERE branch_instance_id=?1 AND availability<>'DELETED'",
        [branch_instance_id],
        |row| row.get(0),
    )?;
    match (count, parent_snapshot_uuid) {
        (0, None) => Ok(()),
        (0, Some(_)) => Err(StateError::Invariant(
            "first managed snapshot cannot have a parent".to_owned(),
        )),
        (_, None) => Err(StateError::Invariant(
            "snapshot tree already has a root; a new snapshot requires a managed parent".to_owned(),
        )),
        (_, Some(parent)) => {
            let exists: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM branch_snapshots WHERE branch_instance_id=?1 AND snapshot_uuid=?2 AND availability='AVAILABLE')",
                params![branch_instance_id,parent],
                |row| row.get(0),
            )?;
            if !exists {
                return Err(StateError::Invariant(
                    "snapshot parent is not an available snapshot in the same branch instance"
                        .to_owned(),
                ));
            }
            Ok(())
        }
    }
}

fn validate_snapshot_topology_transaction(
    transaction: &Transaction<'_>,
    branch_instance_id: &str,
) -> Result<(), StateError> {
    let mut statement = transaction.prepare(
        "SELECT snapshot_uuid,parent_snapshot_uuid FROM branch_snapshots WHERE branch_instance_id=?1 AND availability<>'DELETED'",
    )?;
    let entries = statement
        .query_map([branch_instance_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if entries.is_empty() {
        return Ok(());
    }
    if entries
        .iter()
        .filter(|(_, parent)| parent.is_none())
        .count()
        != 1
    {
        return Err(StateError::Invariant(
            "snapshot topology must contain exactly one root".to_owned(),
        ));
    }
    let parents = entries.into_iter().collect::<HashMap<_, _>>();
    for start in parents.keys() {
        let mut cursor = Some(start.as_str());
        let mut depth = 0_u32;
        while let Some(uuid) = cursor {
            depth += 1;
            if depth > 128 {
                return Err(StateError::Invariant(
                    "snapshot topology contains a cycle or exceeds depth 128".to_owned(),
                ));
            }
            cursor = parents
                .get(uuid)
                .ok_or_else(|| {
                    StateError::Invariant(
                        "snapshot topology references a missing parent".to_owned(),
                    )
                })?
                .as_deref();
        }
    }
    Ok(())
}

fn operation_event_by_key(
    transaction: &Transaction<'_>,
    operation_id: &str,
    idempotency_key: &str,
) -> Result<Option<OperationEventRecord>, StateError> {
    transaction
        .query_row(
            "SELECT operation_id,sequence,event_type,checkpoint,payload_schema_version,payload_json,live_fingerprint,idempotency_key,created_at FROM operation_events WHERE operation_id=?1 AND idempotency_key=?2",
            params![operation_id,idempotency_key],
            map_operation_event,
        )
        .optional()
        .map_err(StateError::from)
}

fn map_branch_instance(row: &rusqlite::Row<'_>) -> rusqlite::Result<BranchInstanceRecord> {
    Ok(BranchInstanceRecord {
        branch_instance_id: row.get(0)?,
        project_id: row.get(1)?,
        branch_id: row.get(2)?,
        base_id: row.get(3)?,
        vm_uuid: row.get(4)?,
        source_base_snapshot_uuid: row.get(5)?,
        recipe_hash: row.get(6)?,
        status: BranchInstanceStatus::from_str(&row.get::<_, String>(7)?).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, error.into())
        })?,
        created_operation_id: row.get(8)?,
        destroyed_operation_id: row.get(9)?,
        created_at: parse_date(row.get(10)?)?,
        destroyed_at: row
            .get::<_, Option<String>>(11)?
            .map(parse_date)
            .transpose()?,
    })
}

fn map_snapshot_backup(row: &rusqlite::Row<'_>) -> rusqlite::Result<SnapshotBackupRecord> {
    Ok(SnapshotBackupRecord {
        backup_id: row.get(0)?,
        branch_instance_id: row.get(1)?,
        snapshot_uuid: row.get(2)?,
        source_fingerprint: row.get(3)?,
        destination_failure_domain: row.get(4)?,
        manifest: serde_json::from_str(&row.get::<_, String>(5)?).map_err(json_sql_error)?,
        manifest_sha256: row.get(6)?,
        verified_at: row
            .get::<_, Option<String>>(7)?
            .map(parse_date)
            .transpose()?,
        restore_drill: row
            .get::<_, Option<String>>(8)?
            .map(|value| serde_json::from_str(&value).map_err(json_sql_error))
            .transpose()?,
        created_operation_id: row.get(9)?,
        created_at: parse_date(row.get(10)?)?,
        deleted_at: row
            .get::<_, Option<String>>(11)?
            .map(parse_date)
            .transpose()?,
        deleted_operation_id: row.get(12)?,
        delete_receipt_id: row.get(13)?,
    })
}

fn map_branch_clone_edge(row: &rusqlite::Row<'_>) -> rusqlite::Result<BranchCloneEdgeRecord> {
    let source_chain: String = row.get(5)?;
    let target_chain: String = row.get(6)?;
    Ok(BranchCloneEdgeRecord {
        clone_edge_id: row.get(0)?,
        source_branch_instance_id: row.get(1)?,
        target_branch_instance_id: row.get(2)?,
        source_snapshot_uuid: row.get(3)?,
        clone_mode: row.get(4)?,
        source_chain: serde_json::from_str(&source_chain).map_err(json_sql_error)?,
        target_chain: serde_json::from_str(&target_chain).map_err(json_sql_error)?,
        policy_version: row.get(7)?,
        dependency_state: row.get(8)?,
        created_operation_id: row.get(9)?,
    })
}

fn map_snapshot_test_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<SnapshotTestRunRecord> {
    Ok(SnapshotTestRunRecord {
        test_run_id: row.get(0)?,
        source_branch_instance_id: row.get(1)?,
        source_snapshot_uuid: row.get(2)?,
        ephemeral_branch_instance_id: row.get(3)?,
        return_snapshot_uuid: row.get(4)?,
        status: row.get(5)?,
        result_manifest: row
            .get::<_, Option<String>>(6)?
            .map(|value| serde_json::from_str(&value).map_err(json_sql_error))
            .transpose()?,
        created_operation_id: row.get(7)?,
        created_at: parse_date(row.get(8)?)?,
        finished_at: row
            .get::<_, Option<String>>(9)?
            .map(parse_date)
            .transpose()?,
    })
}

fn map_managed_snapshot(row: &rusqlite::Row<'_>) -> rusqlite::Result<ManagedSnapshotRecord> {
    Ok(ManagedSnapshotRecord {
        snapshot_uuid: row.get(0)?,
        branch_instance_id: row.get(1)?,
        vm_uuid: row.get(2)?,
        parent_snapshot_uuid: row.get(3)?,
        name: row.get(4)?,
        vbox_name_at_create: row.get(5)?,
        user_description: row.get(6)?,
        role: SnapshotRole::from_str(&row.get::<_, String>(7)?).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, error.into())
        })?,
        availability: SnapshotAvailability::from_str(&row.get::<_, String>(8)?).map_err(
            |error| {
                rusqlite::Error::FromSqlConversionFailure(
                    8,
                    rusqlite::types::Type::Text,
                    error.into(),
                )
            },
        )?,
        online: row.get::<_, i64>(9)? != 0,
        state_bundle_schema_version: row.get(10)?,
        state_bundle: serde_json::from_str(&row.get::<_, String>(11)?).map_err(json_sql_error)?,
        attachment_chains: serde_json::from_str(&row.get::<_, String>(12)?)
            .map_err(json_sql_error)?,
        created_operation_id: row.get(13)?,
        created_at: parse_date(row.get(14)?)?,
        deleted_at: row
            .get::<_, Option<String>>(15)?
            .map(parse_date)
            .transpose()?,
        delete_receipt_id: row.get(16)?,
    })
}

fn map_materialization(row: &rusqlite::Row<'_>) -> rusqlite::Result<MaterializationRecord> {
    let initial = VerificationState::from_str(&row.get::<_, String>(5)?).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, error.into())
    })?;
    let verified = row
        .get::<_, Option<String>>(10)?
        .map(|value| {
            VerificationState::from_str(&value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    10,
                    rusqlite::types::Type::Text,
                    error.into(),
                )
            })
        })
        .transpose()?
        .unwrap_or(initial);
    Ok(MaterializationRecord {
        materialization_id: row.get(0)?,
        branch_instance_id: row.get(1)?,
        snapshot_uuid: row.get(2)?,
        source_snapshot_uuid: row.get(3)?,
        origin: MaterializationOrigin::from_str(&row.get::<_, String>(4)?).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, error.into())
        })?,
        initial_verification_state: initial,
        verification_state: verified,
        captured_lifecycle: row.get(6)?,
        restored_by_operation_id: row.get(7)?,
        working_fingerprint: row.get(8)?,
        created_at: parse_date(row.get(9)?)?,
        latest_verification_evidence: row
            .get::<_, Option<String>>(11)?
            .map(|value| serde_json::from_str(&value).map_err(json_sql_error))
            .transpose()?,
    })
}

fn map_observation(row: &rusqlite::Row<'_>) -> rusqlite::Result<SnapshotObservationRecord> {
    Ok(SnapshotObservationRecord {
        observation_id: row.get(0)?,
        branch_instance_id: row.get(1)?,
        observed_at: parse_date(row.get(2)?)?,
        topology_fingerprint: row.get(3)?,
        metadata_fingerprint: row.get(4)?,
        working_fingerprint: row.get(5)?,
        current_snapshot_uuid: row.get(6)?,
        current_state_modified: row.get::<_, Option<i64>>(7)?.map(|value| value != 0),
        power_state: row.get(8)?,
        session_state: row.get(9)?,
        attachment_chains: row
            .get::<_, Option<String>>(10)?
            .map(|value| serde_json::from_str(&value).map_err(json_sql_error))
            .transpose()?,
        live_tree: row
            .get::<_, Option<String>>(11)?
            .map(|value| serde_json::from_str(&value).map_err(json_sql_error))
            .transpose()?,
        backend_version: row.get(12)?,
        classification: ReconcileClassification::from_str(&row.get::<_, String>(13)?).map_err(
            |error| {
                rusqlite::Error::FromSqlConversionFailure(
                    13,
                    rusqlite::types::Type::Text,
                    error.into(),
                )
            },
        )?,
        error: row
            .get::<_, Option<String>>(14)?
            .map(|value| serde_json::from_str(&value).map_err(json_sql_error))
            .transpose()?,
    })
}

fn map_operation_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<OperationEventRecord> {
    Ok(OperationEventRecord {
        operation_id: row.get(0)?,
        sequence: row.get(1)?,
        event_type: row.get(2)?,
        checkpoint: row.get(3)?,
        payload_schema_version: row.get(4)?,
        payload: serde_json::from_str(&row.get::<_, String>(5)?).map_err(json_sql_error)?,
        live_fingerprint: row.get(6)?,
        idempotency_key: row.get(7)?,
        created_at: parse_date(row.get(8)?)?,
    })
}

fn map_operation_receipt(row: &rusqlite::Row<'_>) -> rusqlite::Result<OperationReceiptRecord> {
    Ok(OperationReceiptRecord {
        receipt_id: row.get(0)?,
        operation_id: row.get(1)?,
        schema_version: row.get(2)?,
        outcome: row.get(3)?,
        subject_status: row.get(4)?,
        request_hash: row.get(5)?,
        plan_hash: row.get(6)?,
        before: serde_json::from_str(&row.get::<_, String>(7)?).map_err(json_sql_error)?,
        after: serde_json::from_str(&row.get::<_, String>(8)?).map_err(json_sql_error)?,
        changes: serde_json::from_str(&row.get::<_, String>(9)?).map_err(json_sql_error)?,
        warnings: serde_json::from_str(&row.get::<_, String>(10)?).map_err(json_sql_error)?,
        next_actions: serde_json::from_str(&row.get::<_, String>(11)?).map_err(json_sql_error)?,
        payload_sha256: row.get(12)?,
        created_at: parse_date(row.get(13)?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IsoFingerprint, NewNativeBase, NewNativeBranch, NewOperation};

    fn fixture() -> (StateStore, String, String) {
        let store = StateStore::open_memory().unwrap();
        store
            .save_project("lab", "recipe", &serde_json::json!({}))
            .unwrap();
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
                images: &serde_json::json!([]),
                status: "READY",
                last_error: None,
            })
            .unwrap();
        store
            .ensure_native_base(NewNativeBase {
                project_id: "lab",
                base_id: "base",
                spec_hash: "base-spec",
                spec: &serde_json::json!({}),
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
        let operation = store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch"),
                    operation: "snapshot.test",
                    request: &serde_json::json!({}),
                    previous_lifecycle: Some("PLANNED"),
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
        (store, instance.branch_instance_id, operation.operation_id)
    }

    #[test]
    fn migration_v15_creates_constrained_snapshot_and_artifact_schema() {
        let store = StateStore::open_memory().unwrap();
        let version: u32 = store
            .connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 21);
        assert_eq!(store.foreign_key_violations().unwrap(), 0);
        let synchronous: u32 = store
            .connection
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .unwrap();
        assert!(synchronous >= 2);
        let branch_instance_fk: u64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM pragma_foreign_key_list('branch_resources_v2') WHERE \"table\"='branch_instances' AND \"from\"='branch_instance_id'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(branch_instance_fk, 1);
    }

    #[test]
    fn migration_v15_rolls_back_every_rebuild_boundary() {
        for checkpoint in [
            "branch_copy",
            "branch_swap",
            "artifact_copy",
            "artifact_swap",
            "before_commit",
        ] {
            let connection = rusqlite::Connection::open_in_memory().unwrap();
            connection
                .execute_batch(
                    "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;",
                )
                .unwrap();
            for migration in [
                crate::MIGRATION_1,
                crate::native::MIGRATION_2,
                crate::native::MIGRATION_3,
                crate::native::MIGRATION_4,
                crate::native::MIGRATION_5,
                crate::native::MIGRATION_6,
                crate::native::MIGRATION_7,
                crate::native::MIGRATION_8,
                crate::native::MIGRATION_9,
                crate::native::MIGRATION_10,
                crate::native::MIGRATION_11,
                crate::native::MIGRATION_12,
                crate::native::MIGRATION_13,
                MIGRATION_14,
            ] {
                connection.execute_batch(migration).unwrap();
            }
            let store = StateStore { connection };
            let error = store
                .migrate_snapshot_v15_with_fault(None, Some(checkpoint))
                .unwrap_err();
            assert!(error.to_string().contains(checkpoint));
            let version: u32 = store
                .connection
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .unwrap();
            assert_eq!(version, 14);
            let temporary_tables: u64 = store
                .connection
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('branch_resources_v2_v15','artifacts_v15')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(temporary_tables, 0);
            let foreign_keys: u32 = store
                .connection
                .pragma_query_value(None, "foreign_keys", |row| row.get(0))
                .unwrap();
            assert_eq!(foreign_keys, 1);
        }
    }

    #[test]
    fn file_migration_v15_records_verified_backup_provenance() {
        let temporary = tempfile::tempdir().unwrap();
        let database_path = temporary.path().join("state.sqlite3");
        {
            let connection = rusqlite::Connection::open(&database_path).unwrap();
            connection.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
            for migration in [
                crate::MIGRATION_1,
                crate::native::MIGRATION_2,
                crate::native::MIGRATION_3,
                crate::native::MIGRATION_4,
                crate::native::MIGRATION_5,
                crate::native::MIGRATION_6,
                crate::native::MIGRATION_7,
                crate::native::MIGRATION_8,
                crate::native::MIGRATION_9,
                crate::native::MIGRATION_10,
                crate::native::MIGRATION_11,
                crate::native::MIGRATION_12,
                crate::native::MIGRATION_13,
                MIGRATION_14,
            ] {
                connection.execute_batch(migration).unwrap();
            }
            let store = StateStore { connection };
            store
                .save_project("migration-fixture", "recipe", &serde_json::json!({}))
                .unwrap();
            let iso = store
                .save_iso_fingerprint(IsoFingerprint {
                    canonical_path: "C:\\migration-fixture.iso",
                    size_bytes: 1,
                    sha256: "migration-iso",
                    os_type_id: Some("Windows11_64"),
                    os_version: None,
                    os_flavor: None,
                    languages: None,
                    hints: None,
                    unattended_supported: Some(true),
                    images: &serde_json::json!([]),
                    status: "READY",
                    last_error: None,
                })
                .unwrap();
            store
                .ensure_native_base(NewNativeBase {
                    project_id: "migration-fixture",
                    base_id: "base",
                    spec_hash: "base-spec",
                    spec: &serde_json::json!({}),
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
                    project_id: "migration-fixture",
                    branch_id: "branch",
                    base_id: "base",
                    clone_name: "branch",
                    recipe_hash: "recipe",
                    kb_number: None,
                })
                .unwrap();
            let instance = store
                .ensure_active_branch_instance("migration-fixture", "branch", None)
                .unwrap();
            let source_snapshot_uuid = "11111111-1111-1111-1111-111111111111";
            store
                .connection
                .execute(
                    "UPDATE branch_instances SET vm_uuid=?2,source_base_snapshot_uuid=?3 WHERE branch_instance_id=?1",
                    params![
                        instance.branch_instance_id,
                        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                        source_snapshot_uuid
                    ],
                )
                .unwrap();
            store
                .connection
                .execute(
                    "UPDATE branch_resources_v2 SET vm_uuid=?3,snapshot_uuid=?4,branch_instance_id=?5,source_base_snapshot_uuid=NULL WHERE project_id=?1 AND branch_id=?2",
                    params![
                        "migration-fixture",
                        "branch",
                        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                        source_snapshot_uuid,
                        instance.branch_instance_id,
                    ],
                )
                .unwrap();
        }

        let store = StateStore::open(&database_path).unwrap();
        let migrated_source: Option<String> = store
            .connection
            .query_row(
                "SELECT source_base_snapshot_uuid FROM branch_resources_v2 WHERE project_id='migration-fixture' AND branch_id='branch'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            migrated_source.as_deref(),
            Some("11111111-1111-1111-1111-111111111111")
        );
        let (source, target, backup_path, backup_sha256, integrity): (
            u32,
            u32,
            String,
            String,
            String,
        ) = store
            .connection
            .query_row(
                "SELECT source_version,target_version,backup_path,backup_sha256,backup_integrity FROM schema_migration_audits",
                [],
                |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)),
            )
            .unwrap();
        assert_eq!((source, target), (14, 15));
        assert_eq!(integrity, "ok");
        assert_eq!(backup_sha256.len(), 64);
        let backup_path = std::path::PathBuf::from(backup_path);
        assert!(backup_path.exists());
        assert!(backup_path.to_string_lossy().contains("pre-v15"));
        let backup = rusqlite::Connection::open(backup_path).unwrap();
        let backup_version: u32 = backup
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        let backup_integrity: String = backup
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(backup_version, 14);
        assert_eq!(backup_integrity, "ok");
    }

    #[test]
    fn materialization_artifact_namespaces_are_immutable_and_coexist() {
        let (store, instance, operation) = fixture();
        let materialization = store
            .append_materialization(NewMaterialization {
                branch_instance_id: &instance,
                snapshot_uuid: None,
                source_snapshot_uuid: None,
                origin: MaterializationOrigin::ExternalReconcile,
                verification_state: VerificationState::Verified,
                captured_lifecycle: Some("READY"),
                restored_by_operation_id: Some(&operation),
                working_fingerprint: "artifact-scope",
            })
            .unwrap();
        let first = store
            .record_artifact(crate::NewArtifact {
                project_id: "lab",
                branch_id: "branch",
                branch_instance_id: &instance,
                snapshot_uuid: None,
                materialization_id: &materialization.materialization_id,
                provenance_namespace: "scope/a",
                relative_path: "drivers/inventory.json",
                sha256: "aa",
                size_bytes: 10,
                source_branch_uuid: "vm",
                recipe_hash: "recipe",
            })
            .unwrap();
        let repeated = store
            .record_artifact(crate::NewArtifact {
                project_id: "lab",
                branch_id: "branch",
                branch_instance_id: &instance,
                snapshot_uuid: None,
                materialization_id: &materialization.materialization_id,
                provenance_namespace: "scope/a",
                relative_path: "drivers/inventory.json",
                sha256: "aa",
                size_bytes: 10,
                source_branch_uuid: "vm",
                recipe_hash: "recipe",
            })
            .unwrap();
        assert_eq!(first.artifact_id, repeated.artifact_id);
        let second = store
            .record_artifact(crate::NewArtifact {
                project_id: "lab",
                branch_id: "branch",
                branch_instance_id: &instance,
                snapshot_uuid: None,
                materialization_id: &materialization.materialization_id,
                provenance_namespace: "scope/b",
                relative_path: "drivers/inventory.json",
                sha256: "bb",
                size_bytes: 10,
                source_branch_uuid: "vm",
                recipe_hash: "recipe",
            })
            .unwrap();
        assert_ne!(first.artifact_id, second.artifact_id);
        let conflict = store
            .record_artifact(crate::NewArtifact {
                project_id: "lab",
                branch_id: "branch",
                branch_instance_id: &instance,
                snapshot_uuid: None,
                materialization_id: &materialization.materialization_id,
                provenance_namespace: "scope/a",
                relative_path: "drivers/inventory.json",
                sha256: "changed",
                size_bytes: 10,
                source_branch_uuid: "vm",
                recipe_hash: "recipe",
            })
            .unwrap_err();
        assert!(conflict.to_string().contains("IMMUTABLE_ARTIFACT_CONFLICT"));
        assert_eq!(
            store
                .artifacts_in_namespace(&instance, "scope/a")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(store.artifact(&first.artifact_id).unwrap().unwrap(), first);
        assert_eq!(store.artifacts_for_instance(&instance).unwrap().len(), 2);
        assert_eq!(
            store.materializations_for_instance(&instance).unwrap(),
            vec![materialization]
        );
    }

    #[test]
    fn materialized_branch_requires_valid_instance_and_source_snapshot() {
        let (store, _instance, _operation) = fixture();
        let invalid_fk = store
            .connection
            .execute(
                "UPDATE branch_resources_v2 SET branch_instance_id='missing-instance' WHERE project_id='lab' AND branch_id='branch'",
                [],
            )
            .unwrap_err();
        assert!(invalid_fk.to_string().contains("FOREIGN KEY"));
        store
            .set_native_branch_resources(
                "lab",
                "branch",
                "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "cccccccc-cccc-cccc-cccc-cccccccccccc",
                "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                "dddddddd-dddd-dddd-dddd-dddddddddddd",
                "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
                "080027000001",
            )
            .unwrap();
        let missing_source = store
            .connection
            .execute(
                "UPDATE branch_resources_v2 SET source_base_snapshot_uuid=NULL WHERE project_id='lab' AND branch_id='branch'",
                [],
            )
            .unwrap_err();
        assert!(missing_source.to_string().contains("CHECK"));
    }

    #[test]
    fn managed_snapshot_tree_is_single_root_case_insensitive_and_tombstone_names_stay_reserved() {
        let (store, instance, operation) = fixture();
        let root_id = "11111111-1111-1111-1111-111111111111";
        let child_id = "22222222-2222-2222-2222-222222222222";
        store
            .insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: root_id,
                branch_instance_id: &instance,
                vm_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                parent_snapshot_uuid: None,
                name: "PreTest",
                vbox_name_at_create: "PreTest",
                user_description: None,
                role: SnapshotRole::Baseline,
                state_bundle: &serde_json::json!({"state":"READY"}),
                attachment_chains: &serde_json::json!([]),
                created_operation_id: &operation,
            })
            .unwrap();
        store
            .insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: child_id,
                branch_instance_id: &instance,
                vm_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                parent_snapshot_uuid: Some(root_id),
                name: "Branch-A",
                vbox_name_at_create: "Branch-A",
                user_description: None,
                role: SnapshotRole::Normal,
                state_bundle: &serde_json::json!({"state":"READY"}),
                attachment_chains: &serde_json::json!([]),
                created_operation_id: &operation,
            })
            .unwrap();
        assert_eq!(
            store
                .resolve_snapshot_ref(&instance, "branch-a")
                .unwrap()
                .snapshot_uuid,
            child_id
        );
        store
            .set_snapshot_availability(child_id, SnapshotAvailability::Deleted, None)
            .unwrap();
        let duplicate = store
            .insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: "33333333-3333-3333-3333-333333333333",
                branch_instance_id: &instance,
                vm_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                parent_snapshot_uuid: Some(root_id),
                name: "BRANCH-A",
                vbox_name_at_create: "BRANCH-A",
                user_description: None,
                role: SnapshotRole::Normal,
                state_bundle: &serde_json::json!({}),
                attachment_chains: &serde_json::json!([]),
                created_operation_id: &operation,
            })
            .unwrap_err();
        assert!(duplicate.to_string().contains("UNIQUE"));
    }

    #[test]
    fn user_unprotect_removes_only_the_unscoped_user_reason() {
        let (store, instance, operation) = fixture();
        let snapshot_id = "11111111-1111-1111-1111-111111111111";
        store
            .insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: snapshot_id,
                branch_instance_id: &instance,
                vm_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                parent_snapshot_uuid: None,
                name: "Protected",
                vbox_name_at_create: "Protected",
                user_description: None,
                role: SnapshotRole::Normal,
                state_bundle: &serde_json::json!({}),
                attachment_chains: &serde_json::json!([]),
                created_operation_id: &operation,
            })
            .unwrap();

        store
            .protect_snapshot_for_user(snapshot_id, Some("backup-1"))
            .unwrap();
        store
            .protect_snapshot(snapshot_id, "ROLE", Some("policy-baseline"))
            .unwrap();
        store
            .protect_snapshot(snapshot_id, "USER", Some("legacy-scoped-user"))
            .unwrap();
        assert_eq!(
            store
                .snapshot_delete_blockers(snapshot_id)
                .unwrap()
                .protection_reasons,
            vec![
                "BACKUP_REQUIRED:backup-1",
                "ROLE:policy-baseline",
                "USER",
                "USER:legacy-scoped-user",
            ]
        );

        let expected = store.snapshot_delete_blockers(snapshot_id).unwrap();
        assert!(
            store
                .remove_user_snapshot_protection(snapshot_id, &expected)
                .unwrap()
        );
        assert!(
            !store
                .remove_user_snapshot_protection(snapshot_id, &expected)
                .unwrap()
        );
        assert_eq!(
            store
                .snapshot_delete_blockers(snapshot_id)
                .unwrap()
                .protection_reasons,
            vec![
                "BACKUP_REQUIRED:backup-1",
                "ROLE:policy-baseline",
                "USER:legacy-scoped-user",
            ]
        );
        assert!(
            !store
                .remove_backup_required_snapshot_protection(snapshot_id, "backup-1", &expected)
                .unwrap(),
            "a stale blocker set must not authorize backup unbind"
        );
        let fresh = store.snapshot_delete_blockers(snapshot_id).unwrap();
        assert!(
            !store
                .remove_backup_required_snapshot_protection(
                    snapshot_id,
                    "different-backup",
                    &fresh,
                )
                .unwrap(),
            "unbind must match the exact backup reference"
        );
        assert!(
            store
                .remove_backup_required_snapshot_protection(snapshot_id, "backup-1", &fresh)
                .unwrap()
        );
        assert_eq!(
            store
                .snapshot_delete_blockers(snapshot_id)
                .unwrap()
                .protection_reasons,
            vec!["ROLE:policy-baseline", "USER:legacy-scoped-user"]
        );
    }

    #[test]
    fn recovered_snapshot_capture_binds_once_without_duplicate_head_or_protection() {
        let (store, instance, operation) = fixture();
        let snapshot_id = "11111111-1111-1111-1111-111111111111";
        let recover = || {
            store.recover_snapshot_capture(
                NewManagedSnapshot {
                    snapshot_uuid: snapshot_id,
                    branch_instance_id: &instance,
                    vm_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                    parent_snapshot_uuid: None,
                    name: "Recovered",
                    vbox_name_at_create: "Recovered",
                    user_description: Some("interrupted create"),
                    role: SnapshotRole::Baseline,
                    state_bundle: &serde_json::json!({"state":"READY"}),
                    attachment_chains: &serde_json::json!([]),
                    created_operation_id: &operation,
                },
                "recovered-working",
            )
        };
        let first = recover().unwrap();
        let repeated = recover().unwrap();
        assert_eq!(first.0.snapshot_uuid, repeated.0.snapshot_uuid);
        assert_eq!(first.1.materialization_id, repeated.1.materialization_id);
        let materializations: u64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM branch_materializations WHERE restored_by_operation_id=?1 AND origin='CAPTURE'",
                [&operation],
                |row| row.get(0),
            )
            .unwrap();
        let protections: u64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM snapshot_protection_reasons WHERE snapshot_uuid=?1 AND reason='ROLE'",
                [snapshot_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!((materializations, protections), (1, 1));
    }

    #[test]
    fn materialization_head_and_verification_are_append_only() {
        let (store, instance, operation) = fixture();
        let snapshot_id = "11111111-1111-1111-1111-111111111111";
        store
            .insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: snapshot_id,
                branch_instance_id: &instance,
                vm_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                parent_snapshot_uuid: None,
                name: "PreTest",
                vbox_name_at_create: "PreTest",
                user_description: None,
                role: SnapshotRole::Baseline,
                state_bundle: &serde_json::json!({}),
                attachment_chains: &serde_json::json!([]),
                created_operation_id: &operation,
            })
            .unwrap();
        let materialization = store
            .append_materialization(NewMaterialization {
                branch_instance_id: &instance,
                snapshot_uuid: Some(snapshot_id),
                source_snapshot_uuid: None,
                origin: MaterializationOrigin::Checkout,
                verification_state: VerificationState::Pending,
                captured_lifecycle: Some("READY"),
                restored_by_operation_id: Some(&operation),
                working_fingerprint: "working-a",
            })
            .unwrap();
        assert_eq!(
            materialization.verification_state,
            VerificationState::Pending
        );
        let verified = store
            .verify_materialization(
                &instance,
                &materialization.materialization_id,
                VerificationState::Verified,
                &serde_json::json!({"identity":true}),
                Some(&operation),
            )
            .unwrap();
        assert_eq!(verified.verification_state, VerificationState::Verified);
        assert_eq!(
            store
                .current_materialization(&instance)
                .unwrap()
                .unwrap()
                .materialization_id,
            materialization.materialization_id
        );
        let update = store.connection.execute("UPDATE branch_materializations SET working_fingerprint='changed' WHERE materialization_id=?1", [&materialization.materialization_id]).unwrap_err();
        assert!(update.to_string().contains("append-only"));
    }

    #[test]
    fn drifted_materialization_cannot_be_promoted_by_a_later_retry() {
        let (store, instance, operation) = fixture();
        let materialization = store
            .append_materialization(NewMaterialization {
                branch_instance_id: &instance,
                snapshot_uuid: None,
                source_snapshot_uuid: None,
                origin: MaterializationOrigin::ExternalReconcile,
                verification_state: VerificationState::Pending,
                captured_lifecycle: Some("READY"),
                restored_by_operation_id: Some(&operation),
                working_fingerprint: "drift-sticky",
            })
            .unwrap();
        store
            .verify_materialization(
                &instance,
                &materialization.materialization_id,
                VerificationState::Drifted,
                &serde_json::json!({"reason":"identity mismatch"}),
                Some(&operation),
            )
            .unwrap();
        let error = store
            .verify_materialization(
                &instance,
                &materialization.materialization_id,
                VerificationState::Verified,
                &serde_json::json!({"retry":"stale success"}),
                Some(&operation),
            )
            .unwrap_err();
        assert!(error.to_string().contains("MATERIALIZATION_DRIFT_STICKY"));
        let pending_error = store
            .verify_materialization(
                &instance,
                &materialization.materialization_id,
                VerificationState::Pending,
                &serde_json::json!({"retry":"must remain drifted"}),
                Some(&operation),
            )
            .unwrap_err();
        assert!(
            pending_error
                .to_string()
                .contains("MATERIALIZATION_DRIFT_STICKY")
        );
    }

    #[test]
    fn pending_retry_evidence_keeps_materialization_pending_with_next_action() {
        let (store, instance, operation) = fixture();
        let materialization = store
            .append_materialization(NewMaterialization {
                branch_instance_id: &instance,
                snapshot_uuid: None,
                source_snapshot_uuid: None,
                origin: MaterializationOrigin::Clone,
                verification_state: VerificationState::Pending,
                captured_lifecycle: Some("READY"),
                restored_by_operation_id: Some(&operation),
                working_fingerprint: "retry-pending",
            })
            .unwrap();
        let evidence = serde_json::json!({
            "phase":"backend_connect",
            "retryable":true,
            "next_actions":["winbranch snapshot verify --start-and-return"]
        });
        let pending = store
            .verify_materialization(
                &instance,
                &materialization.materialization_id,
                VerificationState::Pending,
                &evidence,
                Some(&operation),
            )
            .unwrap();
        assert_eq!(pending.verification_state, VerificationState::Pending);
        assert_eq!(pending.latest_verification_evidence, Some(evidence));
    }

    #[cfg(windows)]
    #[test]
    fn operation_event_commit_survives_a_real_process_abort() {
        const CHECKPOINT: &str = "snapshot_process_abort_boundary";
        if let Some(database) = std::env::var_os("WINBRANCH_TEST_EVENT_ABORT_DB") {
            let store = StateStore::open(std::path::Path::new(&database)).unwrap();
            let request = serde_json::json!({"test":"event-abort"});
            let operation = store
                .begin_operation(
                    crate::NewOperation {
                        project_id: "process-abort",
                        branch_id: Some("branch"),
                        operation: "branch.clone.snapshot",
                        request: &request,
                        previous_lifecycle: Some("READY"),
                        checkpoint: "accepted",
                        owner_pid: std::process::id(),
                        owner_process_started_at: None,
                        owner_user_sid: Some("S-1-5-21-process-abort-test"),
                        safe_state: "CHECK_STATUS_BEFORE_RETRY",
                        cancellable: true,
                    },
                    &["project/process-abort/branch/branch".to_owned()],
                )
                .unwrap();
            let _ = store.append_operation_event(
                &operation.operation_id,
                "SIDE_EFFECT_OBSERVED",
                CHECKPOINT,
                &serde_json::json!({"durable":true}),
                Some("working-fingerprint"),
                Some("process-abort-boundary"),
            );
            panic!("the debug fault hook did not abort the child process");
        }

        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("state.db");
        drop(StateStore::open(&database).unwrap());
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "snapshot::tests::operation_event_commit_survives_a_real_process_abort",
                "--nocapture",
            ])
            .env("WINBRANCH_TEST_EVENT_ABORT_DB", &database)
            .env("WINBRANCH_TEST_ABORT_AFTER_OPERATION_EVENT", CHECKPOINT)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());

        let store = StateStore::open(&database).unwrap();
        let operation = store
            .operations("process-abort", Some("branch"))
            .unwrap()
            .into_iter()
            .next()
            .expect("aborted child operation remains durable");
        assert_eq!(operation.status, crate::OperationStatus::Running);
        assert_eq!(operation.checkpoint, CHECKPOINT);
        let events = store.operation_events(&operation.operation_id).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].checkpoint, CHECKPOINT);
        assert_eq!(events[0].payload, serde_json::json!({"durable":true}));
        assert_eq!(
            store
                .operation_resource_locks(&operation.operation_id)
                .unwrap()
                .len(),
            1
        );
        store
            .interrupt_operation(
                &operation.operation_id,
                "test cleanup after verified process abort",
                "TEST_PROCESS_ABORT",
                &serde_json::json!([]),
            )
            .unwrap();
    }

    #[test]
    fn operation_journal_and_receipt_are_monotonic_idempotent_and_hashed() {
        let (store, _instance, operation) = fixture();
        let first = store
            .append_operation_event(
                &operation,
                "INTENT",
                "snapshot_intent",
                &serde_json::json!({"name":"PreTest"}),
                None,
                Some("intent"),
            )
            .unwrap();
        let repeated = store
            .append_operation_event(
                &operation,
                "INTENT",
                "snapshot_intent",
                &serde_json::json!({"name":"PreTest"}),
                None,
                Some("intent"),
            )
            .unwrap();
        assert_eq!(first.sequence, repeated.sequence);
        let second = store
            .append_operation_event(
                &operation,
                "SIDE_EFFECT_REQUESTED",
                "vbox_requested",
                &serde_json::json!({}),
                Some("fp"),
                Some("request"),
            )
            .unwrap();
        assert_eq!(second.sequence, first.sequence + 1);
        let request_hash = content_hash(&serde_json::json!({"name":"PreTest"})).unwrap();
        let receipt = store
            .create_operation_receipt(NewOperationReceipt {
                operation_id: &operation,
                outcome: "SUCCEEDED",
                subject_status: "AVAILABLE",
                request_hash: &request_hash,
                plan_hash: Some("plan"),
                before: &serde_json::json!({"count":0}),
                after: &serde_json::json!({"count":1}),
                changes: &serde_json::json!(["snapshot"]),
                warnings: &serde_json::json!([]),
                next_actions: &serde_json::json!([]),
            })
            .unwrap();
        assert_eq!(receipt.payload_sha256.len(), 64);
        let immutable = store
            .connection
            .execute(
                "UPDATE operation_receipts SET outcome='FAILED' WHERE operation_id=?1",
                [&operation],
            )
            .unwrap_err();
        assert!(immutable.to_string().contains("immutable"));
    }

    #[test]
    fn snapshot_backup_manifest_and_restore_drill_evidence_are_hash_bound() {
        let (store, instance, operation) = fixture();
        let snapshot_id = "11111111-1111-1111-1111-111111111111";
        store
            .insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: snapshot_id,
                branch_instance_id: &instance,
                vm_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                parent_snapshot_uuid: None,
                name: "BackupSource",
                vbox_name_at_create: "BackupSource",
                user_description: None,
                role: SnapshotRole::Baseline,
                state_bundle: &serde_json::json!({}),
                attachment_chains: &serde_json::json!([]),
                created_operation_id: &operation,
            })
            .unwrap();
        let manifest = serde_json::json!({
            "destination_root":"D:\\backups\\one",
            "payload_files":[{"relative_path":"disk.vdi","sha256":"aa"}],
        });
        let backup = store
            .create_snapshot_backup(
                &instance,
                snapshot_id,
                "working-fingerprint",
                "D:",
                &manifest,
                &operation,
            )
            .unwrap();
        assert_eq!(backup.manifest_sha256, content_hash(&manifest).unwrap());
        assert!(backup.verified_at.is_none());
        let drill = serde_json::json!({"returned_state":"POWERED_OFF"});
        let verified = store
            .verify_snapshot_backup(&backup.backup_id, &manifest, Some(&drill))
            .unwrap();
        assert!(verified.verified_at.is_some());
        assert_eq!(verified.restore_drill, Some(drill));
        let mismatch = store
            .verify_snapshot_backup(
                &backup.backup_id,
                &serde_json::json!({"destination_root":"E:\\changed"}),
                None,
            )
            .unwrap_err();
        assert!(mismatch.to_string().contains("manifest mismatch"));
        let receipt = store
            .create_operation_receipt(NewOperationReceipt {
                operation_id: &operation,
                outcome: "SUCCEEDED",
                subject_status: "BACKUP_DELETED",
                request_hash: "request",
                plan_hash: Some("plan"),
                before: &serde_json::to_value(&verified).unwrap(),
                after: &serde_json::json!({"deleted":true}),
                changes: &serde_json::json!(["backup payload removed"]),
                warnings: &serde_json::json!([]),
                next_actions: &serde_json::json!([]),
            })
            .unwrap();
        let deleted = store
            .mark_snapshot_backup_deleted(
                &backup.backup_id,
                &backup.manifest_sha256,
                &operation,
                &receipt.receipt_id,
            )
            .unwrap();
        assert!(deleted.deleted_at.is_some());
        assert_eq!(
            deleted.deleted_operation_id.as_deref(),
            Some(operation.as_str())
        );
        assert_eq!(
            deleted.delete_receipt_id.as_deref(),
            Some(receipt.receipt_id.as_str())
        );
        let verify_deleted = store
            .verify_snapshot_backup(&backup.backup_id, &manifest, None)
            .unwrap_err();
        assert!(verify_deleted.to_string().contains("has been deleted"));
        assert!(
            store
                .mark_snapshot_backup_deleted(
                    &backup.backup_id,
                    &backup.manifest_sha256,
                    &operation,
                    &receipt.receipt_id,
                )
                .unwrap_err()
                .to_string()
                .contains("changed before deletion commit")
        );
    }

    #[test]
    fn snapshot_test_run_preserves_source_target_and_terminal_result_manifest() {
        let (store, source_instance, operation) = fixture();
        let source_snapshot = "11111111-1111-1111-1111-111111111111";
        store
            .insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: source_snapshot,
                branch_instance_id: &source_instance,
                vm_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                parent_snapshot_uuid: None,
                name: "TestSource",
                vbox_name_at_create: "TestSource",
                user_description: None,
                role: SnapshotRole::Baseline,
                state_bundle: &serde_json::json!({"state":"READY"}),
                attachment_chains: &serde_json::json!([]),
                created_operation_id: &operation,
            })
            .unwrap();
        store
            .ensure_native_branch(NewNativeBranch {
                project_id: "lab",
                branch_id: "ephemeral",
                base_id: "base",
                clone_name: "ephemeral",
                recipe_hash: "recipe",
                kb_number: None,
            })
            .unwrap();
        let target_instance = store
            .ensure_active_branch_instance("lab", "ephemeral", None)
            .unwrap();
        let run = store
            .create_snapshot_test_run(
                &source_instance,
                source_snapshot,
                &target_instance.branch_instance_id,
                &operation,
            )
            .unwrap();
        assert_eq!(run.status, "CLONED_PENDING_RETURN_POINT");
        let return_snapshot = "22222222-2222-2222-2222-222222222222";
        let result = serde_json::json!({
            "path":"D:\\results\\run.json",
            "sha256":"abc",
            "passed":true,
        });
        store
            .update_snapshot_test_run(
                &run.test_run_id,
                "RETURN_POINT_READY",
                Some(return_snapshot),
                None,
                false,
            )
            .unwrap();
        let terminal = store
            .update_snapshot_test_run(&run.test_run_id, "SUCCEEDED", None, Some(&result), true)
            .unwrap();
        assert_eq!(terminal.source_branch_instance_id, source_instance);
        assert_eq!(
            terminal.ephemeral_branch_instance_id.as_deref(),
            Some(target_instance.branch_instance_id.as_str())
        );
        assert_eq!(
            terminal.return_snapshot_uuid.as_deref(),
            Some(return_snapshot)
        );
        assert_eq!(terminal.result_manifest, Some(result));
        assert!(terminal.finished_at.is_some());
    }

    #[test]
    fn branch_destroy_preserves_audit_rows_and_artifacts() {
        let (store, instance, operation) = fixture();
        let snapshot_id = "11111111-1111-1111-1111-111111111111";
        store
            .insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: snapshot_id,
                branch_instance_id: &instance,
                vm_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                parent_snapshot_uuid: None,
                name: "PreDestroy",
                vbox_name_at_create: "PreDestroy",
                user_description: None,
                role: SnapshotRole::Normal,
                state_bundle: &serde_json::json!({"state":"READY"}),
                attachment_chains: &serde_json::json!([]),
                created_operation_id: &operation,
            })
            .unwrap();
        let materialization = store
            .append_materialization(NewMaterialization {
                branch_instance_id: &instance,
                snapshot_uuid: Some(snapshot_id),
                source_snapshot_uuid: None,
                origin: MaterializationOrigin::Capture,
                verification_state: VerificationState::Verified,
                captured_lifecycle: Some("READY"),
                restored_by_operation_id: Some(&operation),
                working_fingerprint: "artifact-working",
            })
            .unwrap();
        store
            .record_artifact(crate::NewArtifact {
                project_id: "lab",
                branch_id: "branch",
                branch_instance_id: &instance,
                snapshot_uuid: Some(snapshot_id),
                materialization_id: &materialization.materialization_id,
                provenance_namespace: "materializations/test/operations/test",
                relative_path: "result.json",
                sha256: "aa",
                size_bytes: 1,
                source_branch_uuid: "vm",
                recipe_hash: "recipe",
            })
            .unwrap();
        store
            .verify_materialization(
                &instance,
                &materialization.materialization_id,
                VerificationState::Verified,
                &serde_json::json!({"verified":true}),
                Some(&operation),
            )
            .unwrap();
        let before_audit = store.branch_destroy_audit(&instance).unwrap();
        assert_eq!(before_audit.managed_snapshot_count, 1);
        assert_eq!(before_audit.snapshot_record_count, 1);
        assert_eq!(before_audit.materialization_count, 1);
        assert_eq!(before_audit.verification_count, 1);
        assert_eq!(before_audit.artifact_count, 1);

        store
            .destroy_native_branch_record("lab", "branch", &operation)
            .unwrap();

        assert!(store.native_branch("lab", "branch").unwrap().is_none());
        let instance_record = store.branch_instance(&instance).unwrap().unwrap();
        assert_eq!(instance_record.status, BranchInstanceStatus::Destroyed);
        assert_eq!(
            store
                .managed_snapshot(snapshot_id)
                .unwrap()
                .unwrap()
                .availability,
            SnapshotAvailability::Deleted
        );
        let after_audit = store.branch_destroy_audit(&instance).unwrap();
        assert_eq!(after_audit.managed_snapshot_count, 0);
        assert_eq!(after_audit.snapshot_record_count, 1);
        assert_eq!(after_audit.materialization_count, 1);
        assert_eq!(after_audit.verification_count, 1);
        assert_eq!(after_audit.artifact_count, 1);
        assert_eq!(store.foreign_key_violations().unwrap(), 0);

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
        let replacement = store
            .active_branch_instance("lab", "branch")
            .unwrap()
            .unwrap();
        assert_ne!(replacement.branch_instance_id, instance);
        assert_eq!(
            store
                .artifacts_in_namespace(&instance, "materializations/test/operations/test")
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn linked_clone_dependency_blocks_source_and_releases_with_target_destroy() {
        let (store, source_instance, operation) = fixture();
        let snapshot_id = "11111111-1111-1111-1111-111111111111";
        store
            .insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: snapshot_id,
                branch_instance_id: &source_instance,
                vm_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                parent_snapshot_uuid: None,
                name: "CloneSource",
                vbox_name_at_create: "CloneSource",
                user_description: None,
                role: SnapshotRole::Normal,
                state_bundle: &serde_json::json!({}),
                attachment_chains: &serde_json::json!([]),
                created_operation_id: &operation,
            })
            .unwrap();
        store
            .protect_snapshot(snapshot_id, "USER", Some("keep-after-target-destroy"))
            .unwrap();
        store
            .ensure_native_branch(NewNativeBranch {
                project_id: "lab",
                branch_id: "target",
                base_id: "base",
                clone_name: "target",
                recipe_hash: "recipe",
                kb_number: None,
            })
            .unwrap();
        let target_instance = store
            .active_branch_instance("lab", "target")
            .unwrap()
            .unwrap();
        let edge = store
            .record_branch_clone_edge(
                &source_instance,
                &target_instance.branch_instance_id,
                snapshot_id,
                "LINKED",
                &serde_json::json!(["source"]),
                &serde_json::json!(["target"]),
                "policy",
                &operation,
            )
            .unwrap();
        let repeated_edge = store
            .record_branch_clone_edge(
                &source_instance,
                &target_instance.branch_instance_id,
                snapshot_id,
                "LINKED",
                &serde_json::json!(["source"]),
                &serde_json::json!(["target"]),
                "policy",
                &operation,
            )
            .unwrap();
        assert_eq!(edge, repeated_edge);
        let materialization = store
            .append_materialization(NewMaterialization {
                branch_instance_id: &target_instance.branch_instance_id,
                snapshot_uuid: None,
                source_snapshot_uuid: Some(snapshot_id),
                origin: MaterializationOrigin::Clone,
                verification_state: VerificationState::Pending,
                captured_lifecycle: Some("READY"),
                restored_by_operation_id: Some(&operation),
                working_fingerprint: "clone-working",
            })
            .unwrap();
        let repeated_materialization = store
            .append_materialization(NewMaterialization {
                branch_instance_id: &target_instance.branch_instance_id,
                snapshot_uuid: None,
                source_snapshot_uuid: Some(snapshot_id),
                origin: MaterializationOrigin::Clone,
                verification_state: VerificationState::Pending,
                captured_lifecycle: Some("READY"),
                restored_by_operation_id: Some(&operation),
                working_fingerprint: "clone-working",
            })
            .unwrap();
        assert_eq!(materialization, repeated_materialization);
        assert!(
            store
                .append_materialization(NewMaterialization {
                    branch_instance_id: &target_instance.branch_instance_id,
                    snapshot_uuid: None,
                    source_snapshot_uuid: Some(snapshot_id),
                    origin: MaterializationOrigin::Clone,
                    verification_state: VerificationState::Pending,
                    captured_lifecycle: Some("READY"),
                    restored_by_operation_id: Some(&operation),
                    working_fingerprint: "conflicting-working",
                })
                .unwrap_err()
                .to_string()
                .contains("different evidence")
        );
        assert_eq!(
            store
                .branch_clone_edge_for_target(&target_instance.branch_instance_id)
                .unwrap(),
            Some(edge.clone())
        );
        assert_eq!(
            store
                .branch_destroy_audit(&source_instance)
                .unwrap()
                .active_source_clone_edges,
            vec![edge.clone_edge_id.clone()]
        );
        assert!(
            !store
                .snapshot_delete_blockers(snapshot_id)
                .unwrap()
                .is_empty()
        );

        store
            .destroy_native_branch_record("lab", "target", &operation)
            .unwrap();

        assert!(
            store
                .branch_destroy_audit(&source_instance)
                .unwrap()
                .active_source_clone_edges
                .is_empty()
        );
        let remaining_blockers = store.snapshot_delete_blockers(snapshot_id).unwrap();
        assert_eq!(
            remaining_blockers.protection_reasons,
            vec!["USER:keep-after-target-destroy"]
        );
        assert!(remaining_blockers.active_linked_clone_edges.is_empty());
        assert_eq!(
            store
                .branch_clone_edge_for_target(&target_instance.branch_instance_id)
                .unwrap()
                .unwrap()
                .dependency_state,
            "RELEASED"
        );
    }
}
