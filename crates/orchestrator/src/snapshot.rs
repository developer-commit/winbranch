use crate::{
    NativeOrchestrator, PayloadExecutionProfile, WindowsIdentityProfile, wait_for_powered_off,
};
use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};
use winbranch_domain::{NativeBranchState, content_hash, sha256_file};
use winbranch_hypervisor::{
    BranchCloneMode, BranchCloneResult, BranchSnapshotNode, CloneBranchSnapshotSpec,
    DeleteBranchSnapshotSpec, GuestAdditionsInfo, HypervisorBackend, MachineStateInfo,
    OwnedMachineDeleteSpec, ProgressReport, RestoreBranchSnapshotSpec, SnapshotDeleteResult,
    SnapshotRestoreResult, SnapshotTreeReport, StorageAttachment, TakeBranchSnapshotSpec,
};
use winbranch_state::{
    BranchCloneEdgeRecord, BranchInstanceRecord, BranchInstanceStatus, ManagedSnapshotRecord,
    MaterializationOrigin, MaterializationRecord, NewManagedSnapshot, NewMaterialization,
    NewNativeBranch, NewOperationReceipt, NewSnapshotObservation, OperationReceiptRecord,
    OperationStatus, ReconcileClassification, SnapshotAvailability, SnapshotBackupRecord,
    SnapshotDeleteBlockers, SnapshotObservationRecord, SnapshotRole, SnapshotTestRunRecord,
    VerificationState,
};

const SNAPSHOT_CONTRACT: &str = "winbranch-branch-snapshot-v1";
const SNAPSHOT_POLICY_VERSION: &str = "snapshot-v1-chain8-disk15";
const EXPECTED_GROWTH_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MINIMUM_FREE_AFTER_BYTES: u64 = 20 * 1024 * 1024 * 1024;
const MAX_SNAPSHOT_TREE_NODES: usize = 200;
const SNAPSHOT_BACKUP_DELETE_POLICY_VERSION: &str = "snapshot-backup-delete-v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotFingerprints {
    pub topology: String,
    pub metadata: String,
    pub working: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotDrift {
    pub snapshot_uuid: String,
    pub classification: ReconcileClassification,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotViewReport {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub vm_uuid: String,
    pub source: String,
    pub observed_at: Option<DateTime<Utc>>,
    pub classification: ReconcileClassification,
    pub stored_snapshots: Vec<ManagedSnapshotRecord>,
    pub current_materialization: Option<MaterializationRecord>,
    pub last_observation: Option<SnapshotObservationRecord>,
    pub live: Option<SnapshotTreeReport>,
    pub fingerprints: Option<SnapshotFingerprints>,
    pub drift: Vec<SnapshotDrift>,
    pub working_node: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotMutationReport {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub vm_uuid: String,
    pub snapshot: ManagedSnapshotRecord,
    pub materialization: MaterializationRecord,
    pub before_fingerprints: SnapshotFingerprints,
    pub after_fingerprints: SnapshotFingerprints,
    pub disk: DiskObservation,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotCheckoutPlan {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub vm_uuid: String,
    pub target_snapshot_uuid: String,
    pub current_snapshot_uuid: Option<String>,
    pub working_state_modified: bool,
    pub preserve_current_as: Option<String>,
    pub discard_working_state: bool,
    pub working_fingerprint: String,
    pub disk: DiskObservation,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotCheckoutReport {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub vm_uuid: String,
    pub target: ManagedSnapshotRecord,
    pub plan: SnapshotCheckoutPlan,
    pub preserved_snapshot: Option<ManagedSnapshotRecord>,
    pub restore: SnapshotRestoreResult,
    pub materialization: MaterializationRecord,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotVerifyReport {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub vm_uuid: String,
    pub materialization: MaterializationRecord,
    pub materialized_lifecycle: String,
    pub guest_identity: Option<WindowsIdentityProfile>,
    pub evidence: Value,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotReconcileReport {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub vm_uuid: String,
    pub observation: SnapshotObservationRecord,
    pub classification: ReconcileClassification,
    pub drift: Vec<SnapshotDrift>,
    pub materialization: Option<MaterializationRecord>,
    pub recovery: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotDeletePlan {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub vm_uuid: String,
    pub target: ManagedSnapshotRecord,
    pub blockers: SnapshotDeleteBlockers,
    pub working_fingerprint: String,
    pub disk: DiskObservation,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotDeleteReport {
    pub schema_version: u32,
    pub plan: SnapshotDeletePlan,
    pub delete: SnapshotDeleteResult,
    pub snapshot: ManagedSnapshotRecord,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotProtectionReport {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub snapshot: ManagedSnapshotRecord,
    pub blockers: SnapshotDeleteBlockers,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotProtectReport {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub snapshot: ManagedSnapshotRecord,
    pub blockers: SnapshotDeleteBlockers,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotUnprotectPlan {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub snapshot_uuid: String,
    pub user_protection_present: bool,
    pub blockers: SnapshotDeleteBlockers,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotUnprotectReport {
    pub schema_version: u32,
    pub plan: SnapshotUnprotectPlan,
    pub removed_reason: String,
    pub blockers: SnapshotDeleteBlockers,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchSnapshotCloneReport {
    pub schema_version: u32,
    pub project: String,
    pub source_branch_id: String,
    pub source_branch_instance_id: String,
    pub source_snapshot: ManagedSnapshotRecord,
    pub target_branch_id: String,
    pub target_branch_instance_id: String,
    pub mode: BranchCloneMode,
    pub source_disk: DiskObservation,
    pub target_disk: DiskObservation,
    pub clone: BranchCloneResult,
    pub clone_edge: BranchCloneEdgeRecord,
    pub materialization: MaterializationRecord,
    pub cursor_before: Option<String>,
    pub cursor_after: Option<String>,
    pub cursor_changed: bool,
    pub mandatory_verification: String,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskObservation {
    pub volume_path: String,
    pub capacity_bytes: u64,
    pub free_bytes: u64,
    pub required_free_after_bytes: u64,
    pub estimated_peak_bytes: u64,
    pub required_free_before_bytes: u64,
    pub policy_version: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotBackupCreateReport {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub snapshot_uuid: String,
    pub destination_root: String,
    pub destination_failure_domain: String,
    pub disk: DiskObservation,
    pub clone: BranchCloneResult,
    pub backup: SnapshotBackupRecord,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotBackupVerifyReport {
    pub schema_version: u32,
    pub project: String,
    pub backup: SnapshotBackupRecord,
    pub files_verified: Vec<Value>,
    pub restore_drill: Option<Value>,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotBackupUnbindPlan {
    pub schema_version: u32,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub backup_id: String,
    pub snapshot_uuid: String,
    pub backup_manifest_sha256: String,
    pub backup_verified: bool,
    pub backup_verified_at: Option<DateTime<Utc>>,
    pub restore_drilled: bool,
    pub restore_drill_sha256: Option<String>,
    pub backup_protection_present: bool,
    pub blockers: SnapshotDeleteBlockers,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotBackupUnbindReport {
    pub schema_version: u32,
    pub backup_id: String,
    pub snapshot_uuid: String,
    pub plan: SnapshotBackupUnbindPlan,
    pub removed_reason: String,
    pub blockers: SnapshotDeleteBlockers,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotBackupDeletePlan {
    pub schema_version: u32,
    pub policy_version: String,
    pub project: String,
    pub branch_id: String,
    pub branch_instance_id: String,
    pub backup_id: String,
    pub snapshot_uuid: String,
    pub backup_manifest_sha256: String,
    pub destination_user_root: PathBuf,
    pub destination_root: PathBuf,
    pub backup_machine_id: String,
    pub backup_machine_name: String,
    pub expected_ownership_value: String,
    pub machine_registered: bool,
    pub machine_state: Option<MachineStateInfo>,
    pub estimated_reclaimed_bytes: u64,
    pub backup_protection_present: bool,
    pub snapshot_blockers: SnapshotDeleteBlockers,
    pub blockers: Vec<String>,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotBackupDeleteReport {
    pub schema_version: u32,
    pub plan: SnapshotBackupDeletePlan,
    pub delete_progress: Option<ProgressReport>,
    pub backup: SnapshotBackupRecord,
    pub reclaimed_bytes: u64,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Serialize)]
pub struct SnapshotTestReport {
    pub schema_version: u32,
    pub project: String,
    pub source_branch_id: String,
    pub source_snapshot_uuid: String,
    pub ephemeral_branch_id: String,
    pub test_run: SnapshotTestRunRecord,
    pub result_path: String,
    pub result_sha256: String,
    pub revert_evidence: Value,
    pub destroy: crate::BranchDestroyReport,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotTestRecoveryReport {
    pub schema_version: u32,
    pub project: String,
    pub previous_status: String,
    pub test_run: SnapshotTestRunRecord,
    pub ephemeral_instance: BranchInstanceRecord,
    pub receipt: OperationReceiptRecord,
}

#[derive(Debug, Clone)]
enum SnapshotTestWorkload {
    PowerShell {
        profile: PathBuf,
    },
    Payload {
        source: PathBuf,
        name: String,
        entry: Option<String>,
        argv: Vec<String>,
        timeout_seconds: u64,
        execution_profile: PayloadExecutionProfile,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotMarker {
    contract: String,
    branch_instance_id: String,
    vm_uuid: String,
    recipe_hash: String,
    operation_id: String,
}

#[derive(Debug, Clone)]
struct RecoverableSnapshotCreate {
    source_operation_id: String,
    node: BranchSnapshotNode,
    state_bundle: Value,
    description: Option<String>,
}

struct SnapshotContext {
    branch_id: String,
    branch: winbranch_state::NativeBranchRecord,
    instance: BranchInstanceRecord,
    vm_uuid: String,
}

struct SnapshotCheckoutPreparation {
    context: SnapshotContext,
    target: ManagedSnapshotRecord,
    backend: Box<dyn HypervisorBackend>,
    before: SnapshotTreeReport,
    before_fingerprints: SnapshotFingerprints,
    plan: SnapshotCheckoutPlan,
}

impl NativeOrchestrator {
    pub fn snapshot_view(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        live: bool,
    ) -> Result<SnapshotViewReport> {
        let context = self.snapshot_context(project, requested_branch)?;
        let stored_snapshots = self
            .store()
            .managed_snapshots(&context.instance.branch_instance_id)?;
        ensure_snapshot_tree_limit(stored_snapshots.len(), "stored")?;
        let materialization = self
            .store()
            .current_materialization(&context.instance.branch_instance_id)?;
        let observation = self
            .store()
            .last_snapshot_observation(&context.instance.branch_instance_id)?;
        if !live {
            let current = materialization
                .as_ref()
                .and_then(|value| value.snapshot_uuid.clone())
                .or_else(|| {
                    observation
                        .as_ref()
                        .and_then(|value| value.current_snapshot_uuid.clone())
                });
            let stored_working_node = stored_working_node(observation.as_ref(), current.as_deref());
            return Ok(SnapshotViewReport {
                schema_version: 1,
                project: project.to_owned(),
                branch_id: context.branch_id,
                branch_instance_id: context.instance.branch_instance_id,
                vm_uuid: context.vm_uuid,
                source: "stored".to_owned(),
                observed_at: observation.as_ref().map(|value| value.observed_at),
                classification: observation
                    .as_ref()
                    .map_or(ReconcileClassification::Unknown, |value| {
                        value.classification
                    }),
                stored_snapshots,
                current_materialization: materialization,
                last_observation: observation,
                live: None,
                fingerprints: None,
                drift: Vec::new(),
                working_node: stored_working_node,
            });
        }

        let backend = self.connect_backend()?;
        let live_tree = stable_live_tree(backend.as_ref(), &context.vm_uuid)?;
        ensure_snapshot_tree_limit(live_tree.nodes.len(), "live")?;
        let fingerprints = snapshot_fingerprints(&live_tree)?;
        let (classification, drift) = compare_stored_live(
            &context.instance,
            &stored_snapshots,
            &live_tree,
            materialization.as_ref(),
            observation.as_ref(),
        );
        Ok(SnapshotViewReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: context.branch_id,
            branch_instance_id: context.instance.branch_instance_id,
            vm_uuid: context.vm_uuid,
            source: "live".to_owned(),
            observed_at: Some(Utc::now()),
            classification,
            stored_snapshots,
            current_materialization: materialization,
            last_observation: observation,
            working_node: working_node(&live_tree, &fingerprints),
            live: Some(live_tree),
            fingerprints: Some(fingerprints),
            drift,
        })
    }

    pub fn snapshot_create(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        name: &str,
        description: Option<&str>,
    ) -> Result<SnapshotMutationReport> {
        let operation_id = self.active_operation_id()?;
        let context = self.snapshot_context(project, requested_branch)?;
        self.ensure_snapshot_mutation_allowed(&context)?;
        validate_snapshot_name(name)?;
        validate_description(description)?;
        if self
            .store()
            .managed_snapshots(&context.instance.branch_instance_id)?
            .iter()
            .any(|snapshot| snapshot.name.eq_ignore_ascii_case(name))
        {
            bail!("SNAPSHOT_NAME_CONFLICT: snapshot name {name:?} is already reserved");
        }

        let backend = self.connect_backend()?;
        let before = stable_live_tree(backend.as_ref(), &context.vm_uuid)?;
        let before_fingerprints = snapshot_fingerprints(&before)?;
        self.ensure_live_mutation_safe(&context, &before, &before_fingerprints, true)?;
        let disk = observe_and_require_disk_headroom(&before.working_attachments)?;
        let parent_snapshot_uuid = before.current_snapshot_id.clone();
        let role = if self
            .store()
            .managed_snapshots(&context.instance.branch_instance_id)?
            .is_empty()
        {
            SnapshotRole::Baseline
        } else {
            SnapshotRole::Normal
        };
        let state_bundle = self.snapshot_state_bundle(&context)?;
        let marker = SnapshotMarker {
            contract: SNAPSHOT_CONTRACT.to_owned(),
            branch_instance_id: context.instance.branch_instance_id.clone(),
            vm_uuid: context.vm_uuid.clone(),
            recipe_hash: context.branch.recipe_hash.clone(),
            operation_id: operation_id.clone(),
        };
        let request = json!({
            "project": project,
            "branch": context.branch_id,
            "name": name,
            "description": description,
            "role": role,
        });
        let request_hash = content_hash(&request)?;
        self.store().append_operation_event(
            &operation_id,
            "INTENT",
            "snapshot_create_intent",
            &json!({
                "request_hash": request_hash,
                "state_bundle": state_bundle,
                "expected_parent": parent_snapshot_uuid,
                "before_fingerprints": before_fingerprints,
                "disk": disk,
            }),
            Some(&before_fingerprints.working),
            Some("snapshot-create-intent"),
        )?;
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_REQUESTED",
            "snapshot_create_vbox_requested",
            &json!({"machine_id": context.vm_uuid, "name": name}),
            Some(&before_fingerprints.working),
            Some("snapshot-create-requested"),
        )?;
        let result = backend.take_branch_snapshot(&TakeBranchSnapshotSpec {
            machine_id: context.vm_uuid.clone(),
            name: name.to_owned(),
            description_marker: serde_json::to_string(&marker)?,
        })?;
        let after_fingerprints = snapshot_fingerprints(&result.after)?;
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_OBSERVED",
            "snapshot_create_vbox_observed",
            &json!({
                "snapshot_uuid": result.snapshot_id,
                "progress": result.progress,
                "after_fingerprints": after_fingerprints,
            }),
            Some(&after_fingerprints.working),
            Some("snapshot-create-observed"),
        )?;
        let created_live = result
            .after
            .nodes
            .iter()
            .find(|node| node.snapshot_id == result.snapshot_id)
            .ok_or_else(|| anyhow!("created snapshot disappeared before DB commit"))?;
        let snapshot = self.store().insert_managed_snapshot(NewManagedSnapshot {
            snapshot_uuid: &result.snapshot_id,
            branch_instance_id: &context.instance.branch_instance_id,
            vm_uuid: &context.vm_uuid,
            parent_snapshot_uuid: parent_snapshot_uuid.as_deref(),
            name,
            vbox_name_at_create: &created_live.name,
            user_description: description,
            role,
            state_bundle: &state_bundle,
            attachment_chains: &serde_json::to_value(&created_live.attachments)?,
            created_operation_id: &operation_id,
        })?;
        if role != SnapshotRole::Normal {
            self.store().protect_snapshot(
                &snapshot.snapshot_uuid,
                "ROLE",
                Some(&role.to_string()),
            )?;
        }
        let materialization = self.store().append_materialization(NewMaterialization {
            branch_instance_id: &context.instance.branch_instance_id,
            snapshot_uuid: Some(&snapshot.snapshot_uuid),
            source_snapshot_uuid: None,
            origin: MaterializationOrigin::Capture,
            verification_state: VerificationState::Verified,
            captured_lifecycle: Some(&context.branch.state.to_string()),
            restored_by_operation_id: Some(&operation_id),
            working_fingerprint: &after_fingerprints.working,
        })?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "snapshot_create_db_committed",
            &json!({
                "snapshot": snapshot,
                "materialization": materialization,
            }),
            Some(&after_fingerprints.working),
            Some("snapshot-create-db-committed"),
        )?;
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "AVAILABLE",
            request_hash: &request_hash,
            plan_hash: Some(&before_fingerprints.working),
            before: &serde_json::to_value(&result.before)?,
            after: &serde_json::to_value(&result.after)?,
            changes: &json!({"created_snapshot_uuid": snapshot.snapshot_uuid}),
            warnings: &json!([]),
            next_actions: &json!([]),
        })?;
        Ok(SnapshotMutationReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: context.branch_id,
            branch_instance_id: context.instance.branch_instance_id,
            vm_uuid: context.vm_uuid,
            snapshot,
            materialization,
            before_fingerprints,
            after_fingerprints,
            disk,
            receipt,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn branch_clone_from_snapshot(
        &self,
        project: &str,
        source_branch: &str,
        source_snapshot_ref: Option<&str>,
        source_working: bool,
        checkpoint_name: Option<&str>,
        target_branch: &str,
        mode: BranchCloneMode,
        select_target: bool,
    ) -> Result<BranchSnapshotCloneReport> {
        let operation_id = self.active_operation_id()?;
        validate_snapshot_name(target_branch)?;
        if source_branch.eq_ignore_ascii_case(target_branch) {
            bail!("BRANCH_CLONE_TARGET_CONFLICT: source and target branch IDs must differ");
        }
        match (source_snapshot_ref, source_working, checkpoint_name) {
            (Some(_), false, None) | (None, true, Some(_)) => {}
            _ => bail!(
                "BRANCH_CLONE_SOURCE_REQUIRED: choose exactly one of --source-snapshot or --source-working --checkpoint"
            ),
        }
        if self
            .store()
            .native_branch(project, target_branch)?
            .is_some()
        {
            bail!(
                "BRANCH_CLONE_TARGET_CONFLICT: target branch {project}/{target_branch} already exists"
            );
        }
        let source = self.snapshot_context(project, Some(source_branch))?;
        self.ensure_snapshot_mutation_allowed(&source)?;
        let backend = self.connect_backend()?;
        let initial_live = stable_live_tree(backend.as_ref(), &source.vm_uuid)?;
        let initial_fingerprints = snapshot_fingerprints(&initial_live)?;
        self.ensure_live_mutation_safe(&source, &initial_live, &initial_fingerprints, true)?;

        let source_snapshot = if source_working {
            let name = checkpoint_name.expect("validated working checkpoint");
            validate_snapshot_name(name)?;
            if self
                .store()
                .managed_snapshots(&source.instance.branch_instance_id)?
                .iter()
                .any(|snapshot| snapshot.name.eq_ignore_ascii_case(name))
            {
                bail!("SNAPSHOT_NAME_CONFLICT: clone anchor name {name:?} is already reserved");
            }
            let marker = SnapshotMarker {
                contract: SNAPSHOT_CONTRACT.to_owned(),
                branch_instance_id: source.instance.branch_instance_id.clone(),
                vm_uuid: source.vm_uuid.clone(),
                recipe_hash: source.branch.recipe_hash.clone(),
                operation_id: operation_id.clone(),
            };
            let state_bundle = self.snapshot_state_bundle(&source)?;
            self.store().append_operation_event(
                &operation_id,
                "INTENT",
                "branch_clone_anchor_intent",
                &json!({
                    "name":name,
                    "source_working_fingerprint":initial_fingerprints.working,
                    "state_bundle":state_bundle,
                }),
                Some(&initial_fingerprints.working),
                Some("branch-clone-anchor-intent"),
            )?;
            self.store().append_operation_event(
                &operation_id,
                "SIDE_EFFECT_REQUESTED",
                "branch_clone_anchor_requested",
                &json!({"name":name,"source_vm_uuid":source.vm_uuid}),
                Some(&initial_fingerprints.working),
                Some("branch-clone-anchor-requested"),
            )?;
            let anchor = backend.take_branch_snapshot(&TakeBranchSnapshotSpec {
                machine_id: source.vm_uuid.clone(),
                name: name.to_owned(),
                description_marker: serde_json::to_string(&marker)?,
            })?;
            let created = anchor
                .after
                .nodes
                .iter()
                .find(|node| node.snapshot_id == anchor.snapshot_id)
                .ok_or_else(|| anyhow!("clone anchor disappeared before DB commit"))?;
            let anchor_fingerprints = snapshot_fingerprints(&anchor.after)?;
            self.store().append_operation_event(
                &operation_id,
                "SIDE_EFFECT_OBSERVED",
                "branch_clone_anchor_observed",
                &json!({
                    "snapshot_uuid":anchor.snapshot_id,
                    "node":created,
                    "after_fingerprints":anchor_fingerprints,
                }),
                Some(&anchor_fingerprints.working),
                Some("branch-clone-anchor-observed"),
            )?;
            let record = self.store().insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: &anchor.snapshot_id,
                branch_instance_id: &source.instance.branch_instance_id,
                vm_uuid: &source.vm_uuid,
                parent_snapshot_uuid: anchor.before.current_snapshot_id.as_deref(),
                name,
                vbox_name_at_create: &created.name,
                user_description: None,
                role: SnapshotRole::CloneAnchor,
                state_bundle: &state_bundle,
                attachment_chains: &serde_json::to_value(&created.attachments)?,
                created_operation_id: &operation_id,
            })?;
            self.store()
                .protect_snapshot(&record.snapshot_uuid, "ROLE", Some("CLONE_ANCHOR"))?;
            self.store().append_materialization(NewMaterialization {
                branch_instance_id: &source.instance.branch_instance_id,
                snapshot_uuid: Some(&record.snapshot_uuid),
                source_snapshot_uuid: None,
                origin: MaterializationOrigin::Capture,
                verification_state: VerificationState::Verified,
                captured_lifecycle: Some(&source.branch.state.to_string()),
                restored_by_operation_id: Some(&operation_id),
                working_fingerprint: &anchor_fingerprints.working,
            })?;
            self.store().append_operation_event(
                &operation_id,
                "DB_COMMITTED",
                "branch_clone_anchor_committed",
                &json!({"snapshot_uuid":record.snapshot_uuid}),
                Some(&anchor_fingerprints.working),
                Some("branch-clone-anchor-committed"),
            )?;
            record
        } else {
            self.store().resolve_snapshot_ref(
                &source.instance.branch_instance_id,
                source_snapshot_ref.expect("validated snapshot source"),
            )?
        };
        if source_snapshot.availability != SnapshotAvailability::Available {
            bail!("SNAPSHOT_UNAVAILABLE: clone source is not available");
        }

        let source_live = stable_live_tree(backend.as_ref(), &source.vm_uuid)?;
        let source_fingerprints = snapshot_fingerprints(&source_live)?;
        let live_source_node = source_live
            .nodes
            .iter()
            .find(|node| node.snapshot_id == source_snapshot.snapshot_uuid)
            .ok_or_else(|| anyhow!("SNAPSHOT_MISSING: clone source is absent from VirtualBox"))?;
        let source_disk = observe_and_require_disk_headroom(&live_source_node.attachments)?;
        let target_directory = self
            .workspace()
            .join("state")
            .join("vms")
            .join(project)
            .join("branches")
            .join(target_branch);
        let target_path_absent = !target_directory.exists();
        let target_vm_absent = !backend
            .list_machines()?
            .iter()
            .any(|machine| machine.name.eq_ignore_ascii_case(target_branch));
        if !target_path_absent || !target_vm_absent {
            bail!(
                "BRANCH_CLONE_TARGET_CONFLICT: target VM or path already exists; use operation recovery instead of repeating CloneTo"
            );
        }
        let target_parent = target_directory
            .parent()
            .ok_or_else(|| anyhow!("clone target directory has no parent"))?;
        fs::create_dir_all(target_parent)?;
        let target_disk = observe_path_and_require_disk_headroom(target_parent)?;
        let target_settings_file = target_directory.join(format!("{target_branch}.vbox"));
        let source_chain_depth = live_source_node
            .attachments
            .iter()
            .filter(|attachment| attachment.device_type == 3)
            .map(|attachment| attachment.medium_chain.len())
            .max()
            .unwrap_or(0);
        let max_chain_depth = 8_usize;
        if mode == BranchCloneMode::Linked && source_chain_depth >= max_chain_depth {
            bail!(
                "LINKED_CLONE_DEPTH_EXCEEDED: source depth {source_chain_depth} leaves no budget below maximum {max_chain_depth}"
            );
        }
        let target_ownership = format!(
            "winbranch/{project}/branch/{target_branch}/{}",
            source.branch.recipe_hash
        );
        let plan = json!({
            "source_branch_instance_id":source.instance.branch_instance_id,
            "source_snapshot_uuid":source_snapshot.snapshot_uuid,
            "source_working_fingerprint":source_fingerprints.working,
            "target_branch":target_branch,
            "target_settings_file":target_settings_file,
            "target_vm_absent":target_vm_absent,
            "target_path_absent":target_path_absent,
            "mode":mode,
            "source_disk":source_disk,
            "target_disk":target_disk,
            "source_chain_depth":source_chain_depth,
            "max_chain_depth":max_chain_depth,
            "remaining_chain_budget":max_chain_depth-source_chain_depth,
            "policy_version":SNAPSHOT_POLICY_VERSION,
        });
        let plan_hash = content_hash(&plan)?;
        self.store().append_operation_event(
            &operation_id,
            "INTENT",
            "branch_clone_plan",
            &json!({"plan":plan,"plan_hash":plan_hash}),
            Some(&source_fingerprints.working),
            Some("branch-clone-plan"),
        )?;

        self.store().ensure_native_branch(NewNativeBranch {
            project_id: project,
            branch_id: target_branch,
            base_id: &source.branch.base_id,
            clone_name: target_branch,
            recipe_hash: &source.branch.recipe_hash,
            kb_number: source.branch.kb_number.as_deref(),
        })?;
        self.store().update_native_branch_state(
            project,
            target_branch,
            NativeBranchState::Cloning,
            Some("snapshot_clone_plan_committed"),
            None,
            true,
        )?;
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_REQUESTED",
            "branch_clone_vbox_requested",
            &json!({"plan_hash":plan_hash,"target_settings_file":target_settings_file}),
            Some(&source_fingerprints.working),
            Some("branch-clone-vbox-requested"),
        )?;
        fs::create_dir(&target_directory).with_context(|| {
            format!(
                "failed to create immutable clone target {}",
                target_directory.display()
            )
        })?;
        let clone = backend.clone_branch_from_snapshot(&CloneBranchSnapshotSpec {
            source_machine_id: source.vm_uuid.clone(),
            snapshot_id: source_snapshot.snapshot_uuid.clone(),
            expected_source_ownership_key: "WinBranch/Ownership".to_owned(),
            expected_source_ownership_value: format!(
                "winbranch/{project}/branch/{source_branch}/{}",
                source.branch.recipe_hash
            ),
            target_name: target_branch.to_owned(),
            target_settings_file: virtualbox_path(&target_settings_file),
            target_group: "/WinBranch/Branches".to_owned(),
            target_ownership_key: "WinBranch/Ownership".to_owned(),
            target_ownership_value: target_ownership,
            mode,
            max_chain_depth,
        })?;
        let target_disk_chain = clone
            .target_attachments
            .iter()
            .find(|attachment| attachment.device_type == 3)
            .map(|attachment| &attachment.medium_chain)
            .filter(|chain| !chain.is_empty())
            .ok_or_else(|| anyhow!("UNSUPPORTED_STORAGE_LAYOUT: clone target disk is missing"))?;
        let target_root = &target_disk_chain.last().expect("verified target chain").id;
        let target_leaf = &target_disk_chain[0].id;
        let target_fingerprints = snapshot_fingerprints(&clone.target_after)?;
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_OBSERVED",
            "branch_clone_vbox_observed",
            &json!({
                "source_branch_instance_id":source.instance.branch_instance_id,
                "source_snapshot_uuid":source_snapshot.snapshot_uuid,
                "source_working_fingerprint":source_fingerprints.working,
                "target_branch":target_branch,
                "target_vm_uuid":clone.machine.id,
                "target_root_medium_uuid":target_root,
                "target_leaf_medium_uuid":target_leaf,
                "target_mac_address":clone.target_mac_address,
                "mode":mode,
                "source_attachments":clone.source_attachments,
                "target_attachments":clone.target_attachments,
                "target_after":clone.target_after,
                "target_fingerprints":target_fingerprints,
                "plan_hash":plan_hash,
            }),
            Some(&target_fingerprints.working),
            Some("branch-clone-vbox-observed"),
        )?;
        self.store().set_native_branch_resources(
            project,
            target_branch,
            &clone.machine.id,
            &source.vm_uuid,
            &source_snapshot.snapshot_uuid,
            target_root,
            target_leaf,
            &clone.target_mac_address,
        )?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "branch_clone_resources_bound",
            &json!({
                "target_branch":target_branch,
                "target_vm_uuid":clone.machine.id,
                "source_snapshot_uuid":source_snapshot.snapshot_uuid,
            }),
            Some(&target_fingerprints.working),
            Some("branch-clone-resources-bound"),
        )?;
        if let Some(identity) = source.branch.agent_identity.as_ref() {
            self.store()
                .set_native_branch_agent_identity(project, target_branch, identity)?;
        }
        if let Some(kb_state) = source.branch.kb_state.as_ref() {
            self.store()
                .set_native_branch_kb_state(project, target_branch, kb_state)?;
        }
        self.store()
            .set_native_branch_debug_state(project, target_branch, false, None)?;
        let target_instance = self
            .store()
            .active_branch_instance(project, target_branch)?
            .ok_or_else(|| anyhow!("target branch instance disappeared after clone"))?;
        let clone_edge = self.store().record_branch_clone_edge(
            &source.instance.branch_instance_id,
            &target_instance.branch_instance_id,
            &source_snapshot.snapshot_uuid,
            match mode {
                BranchCloneMode::Linked => "LINKED",
                BranchCloneMode::Full => "FULL",
            },
            &serde_json::to_value(&clone.source_attachments)?,
            &serde_json::to_value(&clone.target_attachments)?,
            SNAPSHOT_POLICY_VERSION,
            &operation_id,
        )?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "branch_clone_edge_committed",
            &json!({"clone_edge":clone_edge}),
            Some(&target_fingerprints.working),
            Some("branch-clone-edge-committed"),
        )?;
        let captured_lifecycle = source_snapshot
            .state_bundle
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("READY");
        let materialization = self.store().append_materialization(NewMaterialization {
            branch_instance_id: &target_instance.branch_instance_id,
            snapshot_uuid: None,
            source_snapshot_uuid: Some(&source_snapshot.snapshot_uuid),
            origin: MaterializationOrigin::Clone,
            verification_state: VerificationState::Pending,
            captured_lifecycle: Some(captured_lifecycle),
            restored_by_operation_id: Some(&operation_id),
            working_fingerprint: &target_fingerprints.working,
        })?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "branch_clone_pending_committed",
            &json!({
                "target_branch_instance_id":target_instance.branch_instance_id,
                "target_vm_uuid":clone.machine.id,
                "clone_edge":clone_edge,
                "materialization":materialization,
            }),
            Some(&target_fingerprints.working),
            Some("branch-clone-pending-committed"),
        )?;
        let request_hash = content_hash(&json!({
            "source_branch":source_branch,
            "source_snapshot_uuid":source_snapshot.snapshot_uuid,
            "target_branch":target_branch,
            "mode":mode,
        }))?;
        let cursor_before = self.store().cursor(project)?;
        if select_target {
            self.store().set_cursor(project, target_branch)?;
        }
        let cursor_after = self.store().cursor(project)?;
        let cursor_changed = cursor_before != cursor_after;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "branch_clone_cursor_selection",
            &json!({
                "select_target":select_target,
                "cursor_before":cursor_before,
                "cursor_after":cursor_after,
                "cursor_changed":cursor_changed,
            }),
            Some(&target_fingerprints.working),
            Some("branch-clone-cursor-selection"),
        )?;
        let mandatory_verification = format!(
            "winbranch snapshot verify --branch {target_branch} --start-and-return --project {project}"
        );
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "PENDING_VERIFICATION",
            request_hash: &request_hash,
            plan_hash: Some(&plan_hash),
            before: &serde_json::to_value(&clone.source_before)?,
            after: &serde_json::to_value(&clone.target_after)?,
            changes: &json!({
                "target_branch":target_branch,
                "target_vm_uuid":clone.machine.id,
                "clone_edge_id":clone_edge.clone_edge_id,
                "cursor_before":cursor_before,
                "cursor_after":cursor_after,
                "cursor_changed":cursor_changed,
            }),
            warnings: &json!([
                "target guest lifecycle is blocked until start-and-return verification"
            ]),
            next_actions: &json!([mandatory_verification]),
        })?;
        Ok(BranchSnapshotCloneReport {
            schema_version: 1,
            project: project.to_owned(),
            source_branch_id: source.branch_id,
            source_branch_instance_id: source.instance.branch_instance_id,
            source_snapshot,
            target_branch_id: target_branch.to_owned(),
            target_branch_instance_id: target_instance.branch_instance_id,
            mode,
            source_disk,
            target_disk,
            clone,
            clone_edge,
            materialization,
            cursor_before,
            cursor_after,
            cursor_changed,
            mandatory_verification,
            receipt,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn snapshot_checkout_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
        preserve_current_as: Option<&str>,
        discard_working_state: bool,
    ) -> Result<SnapshotCheckoutPlan> {
        Ok(self
            .prepare_snapshot_checkout(
                project,
                requested_branch,
                reference,
                preserve_current_as,
                discard_working_state,
            )?
            .plan)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn snapshot_checkout(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
        preserve_current_as: Option<&str>,
        discard_working_state: bool,
        confirm_plan: Option<&str>,
    ) -> Result<SnapshotCheckoutReport> {
        let operation_id = self.active_operation_id()?;
        let SnapshotCheckoutPreparation {
            context,
            target,
            backend,
            mut before,
            before_fingerprints,
            plan,
        } = self.prepare_snapshot_checkout(
            project,
            requested_branch,
            reference,
            preserve_current_as,
            discard_working_state,
        )?;
        let plan_hash = plan.plan_hash.clone();
        ensure_snapshot_checkout_confirmation(
            &plan_hash,
            before.current_state_modified,
            preserve_current_as,
            discard_working_state,
            confirm_plan,
        )?;

        self.store().append_operation_event(
            &operation_id,
            "INTENT",
            "snapshot_checkout_plan_verified",
            &serde_json::to_value(&plan)?,
            Some(&before_fingerprints.working),
            Some("snapshot-checkout-intent"),
        )?;

        let mut preserved_snapshot = None;
        if let Some(name) = preserve_current_as {
            let marker = SnapshotMarker {
                contract: SNAPSHOT_CONTRACT.to_owned(),
                branch_instance_id: context.instance.branch_instance_id.clone(),
                vm_uuid: context.vm_uuid.clone(),
                recipe_hash: context.branch.recipe_hash.clone(),
                operation_id: operation_id.clone(),
            };
            self.store().append_operation_event(
                &operation_id,
                "SIDE_EFFECT_REQUESTED",
                "snapshot_checkout_preserve_requested",
                &json!({"name":name,"parent":before.current_snapshot_id}),
                Some(&snapshot_fingerprints(&before)?.working),
                Some("snapshot-checkout-preserve-requested"),
            )?;
            let preserve = backend.take_branch_snapshot(&TakeBranchSnapshotSpec {
                machine_id: context.vm_uuid.clone(),
                name: name.to_owned(),
                description_marker: serde_json::to_string(&marker)?,
            })?;
            let live = preserve
                .after
                .nodes
                .iter()
                .find(|node| node.snapshot_id == preserve.snapshot_id)
                .ok_or_else(|| anyhow!("preserve snapshot disappeared"))?;
            let preserve_fingerprints = snapshot_fingerprints(&preserve.after)?;
            self.store().append_operation_event(
                &operation_id,
                "SIDE_EFFECT_OBSERVED",
                "snapshot_checkout_preserve_observed",
                &json!({
                    "snapshot_uuid":preserve.snapshot_id,
                    "name":name,
                    "node":live,
                    "after_fingerprints":preserve_fingerprints,
                }),
                Some(&preserve_fingerprints.working),
                Some("snapshot-checkout-preserve-observed"),
            )?;
            let stored = self.store().insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: &preserve.snapshot_id,
                branch_instance_id: &context.instance.branch_instance_id,
                vm_uuid: &context.vm_uuid,
                parent_snapshot_uuid: preserve.before.current_snapshot_id.as_deref(),
                name,
                vbox_name_at_create: &live.name,
                user_description: Some("checkout working-state preservation point"),
                role: SnapshotRole::Normal,
                state_bundle: &self.snapshot_state_bundle(&context)?,
                attachment_chains: &serde_json::to_value(&live.attachments)?,
                created_operation_id: &operation_id,
            })?;
            let preserve_materialization =
                self.store().append_materialization(NewMaterialization {
                    branch_instance_id: &context.instance.branch_instance_id,
                    snapshot_uuid: Some(&stored.snapshot_uuid),
                    source_snapshot_uuid: None,
                    origin: MaterializationOrigin::Capture,
                    verification_state: VerificationState::Verified,
                    captured_lifecycle: Some(&context.branch.state.to_string()),
                    restored_by_operation_id: Some(&operation_id),
                    working_fingerprint: &preserve_fingerprints.working,
                })?;
            self.store().append_operation_event(
                &operation_id,
                "DB_COMMITTED",
                "snapshot_checkout_preserve_committed",
                &json!({
                    "snapshot":stored,
                    "materialization":preserve_materialization,
                }),
                Some(&preserve_fingerprints.working),
                Some("snapshot-checkout-preserve-committed"),
            )?;
            before = preserve.after;
            preserved_snapshot = Some(stored);
        }

        self.isolate_snapshot_transport(project, &context, backend.as_ref())?;
        let restore_before_fingerprint = snapshot_fingerprints(&before)?;
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_REQUESTED",
            "snapshot_checkout_restore_requested",
            &json!({"target_snapshot_uuid":target.snapshot_uuid}),
            Some(&restore_before_fingerprint.working),
            Some("snapshot-checkout-restore-requested"),
        )?;
        let restore = backend.restore_branch_snapshot(&RestoreBranchSnapshotSpec {
            machine_id: context.vm_uuid.clone(),
            snapshot_id: target.snapshot_uuid.clone(),
        })?;
        // Restoring a snapshot can restore mutable VM settings as well as disk
        // state. Re-apply the cold transport boundary before publishing the
        // PENDING materialization so no stale UART/NAT endpoint becomes trusted.
        self.isolate_snapshot_transport(project, &context, backend.as_ref())?;
        let after_fingerprints = snapshot_fingerprints(&restore.after)?;
        let isolated_uart = backend.serial_port_state(&context.vm_uuid)?;
        let isolated_nat_redirects = backend.nat_redirects(&context.vm_uuid)?;
        if isolated_uart.enabled || !isolated_nat_redirects.is_empty() {
            bail!(
                "SNAPSHOT_TRANSPORT_NOT_ISOLATED: checkout restored an active UART or NAT redirect"
            );
        }
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_OBSERVED",
            "snapshot_checkout_restore_observed",
            &json!({
                "target_snapshot_uuid":target.snapshot_uuid,
                "progress":restore.progress,
                "after_fingerprints":after_fingerprints,
                "uart":isolated_uart,
                "nat_redirects":isolated_nat_redirects,
                "transport_db_state":"DISABLED_UNTRUSTED",
            }),
            Some(&after_fingerprints.working),
            Some("snapshot-checkout-restore-observed"),
        )?;
        let captured_lifecycle = target
            .state_bundle
            .get("state")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("snapshot state bundle has no captured lifecycle"))?;
        let materialization = self.store().append_materialization(NewMaterialization {
            branch_instance_id: &context.instance.branch_instance_id,
            snapshot_uuid: Some(&target.snapshot_uuid),
            source_snapshot_uuid: None,
            origin: MaterializationOrigin::Checkout,
            verification_state: VerificationState::Pending,
            captured_lifecycle: Some(captured_lifecycle),
            restored_by_operation_id: Some(&operation_id),
            working_fingerprint: &after_fingerprints.working,
        })?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "snapshot_checkout_pending_committed",
            &json!({"materialization":materialization}),
            Some(&after_fingerprints.working),
            Some("snapshot-checkout-db-committed"),
        )?;
        let request_hash = content_hash(&serde_json::to_value(&plan)?)?;
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "PENDING",
            request_hash: &request_hash,
            plan_hash: Some(&plan_hash),
            before: &serde_json::to_value(&restore.before)?,
            after: &serde_json::to_value(&restore.after)?,
            changes: &json!({
                "current_snapshot_uuid": target.snapshot_uuid,
                "materialization": "PENDING",
                "preserved_snapshot": preserved_snapshot.as_ref().map(|value| &value.snapshot_uuid),
            }),
            warnings: &json!([
                "guest lifecycle and transports remain untrusted until snapshot verify succeeds"
            ]),
            next_actions: &json!([format!(
                "winbranch snapshot verify --branch {} --project {project}",
                context.branch_id
            )]),
        })?;
        Ok(SnapshotCheckoutReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: context.branch_id,
            branch_instance_id: context.instance.branch_instance_id,
            vm_uuid: context.vm_uuid,
            target,
            plan,
            preserved_snapshot,
            restore,
            materialization,
            receipt,
        })
    }

    fn prepare_snapshot_checkout(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
        preserve_current_as: Option<&str>,
        discard_working_state: bool,
    ) -> Result<SnapshotCheckoutPreparation> {
        let context = self.snapshot_context(project, requested_branch)?;
        self.ensure_snapshot_checkout_allowed(&context)?;
        let target = self
            .store()
            .resolve_snapshot_ref(&context.instance.branch_instance_id, reference)?;
        if target.availability != SnapshotAvailability::Available {
            bail!(
                "SNAPSHOT_UNAVAILABLE: target {} is {}",
                target.snapshot_uuid,
                target.availability
            );
        }
        if let Some(name) = preserve_current_as {
            validate_snapshot_name(name)?;
            if self
                .store()
                .managed_snapshots(&context.instance.branch_instance_id)?
                .iter()
                .any(|snapshot| snapshot.name.eq_ignore_ascii_case(name))
            {
                bail!("SNAPSHOT_NAME_CONFLICT: preserve name {name:?} is already reserved");
            }
        }
        if preserve_current_as.is_some() && discard_working_state {
            bail!("checkout cannot preserve and discard working state at the same time");
        }
        let backend = self.connect_backend()?;
        let before = stable_live_tree(backend.as_ref(), &context.vm_uuid)?;
        let before_fingerprints = snapshot_fingerprints(&before)?;
        self.ensure_live_mutation_safe(&context, &before, &before_fingerprints, true)?;
        let disk = observe_and_require_disk_headroom(&before.working_attachments)?;
        let disk_binding = disk_plan_binding(&disk);
        let plan_hash = content_hash(&json!({
            "policy": SNAPSHOT_POLICY_VERSION,
            "branch_instance_id": context.instance.branch_instance_id,
            "target": target.snapshot_uuid,
            "working_fingerprint": before_fingerprints.working,
            "working_modified": before.current_state_modified,
            "preserve_current_as": preserve_current_as,
            "discard_working_state": discard_working_state,
            "disk": disk_binding,
        }))?;
        let plan = SnapshotCheckoutPlan {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: context.branch_id.clone(),
            branch_instance_id: context.instance.branch_instance_id.clone(),
            vm_uuid: context.vm_uuid.clone(),
            target_snapshot_uuid: target.snapshot_uuid.clone(),
            current_snapshot_uuid: before.current_snapshot_id.clone(),
            working_state_modified: before.current_state_modified,
            preserve_current_as: preserve_current_as.map(str::to_owned),
            discard_working_state,
            working_fingerprint: before_fingerprints.working.clone(),
            disk: disk.clone(),
            plan_hash: plan_hash.clone(),
        };
        Ok(SnapshotCheckoutPreparation {
            context,
            target,
            backend,
            before,
            before_fingerprints,
            plan,
        })
    }

    pub fn snapshot_verify(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        start_and_return: bool,
    ) -> Result<SnapshotVerifyReport> {
        let operation_id = self.active_operation_id()?;
        let context = self.snapshot_context(project, requested_branch)?;
        let materialization = self
            .store()
            .current_materialization(&context.instance.branch_instance_id)?
            .ok_or_else(|| anyhow!("branch has no materialization to verify"))?;
        if materialization.verification_state == VerificationState::Verified {
            bail!("materialization is already VERIFIED");
        }
        if materialization.verification_state == VerificationState::Drifted {
            bail!(
                "MATERIALIZATION_DRIFT_STICKY: checkout a managed snapshot to create a new PENDING materialization before verification"
            );
        }
        if materialization.origin == MaterializationOrigin::Clone && !start_and_return {
            bail!(
                "CLONE_GUEST_VERIFY_REQUIRED: cloned branches require `snapshot verify --start-and-return`"
            );
        }
        let backend = match self.connect_backend() {
            Ok(backend) => backend,
            Err(error) => {
                self.record_materialization_retry(
                    &context,
                    &materialization,
                    &operation_id,
                    "backend_connect",
                    &error,
                )?;
                return Err(error);
            }
        };
        let live = match stable_live_tree(backend.as_ref(), &context.vm_uuid) {
            Ok(live) => live,
            Err(error) => {
                self.record_materialization_retry(
                    &context,
                    &materialization,
                    &operation_id,
                    "cold_live_read",
                    &error,
                )?;
                return Err(error);
            }
        };
        let fingerprints = snapshot_fingerprints(&live)?;
        let retry_after_managed_guest_start = materialization.origin
            == MaterializationOrigin::Clone
            && self.clone_verify_retry_after_managed_guest_start(&context)?;
        let structural = match self.verify_materialization_structure(
            &context,
            &materialization,
            &live,
            retry_after_managed_guest_start,
        ) {
            Ok(structural) => structural,
            Err(error) => {
                self.record_materialization_drift(
                    &context,
                    &materialization,
                    &operation_id,
                    "cold_structure",
                    &json!({"error":format!("{error:#}"),"fingerprints":fingerprints}),
                )?;
                return Err(error);
            }
        };
        let (cold_serial, cold_redirects, stored_transport) = match (|| -> Result<_> {
            Ok((
                backend.serial_port_state(&context.vm_uuid)?,
                backend.nat_redirects(&context.vm_uuid)?,
                self.store()
                    .branch_agent_transport(project, &context.branch_id)?,
            ))
        })() {
            Ok(transport) => transport,
            Err(error) => {
                self.record_materialization_retry(
                    &context,
                    &materialization,
                    &operation_id,
                    "cold_transport_read",
                    &error,
                )?;
                return Err(error);
            }
        };
        if cold_serial.enabled
            || !cold_redirects.is_empty()
            || stored_transport.as_ref().is_some_and(|value| value.enabled)
        {
            let evidence = json!({
                "serial":cold_serial,
                "nat_redirects":cold_redirects,
                "stored_transport":stored_transport,
                "expected":"DISABLED_UNTRUSTED",
            });
            self.record_materialization_drift(
                &context,
                &materialization,
                &operation_id,
                "cold_transport",
                &evidence,
            )?;
            bail!(
                "MATERIALIZATION_DRIFT: UART, NAT redirect or stored agent transport is active before verification"
            );
        }
        self.store().append_operation_event(
            &operation_id,
            "INTENT",
            "snapshot_verify_target_confirmed",
            &json!({
                "materialization_id":materialization.materialization_id,
                "structural":structural,
                "fingerprints":fingerprints,
                "start_and_return":start_and_return,
            }),
            Some(&fingerprints.working),
            Some("snapshot-verify-intent"),
        )?;

        let mut guest_identity = None;
        let mut guest_evidence = json!({"mode":"cold-structural"});
        let mut guest_additions = None;
        let mut agent_health = None;
        let mut guest_runtime = None;
        if start_and_return {
            self.store().append_operation_event(
                &operation_id,
                "SIDE_EFFECT_REQUESTED",
                "snapshot_verify_guest_start_requested",
                &json!({"machine_id":context.vm_uuid}),
                Some(&fingerprints.working),
                Some("snapshot-verify-start-requested"),
            )?;
            let guest_result = (|| -> Result<_> {
                let start = self.start_branch_with_backend(
                    backend.as_ref(),
                    project,
                    Some(&context.branch_id),
                )?;
                let runtime = self.snapshot_guest_state_with_backend(
                    backend.as_ref(),
                    project,
                    &context.branch_id,
                )?;
                let serial = backend.serial_port_state(&context.vm_uuid)?;
                let redirects = backend.nat_redirects(&context.vm_uuid)?;
                backend.request_guest_shutdown(&context.vm_uuid)?;
                let powered_off = wait_for_powered_off(
                    backend.as_ref(),
                    &context.vm_uuid,
                    Duration::from_secs(300),
                )?;
                Ok((
                    start.guest_additions,
                    start.agent_health,
                    runtime,
                    serial,
                    redirects,
                    powered_off,
                ))
            })();
            let (additions, health, runtime, serial, redirects, powered_off) = match guest_result {
                Ok(result) => result,
                Err(error) => {
                    self.record_materialization_retry(
                        &context,
                        &materialization,
                        &operation_id,
                        "guest_start_and_return",
                        &error,
                    )?;
                    return Err(error);
                }
            };
            if powered_off.saved {
                let error = anyhow!("snapshot verify shutdown reached Saved state");
                self.record_materialization_drift(
                    &context,
                    &materialization,
                    &operation_id,
                    "returned_saved_state",
                    &json!({"returned_state":powered_off}),
                )?;
                return Err(error);
            }
            if serial.enabled || !redirects.is_empty() {
                let evidence = json!({
                    "serial":serial,
                    "nat_redirects":redirects,
                    "returned_state":powered_off,
                });
                self.record_materialization_drift(
                    &context,
                    &materialization,
                    &operation_id,
                    "running_transport",
                    &evidence,
                )?;
                bail!("MATERIALIZATION_DRIFT: verification boot exposed UART or NAT transport");
            }
            guest_identity = Some(runtime.windows.clone());
            guest_evidence = json!({
                "mode":"start-and-return",
                "guest_additions":additions,
                "agent_health":health,
                "identity":runtime.identity,
                "kb_verification":runtime.kb_verification,
                "guest_debug_enabled":runtime.guest_debug_enabled,
                "debug_status":runtime.debug_status,
                "agent_transport_status":runtime.agent_transport_status,
                "serial":serial,
                "nat_redirects":redirects,
                "returned_state":powered_off,
            });
            guest_additions = Some(additions);
            agent_health = Some(health);
            guest_runtime = Some(runtime);
        }
        let final_live_result = if start_and_return {
            stable_unlocked_live_tree(backend.as_ref(), &context.vm_uuid, Duration::from_secs(30))
        } else {
            stable_live_tree(backend.as_ref(), &context.vm_uuid)
        };
        let final_live = match final_live_result {
            Ok(live) => live,
            Err(error) => {
                self.record_materialization_retry(
                    &context,
                    &materialization,
                    &operation_id,
                    "returned_live_read",
                    &error,
                )?;
                return Err(error);
            }
        };
        let final_fingerprints = snapshot_fingerprints(&final_live)?;
        let structural = match self.verify_materialization_structure(
            &context,
            &materialization,
            &final_live,
            start_and_return,
        ) {
            Ok(structural) => structural,
            Err(error) => {
                self.record_materialization_drift(
                    &context,
                    &materialization,
                    &operation_id,
                    "returned_structure",
                    &json!({"error":format!("{error:#}"),"fingerprints":final_fingerprints}),
                )?;
                return Err(error);
            }
        };
        let captured_snapshot_uuid = materialization
            .snapshot_uuid
            .as_deref()
            .or(materialization.source_snapshot_uuid.as_deref());
        let captured_state_bundle = captured_snapshot_uuid
            .map(|uuid| self.store().managed_snapshot(uuid))
            .transpose()?
            .flatten()
            .map(|value| value.state_bundle);
        let identity_verification = match guest_identity.as_ref() {
            Some(actual) => match verify_captured_windows_identity(
                captured_state_bundle
                    .as_ref()
                    .and_then(|bundle| bundle.get("agent_identity")),
                actual,
            ) {
                Ok(evidence) => evidence,
                Err(error) => {
                    self.record_materialization_drift(
                        &context,
                        &materialization,
                        &operation_id,
                        "guest_identity",
                        &json!({"error":format!("{error:#}"),"actual":actual}),
                    )?;
                    return Err(error);
                }
            },
            None => json!({"mode":"not-requested"}),
        };
        let expected_state_verification = match (
            guest_runtime.as_ref(),
            guest_additions.as_ref(),
            agent_health.as_ref(),
        ) {
            (Some(runtime), Some(additions), Some(health)) => {
                match verify_captured_guest_expected_state(
                    captured_state_bundle.as_ref(),
                    additions,
                    health,
                    runtime.kb_verification.as_ref(),
                    runtime.guest_debug_enabled,
                    &runtime.agent_transport_status,
                ) {
                    Ok(evidence) => evidence,
                    Err(error) => {
                        self.record_materialization_drift(
                            &context,
                            &materialization,
                            &operation_id,
                            "guest_expected_state",
                            &json!({"error":format!("{error:#}"),"guest":guest_evidence}),
                        )?;
                        return Err(error);
                    }
                }
            }
            (None, None, None) => json!({"mode":"not-requested"}),
            _ => bail!("snapshot verify guest evidence was only partially captured"),
        };
        let evidence = json!({
            "structural":structural,
            "guest":guest_evidence,
            "identity_verification":identity_verification,
            "expected_state_verification":expected_state_verification,
            "fingerprints":final_fingerprints,
            "captured_state_bundle":captured_state_bundle,
            "transport_verification":{
                "cold_serial":cold_serial,
                "cold_nat_redirects":cold_redirects,
                "stored_transport":stored_transport,
                "isolated":true,
            },
        });
        let verified = self.store().verify_materialization(
            &context.instance.branch_instance_id,
            &materialization.materialization_id,
            VerificationState::Verified,
            &evidence,
            Some(&operation_id),
        )?;
        let materialized_lifecycle = self.store().materialize_verified_branch_lifecycle(
            &context.instance.branch_instance_id,
            &materialization.materialization_id,
        )?;
        self.store().append_operation_event(
            &operation_id,
            "VERIFIED",
            "snapshot_materialization_verified",
            &json!({
                "materialization":verified,
                "materialized_lifecycle":materialized_lifecycle,
                "evidence":evidence,
            }),
            Some(&final_fingerprints.working),
            Some("snapshot-verify-complete"),
        )?;
        let request_hash = content_hash(&json!({
            "branch_instance_id":context.instance.branch_instance_id,
            "materialization_id":materialization.materialization_id,
            "start_and_return":start_and_return,
        }))?;
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "VERIFIED",
            request_hash: &request_hash,
            plan_hash: Some(&materialization.working_fingerprint),
            before: &serde_json::to_value(&materialization)?,
            after: &serde_json::to_value(&verified)?,
            changes: &json!({"verification_state":"VERIFIED","branch_lifecycle":materialized_lifecycle}),
            warnings: &json!([]),
            next_actions: &json!([]),
        })?;
        Ok(SnapshotVerifyReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: context.branch_id,
            branch_instance_id: context.instance.branch_instance_id,
            vm_uuid: context.vm_uuid,
            materialization: verified,
            materialized_lifecycle,
            guest_identity,
            evidence,
            receipt,
        })
    }

    pub fn snapshot_reconcile(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<SnapshotReconcileReport> {
        let context = self.snapshot_context(project, requested_branch)?;
        let stored = self
            .store()
            .managed_snapshots(&context.instance.branch_instance_id)?;
        let current_materialization = self
            .store()
            .current_materialization(&context.instance.branch_instance_id)?;
        let previous = self
            .store()
            .last_snapshot_observation(&context.instance.branch_instance_id)?;
        let backend = match self.connect_backend() {
            Ok(backend) => backend,
            Err(error) => {
                return self.unknown_snapshot_reconcile(
                    project,
                    context,
                    current_materialization,
                    &error,
                );
            }
        };
        let live = match backend.branch_snapshot_tree(&context.vm_uuid) {
            Ok(live) => live,
            Err(error) => {
                return self.unknown_snapshot_reconcile(
                    project,
                    context,
                    current_materialization,
                    &error,
                );
            }
        };
        let fingerprints = snapshot_fingerprints(&live)?;
        let (mut classification, mut drift) = compare_stored_live(
            &context.instance,
            &stored,
            &live,
            current_materialization.as_ref(),
            previous.as_ref(),
        );
        let mut recovery = None;
        let mut recoverable = Vec::new();
        for node in &live.nodes {
            if !stored
                .iter()
                .any(|snapshot| snapshot.snapshot_uuid == node.snapshot_id)
                && let Some(candidate) = self.recoverable_snapshot_create(&context, node)?
            {
                recoverable.push(candidate);
            }
        }
        if let [candidate] = recoverable.as_slice()
            && live.current_snapshot_id.as_deref() == Some(candidate.node.snapshot_id.as_str())
            && !live.current_state_modified
            && live.machine_state.powered_off
            && !live.machine_state.saved
        {
            let role = if stored.is_empty() {
                SnapshotRole::Baseline
            } else {
                SnapshotRole::Normal
            };
            let (snapshot, recovered_materialization) = self.store().recover_snapshot_capture(
                NewManagedSnapshot {
                    snapshot_uuid: &candidate.node.snapshot_id,
                    branch_instance_id: &context.instance.branch_instance_id,
                    vm_uuid: &context.vm_uuid,
                    parent_snapshot_uuid: candidate.node.parent_snapshot_id.as_deref(),
                    name: &candidate.node.name,
                    vbox_name_at_create: &candidate.node.name,
                    user_description: candidate.description.as_deref(),
                    role,
                    state_bundle: &candidate.state_bundle,
                    attachment_chains: &serde_json::to_value(&candidate.node.attachments)?,
                    created_operation_id: &candidate.source_operation_id,
                },
                &fingerprints.working,
            )?;
            classification = ReconcileClassification::Recoverable;
            for entry in &mut drift {
                if entry.snapshot_uuid == candidate.node.snapshot_id {
                    entry.classification = ReconcileClassification::Recoverable;
                    entry.detail = format!(
                        "matching interrupted snapshot.create {} was bound without repeating the VirtualBox side effect",
                        candidate.source_operation_id
                    );
                }
            }
            recovery = Some(json!({
                "kind":"SNAPSHOT_CREATE_BIND",
                "source_operation_id":candidate.source_operation_id,
                "snapshot":snapshot,
                "materialization":recovered_materialization,
                "side_effect_repeated":false,
            }));
        }
        for snapshot in &stored {
            if snapshot.availability == SnapshotAvailability::Deleted {
                continue;
            }
            let exists = live
                .nodes
                .iter()
                .any(|node| node.snapshot_id == snapshot.snapshot_uuid);
            let desired = if exists {
                SnapshotAvailability::Available
            } else {
                SnapshotAvailability::Missing
            };
            if snapshot.availability != desired {
                self.store()
                    .set_snapshot_availability(&snapshot.snapshot_uuid, desired, None)?;
            }
        }
        let mut materialization = recovery
            .as_ref()
            .and_then(|value| value.get("materialization"))
            .map(|value| serde_json::from_value(value.clone()))
            .transpose()?
            .or(current_materialization);
        let journaled_fingerprint_matches = materialization.as_ref().is_some_and(|value| {
            effective_materialization_working_fingerprint(value) == fingerprints.working
        });
        if classification == ReconcileClassification::DriftedExternal
            && !journaled_fingerprint_matches
        {
            classification = ReconcileClassification::DriftedExternal;
            materialization = Some(self.store().append_materialization(NewMaterialization {
                branch_instance_id: &context.instance.branch_instance_id,
                snapshot_uuid: live.current_snapshot_id.as_deref().and_then(|uuid| {
                    stored
                        .iter()
                        .any(|snapshot| snapshot.snapshot_uuid == uuid)
                        .then_some(uuid)
                }),
                source_snapshot_uuid: None,
                origin: MaterializationOrigin::ExternalReconcile,
                verification_state: VerificationState::Drifted,
                captured_lifecycle: None,
                restored_by_operation_id: None,
                working_fingerprint: &fingerprints.working,
            })?);
        }
        let live_value = serde_json::to_value(&live)?;
        let attachments = serde_json::to_value(&live.working_attachments)?;
        let observation = self
            .store()
            .append_snapshot_observation(NewSnapshotObservation {
                branch_instance_id: &context.instance.branch_instance_id,
                topology_fingerprint: Some(&fingerprints.topology),
                metadata_fingerprint: Some(&fingerprints.metadata),
                working_fingerprint: Some(&fingerprints.working),
                current_snapshot_uuid: live.current_snapshot_id.as_deref(),
                current_state_modified: Some(live.current_state_modified),
                power_state: Some(machine_power_state(&live)),
                session_state: Some(&live.session_state_code.to_string()),
                attachment_chains: Some(&attachments),
                live_tree: Some(&live_value),
                backend_version: Some("virtualbox"),
                classification,
                error: None,
            })?;
        Ok(SnapshotReconcileReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: context.branch_id,
            branch_instance_id: context.instance.branch_instance_id,
            vm_uuid: context.vm_uuid,
            observation,
            classification,
            drift,
            materialization,
            recovery,
        })
    }

    fn unknown_snapshot_reconcile(
        &self,
        project: &str,
        context: SnapshotContext,
        current_materialization: Option<MaterializationRecord>,
        error: &anyhow::Error,
    ) -> Result<SnapshotReconcileReport> {
        let observation = self
            .store()
            .append_snapshot_observation(NewSnapshotObservation {
                branch_instance_id: &context.instance.branch_instance_id,
                topology_fingerprint: None,
                metadata_fingerprint: None,
                working_fingerprint: None,
                current_snapshot_uuid: None,
                current_state_modified: None,
                power_state: None,
                session_state: None,
                attachment_chains: None,
                live_tree: None,
                backend_version: Some("virtualbox"),
                classification: ReconcileClassification::Unknown,
                error: Some(&json!({"message":format!("{error:#}")})),
            })?;
        Ok(SnapshotReconcileReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: context.branch_id,
            branch_instance_id: context.instance.branch_instance_id,
            vm_uuid: context.vm_uuid,
            observation,
            classification: ReconcileClassification::Unknown,
            drift: Vec::new(),
            materialization: current_materialization,
            recovery: None,
        })
    }

    pub fn snapshot_delete_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
    ) -> Result<SnapshotDeletePlan> {
        let context = self.snapshot_context(project, requested_branch)?;
        self.ensure_snapshot_mutation_allowed(&context)?;
        let target = self
            .store()
            .resolve_snapshot_ref(&context.instance.branch_instance_id, reference)?;
        if target.availability != SnapshotAvailability::Available {
            bail!(
                "SNAPSHOT_UNAVAILABLE: delete target is {}",
                target.availability
            );
        }
        let backend = self.connect_backend()?;
        let live = stable_live_tree(backend.as_ref(), &context.vm_uuid)?;
        let fingerprints = snapshot_fingerprints(&live)?;
        self.ensure_live_mutation_safe(&context, &live, &fingerprints, false)?;
        let node = live
            .nodes
            .iter()
            .find(|node| node.snapshot_id == target.snapshot_uuid)
            .ok_or_else(|| anyhow!("MISSING_MANAGED: target is absent from VirtualBox"))?;
        if live.current_snapshot_id.as_deref() == Some(&target.snapshot_uuid) {
            bail!(
                "SNAPSHOT_DELETE_CURRENT: snapshot {} is the current snapshot",
                target.snapshot_uuid
            );
        }
        if !node.child_snapshot_ids.is_empty() {
            bail!(
                "SNAPSHOT_DELETE_HAS_CHILDREN: snapshot {} has child snapshots {:?}",
                target.snapshot_uuid,
                node.child_snapshot_ids
            );
        }
        if snapshot_is_current_ancestor(&live, &target.snapshot_uuid) {
            bail!(
                "SNAPSHOT_DELETE_CURRENT_ANCESTOR: snapshot {} is in the current lineage",
                target.snapshot_uuid
            );
        }
        let blockers = self
            .store()
            .snapshot_delete_blockers(&target.snapshot_uuid)?;
        let disk = observe_and_require_disk_headroom(&live.working_attachments)?;
        let disk_binding = disk_plan_binding(&disk);
        let plan_hash = content_hash(&json!({
            "policy":SNAPSHOT_POLICY_VERSION,
            "branch_instance_id":context.instance.branch_instance_id,
            "target":target.snapshot_uuid,
            "working_fingerprint":fingerprints.working,
            "blockers":blockers,
            "disk":disk_binding,
        }))?;
        Ok(SnapshotDeletePlan {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: context.branch_id,
            branch_instance_id: context.instance.branch_instance_id,
            vm_uuid: context.vm_uuid,
            target,
            blockers,
            working_fingerprint: fingerprints.working,
            disk,
            plan_hash,
        })
    }

    pub fn snapshot_delete(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
        confirm_plan: &str,
    ) -> Result<SnapshotDeleteReport> {
        let operation_id = self.active_operation_id()?;
        let plan = self.snapshot_delete_plan(project, requested_branch, reference)?;
        if !plan.blockers.protection_reasons.is_empty() {
            bail!(
                "SNAPSHOT_DELETE_PROTECTED: snapshot {} is protected by {:?}",
                plan.target.snapshot_uuid,
                plan.blockers.protection_reasons
            );
        }
        if !plan.blockers.active_linked_clone_edges.is_empty() {
            bail!(
                "SNAPSHOT_DELETE_CLONE_DEPENDENCY: snapshot {} is referenced by active linked-clone edges {:?}",
                plan.target.snapshot_uuid,
                plan.blockers.active_linked_clone_edges
            );
        }
        if confirm_plan != plan.plan_hash {
            bail!("PLAN_STALE: expected --confirm-plan {}", plan.plan_hash);
        }
        let current_materialization = self
            .store()
            .current_materialization(&plan.branch_instance_id)?;
        let backend = self.connect_backend()?;
        let current = stable_live_tree(backend.as_ref(), &plan.vm_uuid)?;
        let current_fingerprints = snapshot_fingerprints(&current)?;
        if current_fingerprints.working != plan.working_fingerprint {
            bail!("PLAN_STALE: live working fingerprint changed before delete");
        }
        let request_hash = content_hash(&serde_json::to_value(&plan)?)?;
        self.store().append_operation_event(
            &operation_id,
            "INTENT",
            "snapshot_delete_plan_verified",
            &serde_json::to_value(&plan)?,
            Some(&plan.working_fingerprint),
            Some("snapshot-delete-intent"),
        )?;
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_REQUESTED",
            "snapshot_delete_vbox_requested",
            &json!({"snapshot_uuid":plan.target.snapshot_uuid}),
            Some(&plan.working_fingerprint),
            Some("snapshot-delete-requested"),
        )?;
        let delete = backend.delete_branch_snapshot(&DeleteBranchSnapshotSpec {
            machine_id: plan.vm_uuid.clone(),
            snapshot_id: plan.target.snapshot_uuid.clone(),
            expected_current_leaf_description: None,
        })?;
        let after_fingerprints = snapshot_fingerprints(&delete.after)?;
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_OBSERVED",
            "snapshot_delete_vbox_observed",
            &json!({"delete":delete,"after_fingerprints":after_fingerprints}),
            Some(&after_fingerprints.working),
            Some("snapshot-delete-observed"),
        )?;
        let refreshed_materialization = current_materialization
            .as_ref()
            .map(|materialization| -> Result<MaterializationRecord> {
                if materialization.verification_state != VerificationState::Verified {
                    bail!(
                        "MATERIALIZATION_HEAD_CHANGED: delete completed but the captured head is no longer VERIFIED"
                    );
                }
                let previous = materialization.latest_verification_evidence.as_ref();
                Ok(self.store().verify_materialization(
                    &plan.branch_instance_id,
                    &materialization.materialization_id,
                    VerificationState::Verified,
                    &json!({
                        "kind":"MANAGED_NON_CURRENT_LEAF_DELETE",
                        "deleted_snapshot_uuid":plan.target.snapshot_uuid,
                        "fingerprints":after_fingerprints,
                        "previous_fingerprints":previous.and_then(|value| value.get("fingerprints")),
                        "guest":previous.and_then(|value| value.get("guest")),
                        "identity_verification":previous.and_then(|value| value.get("identity_verification")),
                        "expected_state_verification":previous.and_then(|value| value.get("expected_state_verification")),
                        "transport_verification":previous.and_then(|value| value.get("transport_verification")),
                        "head_id_unchanged":true,
                    }),
                    Some(&operation_id),
                )?)
            })
            .transpose()?;
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "DELETED",
            request_hash: &request_hash,
            plan_hash: Some(&plan.plan_hash),
            before: &serde_json::to_value(&delete.before)?,
            after: &serde_json::to_value(&delete.after)?,
            changes: &json!({
                "deleted_snapshot_uuid":plan.target.snapshot_uuid,
                "current_materialization_id":refreshed_materialization
                    .as_ref()
                    .map(|value| &value.materialization_id),
                "current_materialization_state":refreshed_materialization
                    .as_ref()
                    .map(|value| value.verification_state),
                "after_working_fingerprint":after_fingerprints.working,
            }),
            warnings: &json!(["host artifacts were preserved"]),
            next_actions: &json!([]),
        })?;
        self.store().set_snapshot_availability(
            &plan.target.snapshot_uuid,
            SnapshotAvailability::Deleted,
            Some(&receipt.receipt_id),
        )?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "snapshot_delete_tombstoned",
            &json!({"snapshot_uuid":plan.target.snapshot_uuid,"receipt_id":receipt.receipt_id}),
            Some(&after_fingerprints.working),
            Some("snapshot-delete-db-committed"),
        )?;
        let snapshot = self
            .store()
            .managed_snapshot(&plan.target.snapshot_uuid)?
            .ok_or_else(|| anyhow!("snapshot tombstone disappeared"))?;
        Ok(SnapshotDeleteReport {
            schema_version: 1,
            plan,
            delete,
            snapshot,
            receipt,
        })
    }

    pub fn snapshot_protections(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
    ) -> Result<SnapshotProtectionReport> {
        let context = self.snapshot_context(project, requested_branch)?;
        let snapshot = self
            .store()
            .resolve_snapshot_ref(&context.instance.branch_instance_id, reference)?;
        let blockers = self
            .store()
            .snapshot_delete_blockers(&snapshot.snapshot_uuid)?;
        Ok(SnapshotProtectionReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: context.branch_id,
            branch_instance_id: context.instance.branch_instance_id,
            snapshot,
            blockers,
        })
    }

    pub fn snapshot_protect(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
        backup_id: Option<&str>,
    ) -> Result<SnapshotProtectReport> {
        let operation_id = self.active_operation_id()?;
        let context = self.snapshot_context(project, requested_branch)?;
        let snapshot = self
            .store()
            .resolve_snapshot_ref(&context.instance.branch_instance_id, reference)?;
        if snapshot.availability != SnapshotAvailability::Available {
            bail!("SNAPSHOT_UNAVAILABLE: protection target is not available");
        }
        if let Some(backup_id) = backup_id {
            let backup = self
                .store()
                .snapshot_backup(backup_id)?
                .ok_or_else(|| anyhow!("snapshot backup {backup_id:?} does not exist"))?;
            if backup.snapshot_uuid != snapshot.snapshot_uuid
                || backup.verified_at.is_none()
                || backup.restore_drill.is_none()
            {
                bail!(
                    "BACKUP_NOT_RESTORABLE: backup must belong to this snapshot and have hash verification plus restore-drill evidence"
                );
            }
        }
        let before = self
            .store()
            .snapshot_delete_blockers(&snapshot.snapshot_uuid)?;
        let request = json!({
            "project":project,
            "branch_id":context.branch_id,
            "branch_instance_id":context.instance.branch_instance_id,
            "snapshot_uuid":snapshot.snapshot_uuid,
            "backup_id":backup_id,
        });
        let request_hash = content_hash(&request)?;
        self.store().append_operation_event(
            &operation_id,
            "INTENT",
            "snapshot_protect_intent",
            &request,
            None,
            Some("snapshot-protect-intent"),
        )?;
        self.store()
            .protect_snapshot_for_user(&snapshot.snapshot_uuid, backup_id)?;
        let blockers = self
            .store()
            .snapshot_delete_blockers(&snapshot.snapshot_uuid)?;
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "PROTECTED",
            request_hash: &request_hash,
            plan_hash: None,
            before: &serde_json::to_value(&before)?,
            after: &serde_json::to_value(&blockers)?,
            changes: &json!({
                "user_protection":true,
                "backup_required":backup_id,
            }),
            warnings: &json!([
                "snapshot unprotect removes only USER; an exact BACKUP_REQUIRED binding requires snapshot backup unbind"
            ]),
            next_actions: &json!([format!(
                "winbranch snapshot protections {} --branch {} --project {project}",
                snapshot.snapshot_uuid, context.branch_id
            )]),
        })?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "snapshot_protect_committed",
            &json!({"snapshot_uuid":snapshot.snapshot_uuid,"blockers":blockers}),
            None,
            Some("snapshot-protect-committed"),
        )?;
        Ok(SnapshotProtectReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: context.branch_id,
            branch_instance_id: context.instance.branch_instance_id,
            snapshot,
            blockers,
            receipt,
        })
    }

    pub fn snapshot_unprotect_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
    ) -> Result<SnapshotUnprotectPlan> {
        let context = self.snapshot_context(project, requested_branch)?;
        let snapshot = self
            .store()
            .resolve_snapshot_ref(&context.instance.branch_instance_id, reference)?;
        if snapshot.availability != SnapshotAvailability::Available {
            bail!("SNAPSHOT_UNAVAILABLE: unprotect target is not available");
        }
        let blockers = self
            .store()
            .snapshot_delete_blockers(&snapshot.snapshot_uuid)?;
        let user_protection_present = blockers
            .protection_reasons
            .iter()
            .any(|reason| reason == "USER");
        let plan_hash = content_hash(&json!({
            "policy":"snapshot-unprotect-user-v1",
            "branch_instance_id":context.instance.branch_instance_id,
            "snapshot_uuid":snapshot.snapshot_uuid,
            "user_protection_present":user_protection_present,
            "blockers":blockers,
        }))?;
        Ok(SnapshotUnprotectPlan {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: context.branch_id,
            branch_instance_id: context.instance.branch_instance_id,
            snapshot_uuid: snapshot.snapshot_uuid,
            user_protection_present,
            blockers,
            plan_hash,
        })
    }

    pub fn snapshot_unprotect(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
        confirm_plan: &str,
    ) -> Result<SnapshotUnprotectReport> {
        let operation_id = self.active_operation_id()?;
        let plan = self.snapshot_unprotect_plan(project, requested_branch, reference)?;
        if confirm_plan != plan.plan_hash {
            bail!("PLAN_STALE: expected --confirm-plan {}", plan.plan_hash);
        }
        if !plan.user_protection_present {
            bail!("SNAPSHOT_USER_PROTECTION_ABSENT: no removable USER protection exists");
        }
        self.store().append_operation_event(
            &operation_id,
            "INTENT",
            "snapshot_unprotect_plan_verified",
            &serde_json::to_value(&plan)?,
            None,
            Some("snapshot-unprotect-plan-verified"),
        )?;
        if !self
            .store()
            .remove_user_snapshot_protection(&plan.snapshot_uuid, &plan.blockers)?
        {
            bail!("PLAN_STALE: USER protection changed before removal");
        }
        let blockers = self.store().snapshot_delete_blockers(&plan.snapshot_uuid)?;
        let request_hash = content_hash(&json!({
            "project":project,
            "branch_id":plan.branch_id,
            "snapshot_uuid":plan.snapshot_uuid,
            "confirm_plan":confirm_plan,
        }))?;
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "USER_PROTECTION_REMOVED",
            request_hash: &request_hash,
            plan_hash: Some(&plan.plan_hash),
            before: &serde_json::to_value(&plan.blockers)?,
            after: &serde_json::to_value(&blockers)?,
            changes: &json!({"removed_reason":"USER"}),
            warnings: &json!([
                "ROLE, CLONE_DEPENDENCY and BACKUP_REQUIRED protections were not changed"
            ]),
            next_actions: &json!([format!(
                "winbranch snapshot protections {} --branch {} --project {project}",
                plan.snapshot_uuid, plan.branch_id
            )]),
        })?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "snapshot_unprotect_committed",
            &json!({
                "snapshot_uuid":plan.snapshot_uuid,
                "removed_reason":"USER",
                "blockers":blockers,
            }),
            None,
            Some("snapshot-unprotect-committed"),
        )?;
        Ok(SnapshotUnprotectReport {
            schema_version: 1,
            plan,
            removed_reason: "USER".to_owned(),
            blockers,
            receipt,
        })
    }

    pub fn snapshot_backup_create(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
        destination: &Path,
    ) -> Result<SnapshotBackupCreateReport> {
        let operation_id = self.active_operation_id()?;
        let context = self.snapshot_context(project, requested_branch)?;
        self.ensure_snapshot_mutation_allowed(&context)?;
        let snapshot = self
            .store()
            .resolve_snapshot_ref(&context.instance.branch_instance_id, reference)?;
        if snapshot.availability != SnapshotAvailability::Available {
            bail!("SNAPSHOT_UNAVAILABLE: backup source is not available");
        }
        if !destination.is_absolute() {
            bail!("backup destination must be an absolute external path");
        }
        fs::create_dir_all(destination).with_context(|| {
            format!(
                "failed to create backup destination {}",
                destination.display()
            )
        })?;
        let destination = fs::canonicalize(destination).with_context(|| {
            format!(
                "failed to canonicalize backup destination {}",
                destination.display()
            )
        })?;
        let backend = self.connect_backend()?;
        let before = stable_live_tree(backend.as_ref(), &context.vm_uuid)?;
        let before_fingerprints = snapshot_fingerprints(&before)?;
        self.ensure_live_mutation_safe(&context, &before, &before_fingerprints, true)?;
        let source_node = before
            .nodes
            .iter()
            .find(|node| node.snapshot_id == snapshot.snapshot_uuid)
            .ok_or_else(|| anyhow!("SNAPSHOT_MISSING: backup source is absent from VirtualBox"))?;
        let source_disk = observe_and_require_disk_headroom(&source_node.attachments)?;
        let source_volume_failure_domain =
            volume_failure_domain(Path::new(&source_disk.volume_path))?;
        let destination_volume_failure_domain = volume_failure_domain(&destination)?;
        let physical_volume_separation =
            !source_volume_failure_domain.eq_ignore_ascii_case(&destination_volume_failure_domain);
        let destination_failure_domain = user_path_failure_domain(&destination)?;
        let disk = observe_path_and_require_disk_headroom(&destination)?;
        let suffix = operation_id
            .strip_prefix("op-")
            .unwrap_or(&operation_id)
            .chars()
            .take(12)
            .collect::<String>();
        let target_name = format!("winbranch-backup-{suffix}");
        let destination_root = destination.join("winbranch-backups").join(&operation_id);
        if destination_root.exists() {
            bail!(
                "BACKUP_TARGET_EXISTS: destination {} already exists",
                destination_root.display()
            );
        }
        fs::create_dir_all(&destination_root)?;
        let settings_file = destination_root.join(format!("{target_name}.vbox"));
        let plan = json!({
            "source_branch_instance_id":context.instance.branch_instance_id,
            "source_snapshot_uuid":snapshot.snapshot_uuid,
            "source_fingerprint":before_fingerprints.working,
            "failure_domain_contract":"user-selected-path-v1",
            "source_volume_failure_domain":source_volume_failure_domain,
            "destination_user_root":destination,
            "destination_root":destination_root,
            "destination_failure_domain":destination_failure_domain,
            "destination_volume_failure_domain":destination_volume_failure_domain,
            "physical_volume_separation":physical_volume_separation,
            "disk":disk,
            "mode":"full",
            "policy_version":SNAPSHOT_POLICY_VERSION,
        });
        let plan_hash = content_hash(&plan)?;
        self.store().append_operation_event(
            &operation_id,
            "INTENT",
            "snapshot_backup_destination_verified",
            &json!({"plan":plan,"plan_hash":plan_hash}),
            Some(&before_fingerprints.working),
            Some("snapshot-backup-plan"),
        )?;
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_REQUESTED",
            "snapshot_backup_full_clone_requested",
            &json!({"target_settings_file":settings_file,"plan_hash":plan_hash}),
            Some(&before_fingerprints.working),
            Some("snapshot-backup-clone-requested"),
        )?;
        let clone = backend.clone_branch_from_snapshot(&CloneBranchSnapshotSpec {
            source_machine_id: context.vm_uuid.clone(),
            snapshot_id: snapshot.snapshot_uuid.clone(),
            expected_source_ownership_key: "WinBranch/Ownership".to_owned(),
            expected_source_ownership_value: format!(
                "winbranch/{project}/branch/{}/{}",
                context.branch_id, context.branch.recipe_hash
            ),
            target_name,
            target_settings_file: virtualbox_path(&settings_file),
            target_group: "/WinBranch/Backups".to_owned(),
            target_ownership_key: "WinBranch/Ownership".to_owned(),
            target_ownership_value: format!("winbranch-backup/{project}/{operation_id}"),
            mode: BranchCloneMode::Full,
            max_chain_depth: 8,
        })?;
        let cloned_fingerprints = snapshot_fingerprints(&clone.target_after)?;
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_OBSERVED",
            "snapshot_backup_full_clone_observed",
            &json!({
                "backup_machine_id":clone.machine.id,
                "backup_machine_name":clone.machine.name,
                "target_settings_file":settings_file,
                "target_attachments":clone.target_attachments,
                "target_fingerprints":cloned_fingerprints,
                "plan_hash":plan_hash,
            }),
            Some(&cloned_fingerprints.working),
            Some("snapshot-backup-clone-observed"),
        )?;
        let after = stable_live_tree(backend.as_ref(), &context.vm_uuid)?;
        let after_fingerprints = snapshot_fingerprints(&after)?;
        if before_fingerprints.working != after_fingerprints.working {
            bail!("BACKUP_SOURCE_CHANGED: source working fingerprint changed during export");
        }
        let backup_live = stable_unlocked_live_tree(
            backend.as_ref(),
            &clone.machine.id,
            Duration::from_secs(30),
        )?;
        if snapshot_fingerprints(&backup_live)?.working != cloned_fingerprints.working {
            bail!("BACKUP_TARGET_CHANGED: backup clone changed before manifest freeze");
        }
        let payload_directory = destination_root.join("manifest");
        fs::create_dir_all(&payload_directory)?;
        let config_copy = payload_directory.join("backup-config.vbox");
        copy_file_with_retry(&settings_file, &config_copy, Duration::from_secs(30))?;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&config_copy)?
            .sync_all()?;
        let mut payload_files = vec![backup_file_evidence(&destination_root, &config_copy)?];
        for attachment in &clone.target_attachments {
            if attachment.device_type != 3 {
                continue;
            }
            for medium in &attachment.medium_chain {
                let path = Path::new(&medium.location);
                if !path.starts_with(&destination_root) {
                    bail!(
                        "BACKUP_MEDIA_ESCAPE: cloned medium {} is outside destination root {}",
                        path.display(),
                        destination_root.display()
                    );
                }
                payload_files.push(backup_file_evidence(&destination_root, path)?);
            }
        }
        payload_files.sort_by(|left, right| {
            left["relative_path"]
                .as_str()
                .cmp(&right["relative_path"].as_str())
        });
        payload_files.dedup_by(|left, right| left["relative_path"] == right["relative_path"]);
        let manifest = json!({
            "schema_version":1,
            "project":project,
            "source_branch_id":context.branch_id,
            "source_branch_instance_id":context.instance.branch_instance_id,
            "source_vm_uuid":context.vm_uuid,
            "source_snapshot_uuid":snapshot.snapshot_uuid,
            "source_fingerprint":before_fingerprints.working,
            "failure_domain_contract":"user-selected-path-v1",
            "source_volume_failure_domain":source_volume_failure_domain,
            "destination_user_root":destination,
            "destination_root":destination_root,
            "destination_failure_domain":destination_failure_domain,
            "destination_volume_failure_domain":destination_volume_failure_domain,
            "physical_volume_separation":physical_volume_separation,
            "backup_machine_id":clone.machine.id,
            "backup_machine_name":clone.machine.name,
            "backup_settings_file":settings_file,
            "payload_files":payload_files,
            "clone":clone,
        });
        let backup = self.store().create_snapshot_backup(
            &context.instance.branch_instance_id,
            &snapshot.snapshot_uuid,
            &before_fingerprints.working,
            &destination_failure_domain,
            &manifest,
            &operation_id,
        )?;
        let mut warning_messages =
            vec!["run `snapshot backup verify` before relying on this backup"];
        if !physical_volume_separation {
            warning_messages.push(
                "the user-selected backup root is on the same physical volume as the source; path isolation is recorded, but device-level failure isolation is not claimed",
            );
        }
        let warnings = json!(warning_messages);
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "BACKUP_CREATED_UNVERIFIED",
            request_hash: &content_hash(&json!({
                "project":project,
                "branch":context.branch_id,
                "snapshot_uuid":snapshot.snapshot_uuid,
                "destination":destination,
            }))?,
            plan_hash: Some(&plan_hash),
            before: &serde_json::to_value(&before)?,
            after: &serde_json::to_value(&backup)?,
            changes: &json!({"backup_id":backup.backup_id,"backup_machine_id":clone.machine.id}),
            warnings: &warnings,
            next_actions: &json!([format!(
                "winbranch snapshot backup verify {} --restore-drill --project {project}",
                backup.backup_id
            )]),
        })?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "snapshot_backup_manifest_committed",
            &json!({"backup_id":backup.backup_id,"manifest_sha256":backup.manifest_sha256}),
            Some(&after_fingerprints.working),
            Some("snapshot-backup-committed"),
        )?;
        Ok(SnapshotBackupCreateReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: context.branch_id,
            branch_instance_id: context.instance.branch_instance_id,
            snapshot_uuid: snapshot.snapshot_uuid,
            destination_root: destination_root.display().to_string(),
            destination_failure_domain,
            disk,
            clone,
            backup,
            receipt,
        })
    }

    pub fn snapshot_test(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
        profile: &Path,
        results_root: &Path,
    ) -> Result<SnapshotTestReport> {
        self.snapshot_test_workload(
            project,
            requested_branch,
            reference,
            SnapshotTestWorkload::PowerShell {
                profile: profile.to_path_buf(),
            },
            results_root,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn snapshot_payload_test(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
        source: &Path,
        name: &str,
        entry: Option<&str>,
        argv: &[String],
        timeout_seconds: u64,
        execution_profile: PayloadExecutionProfile,
        results_root: &Path,
    ) -> Result<SnapshotTestReport> {
        self.snapshot_test_workload(
            project,
            requested_branch,
            reference,
            SnapshotTestWorkload::Payload {
                source: source.to_path_buf(),
                name: name.to_owned(),
                entry: entry.map(str::to_owned),
                argv: argv.to_vec(),
                timeout_seconds,
                execution_profile,
            },
            results_root,
        )
    }

    fn snapshot_test_workload(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        reference: &str,
        workload: SnapshotTestWorkload,
        results_root: &Path,
    ) -> Result<SnapshotTestReport> {
        let operation_id = self.active_operation_id()?;
        let source = self.snapshot_context(project, requested_branch)?;
        self.ensure_snapshot_mutation_allowed(&source)?;
        let source_snapshot = self
            .store()
            .resolve_snapshot_ref(&source.instance.branch_instance_id, reference)?;
        if source_snapshot.availability != SnapshotAvailability::Available {
            bail!("SNAPSHOT_UNAVAILABLE: test source is not available");
        }
        if !results_root.is_absolute() {
            bail!("snapshot test --results must be an absolute external path");
        }
        let (workload, workload_spec) = match workload {
            SnapshotTestWorkload::PowerShell { profile } => {
                let profile = fs::canonicalize(&profile).with_context(|| {
                    format!("failed to resolve test profile {}", profile.display())
                })?;
                if !profile.is_file() {
                    bail!("snapshot test profile {} is not a file", profile.display());
                }
                let profile_sha256 = sha256_file(&profile)?;
                (
                    SnapshotTestWorkload::PowerShell {
                        profile: profile.clone(),
                    },
                    json!({
                        "kind":"restricted_powershell",
                        "profile":profile,
                        "profile_sha256":profile_sha256,
                    }),
                )
            }
            SnapshotTestWorkload::Payload {
                source,
                name,
                entry,
                argv,
                timeout_seconds,
                execution_profile,
            } => {
                let workload_spec = self.snapshot_payload_workload_spec(
                    &source,
                    &name,
                    entry.as_deref(),
                    &argv,
                    timeout_seconds,
                    execution_profile,
                )?;
                let source = workload_spec
                    .get("source")
                    .and_then(Value::as_str)
                    .map(PathBuf::from)
                    .ok_or_else(|| anyhow!("payload workload specification omitted source"))?;
                (
                    SnapshotTestWorkload::Payload {
                        source,
                        name,
                        entry,
                        argv,
                        timeout_seconds,
                        execution_profile,
                    },
                    workload_spec,
                )
            }
        };
        let workload_hash = content_hash(&workload_spec)?;
        fs::create_dir_all(results_root)?;
        let results_root = fs::canonicalize(results_root)?;
        let backend = self.connect_backend()?;
        let source_before = stable_live_tree(backend.as_ref(), &source.vm_uuid)?;
        let source_fingerprints = snapshot_fingerprints(&source_before)?;
        self.ensure_live_mutation_safe(&source, &source_before, &source_fingerprints, true)?;
        let source_node = source_before
            .nodes
            .iter()
            .find(|node| node.snapshot_id == source_snapshot.snapshot_uuid)
            .ok_or_else(|| anyhow!("SNAPSHOT_MISSING: test source is absent from VirtualBox"))?;
        let source_disk = observe_and_require_disk_headroom(&source_node.attachments)?;
        let suffix = operation_id
            .strip_prefix("op-")
            .unwrap_or(&operation_id)
            .chars()
            .take(12)
            .collect::<String>();
        let target_branch = format!("snapshot-test-{suffix}");
        let target_directory = self
            .workspace()
            .join("state")
            .join("vms")
            .join(project)
            .join("branches")
            .join(&target_branch);
        if target_directory.exists()
            || self
                .store()
                .native_branch(project, &target_branch)?
                .is_some()
        {
            bail!("SNAPSHOT_TEST_TARGET_EXISTS: {target_branch}");
        }
        fs::create_dir_all(&target_directory)?;
        let target_disk = observe_path_and_require_disk_headroom(&target_directory)?;
        let settings_file = target_directory.join(format!("{target_branch}.vbox"));
        let plan = json!({
            "source_branch_instance_id":source.instance.branch_instance_id,
            "source_snapshot_uuid":source_snapshot.snapshot_uuid,
            "source_fingerprint":source_fingerprints.working,
            "target_branch":target_branch,
            "workload":workload_spec,
            "workload_hash":workload_hash,
            "results_root":results_root,
            "source_disk":source_disk,
            "target_disk":target_disk,
            "policy_version":SNAPSHOT_POLICY_VERSION,
        });
        let plan_hash = content_hash(&plan)?;
        self.store().append_operation_event(
            &operation_id,
            "INTENT",
            "snapshot_test_plan",
            &json!({"plan":plan,"plan_hash":plan_hash}),
            Some(&source_fingerprints.working),
            Some("snapshot-test-plan"),
        )?;
        self.store().ensure_native_branch(NewNativeBranch {
            project_id: project,
            branch_id: &target_branch,
            base_id: &source.branch.base_id,
            clone_name: &target_branch,
            recipe_hash: &source.branch.recipe_hash,
            kb_number: source.branch.kb_number.as_deref(),
        })?;
        self.store().update_native_branch_state(
            project,
            &target_branch,
            NativeBranchState::Cloning,
            Some("snapshot_test_clone_planned"),
            None,
            true,
        )?;
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_REQUESTED",
            "snapshot_test_clone_requested",
            &json!({"target_settings_file":settings_file}),
            Some(&source_fingerprints.working),
            Some("snapshot-test-clone-requested"),
        )?;
        let clone = backend.clone_branch_from_snapshot(&CloneBranchSnapshotSpec {
            source_machine_id: source.vm_uuid.clone(),
            snapshot_id: source_snapshot.snapshot_uuid.clone(),
            expected_source_ownership_key: "WinBranch/Ownership".to_owned(),
            expected_source_ownership_value: format!(
                "winbranch/{project}/branch/{}/{}",
                source.branch_id, source.branch.recipe_hash
            ),
            target_name: target_branch.clone(),
            target_settings_file: virtualbox_path(&settings_file),
            target_group: "/WinBranch/Tests".to_owned(),
            target_ownership_key: "WinBranch/Ownership".to_owned(),
            target_ownership_value: format!(
                "winbranch/{project}/branch/{target_branch}/{}",
                source.branch.recipe_hash
            ),
            mode: BranchCloneMode::Linked,
            max_chain_depth: 8,
        })?;
        let source_after_clone = snapshot_fingerprints(&clone.source_after)?;
        if source_after_clone.working != source_fingerprints.working {
            bail!("SNAPSHOT_TEST_SOURCE_CHANGED: ephemeral clone changed source state");
        }
        let target_chain = clone
            .target_attachments
            .iter()
            .find(|attachment| attachment.device_type == 3)
            .map(|attachment| &attachment.medium_chain)
            .filter(|chain| !chain.is_empty())
            .ok_or_else(|| anyhow!("snapshot test clone target disk is missing"))?;
        let target_root = &target_chain.last().expect("verified target chain").id;
        let target_leaf = &target_chain[0].id;
        self.store().set_native_branch_resources(
            project,
            &target_branch,
            &clone.machine.id,
            &source.vm_uuid,
            &source_snapshot.snapshot_uuid,
            target_root,
            target_leaf,
            &clone.target_mac_address,
        )?;
        if let Some(identity) = source.branch.agent_identity.as_ref() {
            self.store()
                .set_native_branch_agent_identity(project, &target_branch, identity)?;
        }
        if let Some(kb_state) = source.branch.kb_state.as_ref() {
            self.store()
                .set_native_branch_kb_state(project, &target_branch, kb_state)?;
        }
        self.store()
            .set_native_branch_debug_state(project, &target_branch, false, None)?;
        let target_instance = self
            .store()
            .active_branch_instance(project, &target_branch)?
            .ok_or_else(|| anyhow!("snapshot test target instance is missing"))?;
        let clone_edge = self.store().record_branch_clone_edge(
            &source.instance.branch_instance_id,
            &target_instance.branch_instance_id,
            &source_snapshot.snapshot_uuid,
            "LINKED",
            &serde_json::to_value(&clone.source_attachments)?,
            &serde_json::to_value(&clone.target_attachments)?,
            SNAPSHOT_POLICY_VERSION,
            &operation_id,
        )?;
        let clone_fingerprints = snapshot_fingerprints(&clone.target_after)?;
        self.store().append_materialization(NewMaterialization {
            branch_instance_id: &target_instance.branch_instance_id,
            snapshot_uuid: None,
            source_snapshot_uuid: Some(&source_snapshot.snapshot_uuid),
            origin: MaterializationOrigin::Clone,
            verification_state: VerificationState::Pending,
            captured_lifecycle: source_snapshot
                .state_bundle
                .get("state")
                .and_then(Value::as_str),
            restored_by_operation_id: Some(&operation_id),
            working_fingerprint: &clone_fingerprints.working,
        })?;
        let mut test_run = self.store().create_snapshot_test_run(
            &source.instance.branch_instance_id,
            &source_snapshot.snapshot_uuid,
            &target_instance.branch_instance_id,
            &operation_id,
        )?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "snapshot_test_ephemeral_clone_committed",
            &json!({"test_run":test_run,"clone_edge":clone_edge}),
            Some(&clone_fingerprints.working),
            Some("snapshot-test-clone-committed"),
        )?;
        let clean_verify = self.verify_snapshot_test_target(
            backend.as_ref(),
            project,
            &target_branch,
            &operation_id,
        )?;
        let target = self.snapshot_context(project, Some(&target_branch))?;
        let before_return =
            stable_unlocked_live_tree(backend.as_ref(), &target.vm_uuid, Duration::from_secs(30))?;
        let before_return_fingerprints = snapshot_fingerprints(&before_return)?;
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_REQUESTED",
            "snapshot_test_return_point_requested",
            &json!({
                "machine_id":target.vm_uuid,
                "fingerprints":before_return_fingerprints,
            }),
            Some(&before_return_fingerprints.working),
            Some("snapshot-test-return-point-requested"),
        )?;
        let return_marker = SnapshotMarker {
            contract: SNAPSHOT_CONTRACT.to_owned(),
            branch_instance_id: target.instance.branch_instance_id.clone(),
            vm_uuid: target.vm_uuid.clone(),
            recipe_hash: target.branch.recipe_hash.clone(),
            operation_id: operation_id.clone(),
        };
        let return_point = backend.take_branch_snapshot(&TakeBranchSnapshotSpec {
            machine_id: target.vm_uuid.clone(),
            name: "test-return-point".to_owned(),
            description_marker: serde_json::to_string(&return_marker)?,
        })?;
        let live_return = return_point
            .after
            .nodes
            .iter()
            .find(|node| node.snapshot_id == return_point.snapshot_id)
            .ok_or_else(|| anyhow!("snapshot test return point disappeared"))?;
        let return_record = self.store().insert_managed_snapshot(NewManagedSnapshot {
            snapshot_uuid: &return_point.snapshot_id,
            branch_instance_id: &target.instance.branch_instance_id,
            vm_uuid: &target.vm_uuid,
            parent_snapshot_uuid: return_point.before.current_snapshot_id.as_deref(),
            name: "test-return-point",
            vbox_name_at_create: &live_return.name,
            user_description: Some("automated snapshot test return point"),
            role: SnapshotRole::TestReturnPoint,
            state_bundle: &self.snapshot_state_bundle(&target)?,
            attachment_chains: &serde_json::to_value(&live_return.attachments)?,
            created_operation_id: &operation_id,
        })?;
        self.store().protect_snapshot(
            &return_record.snapshot_uuid,
            "ROLE",
            Some("TEST_RETURN_POINT"),
        )?;
        let return_fingerprints = snapshot_fingerprints(&return_point.after)?;
        self.store().append_materialization(NewMaterialization {
            branch_instance_id: &target.instance.branch_instance_id,
            snapshot_uuid: Some(&return_record.snapshot_uuid),
            source_snapshot_uuid: None,
            origin: MaterializationOrigin::Capture,
            verification_state: VerificationState::Verified,
            captured_lifecycle: Some(&target.branch.state.to_string()),
            restored_by_operation_id: Some(&operation_id),
            working_fingerprint: &return_fingerprints.working,
        })?;
        test_run = self.store().update_snapshot_test_run(
            &test_run.test_run_id,
            "RETURN_POINT_READY",
            Some(&return_record.snapshot_uuid),
            None,
            false,
        )?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "snapshot_test_return_point_committed",
            &json!({"test_run_id":test_run.test_run_id,"snapshot_uuid":return_record.snapshot_uuid}),
            Some(&return_fingerprints.working),
            Some("snapshot-test-return-point"),
        )?;
        drop(backend);

        self.store().update_snapshot_test_run(
            &test_run.test_run_id,
            "RUNNING",
            None,
            None,
            false,
        )?;
        self.start_branch(project, Some(&target_branch))?;
        let test_execution = match &workload {
            SnapshotTestWorkload::PowerShell { profile } => self
                .branch_powershell(
                    project,
                    Some(&target_branch),
                    profile,
                    Duration::from_secs(900),
                )
                .map(|report| {
                    json!({
                        "passed":report.exit_code == Some(0),
                        "kind":"restricted_powershell",
                        "report":report,
                    })
                }),
            SnapshotTestWorkload::Payload {
                source,
                name,
                entry,
                argv,
                timeout_seconds,
                execution_profile,
            } => self.snapshot_payload_execute(
                project,
                &target_branch,
                source,
                name,
                entry.as_deref(),
                argv,
                *timeout_seconds,
                *execution_profile,
                &results_root,
                &test_run.test_run_id,
            ),
        };
        let stop = self.stop_branch(project, Some(&target_branch), false);
        let (test_passed, test_result) = match test_execution {
            Ok(report) => (
                report
                    .get("passed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                report,
            ),
            Err(error) => (false, json!({"error":format!("{error:#}")})),
        };
        if let Err(error) = stop {
            self.store().update_snapshot_test_run(
                &test_run.test_run_id,
                "REVERT_REQUIRED",
                None,
                Some(&json!({"test":test_result,"stop_error":format!("{error:#}")})),
                false,
            )?;
            bail!(
                "REVERT_REQUIRED: run={} disposable_branch={} disposable_instance={} result_root={} recovery=stop-revert-destroy-then-test-recover: {error:#}",
                test_run.test_run_id,
                target_branch,
                target.instance.branch_instance_id,
                results_root.display(),
            );
        }
        let result_manifest = json!({
            "schema_version":1,
            "test_run_id":test_run.test_run_id,
            "operation_id":operation_id,
            "project":project,
            "source_branch_id":source.branch_id,
            "source_snapshot_uuid":source_snapshot.snapshot_uuid,
            "ephemeral_branch_id":target_branch,
            "ephemeral_vm_uuid":target.vm_uuid,
            "workload":workload_spec,
            "workload_hash":workload_hash,
            "passed":test_passed,
            "test":test_result,
            "clean_verify":clean_verify,
            "return_snapshot_uuid":return_record.snapshot_uuid,
            "committed_at":Utc::now(),
        });
        let (result_path, result_sha256) = match write_external_json_atomic(
            &results_root,
            &format!("{}.json", test_run.test_run_id),
            &result_manifest,
            &operation_id,
        ) {
            Ok(value) => value,
            Err(error) => {
                self.store().update_snapshot_test_run(
                    &test_run.test_run_id,
                    "RESULT_EXPORT_REQUIRED",
                    None,
                    Some(&result_manifest),
                    false,
                )?;
                bail!(
                    "RESULT_EXPORT_REQUIRED: run={} disposable_branch={} disposable_instance={} result_root={} recovery=export-preserved-manifest-then-revert-destroy-test-recover: {error:#}",
                    test_run.test_run_id,
                    target_branch,
                    target.instance.branch_instance_id,
                    results_root.display(),
                );
            }
        };
        test_run = self.store().update_snapshot_test_run(
            &test_run.test_run_id,
            "RESULT_COMMITTED",
            None,
            Some(&json!({
                "path":result_path,
                "sha256":result_sha256,
                "result":result_manifest,
            })),
            false,
        )?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "snapshot_test_external_result_committed",
            &json!({"path":result_path,"sha256":result_sha256}),
            None,
            Some("snapshot-test-result-committed"),
        )?;

        let backend = self.connect_backend()?;
        let revert_before = stable_live_tree(backend.as_ref(), &target.vm_uuid)?;
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_REQUESTED",
            "snapshot_test_revert_requested",
            &json!({"return_snapshot_uuid":return_record.snapshot_uuid}),
            Some(&snapshot_fingerprints(&revert_before)?.working),
            Some("snapshot-test-revert-requested"),
        )?;
        let restore = match backend.restore_branch_snapshot(&RestoreBranchSnapshotSpec {
            machine_id: target.vm_uuid.clone(),
            snapshot_id: return_record.snapshot_uuid.clone(),
        }) {
            Ok(value) => value,
            Err(error) => {
                self.store().update_snapshot_test_run(
                    &test_run.test_run_id,
                    "REVERT_REQUIRED",
                    None,
                    None,
                    false,
                )?;
                bail!(
                    "REVERT_REQUIRED: run={} disposable_branch={} disposable_instance={} result={} recovery=revert-destroy-then-test-recover: {error:#}",
                    test_run.test_run_id,
                    target_branch,
                    target.instance.branch_instance_id,
                    result_path.display(),
                );
            }
        };
        let restored_fingerprints = snapshot_fingerprints(&restore.after)?;
        let pending = self.store().append_materialization(NewMaterialization {
            branch_instance_id: &target.instance.branch_instance_id,
            snapshot_uuid: Some(&return_record.snapshot_uuid),
            source_snapshot_uuid: None,
            origin: MaterializationOrigin::Checkout,
            verification_state: VerificationState::Pending,
            captured_lifecycle: Some(&target.branch.state.to_string()),
            restored_by_operation_id: Some(&operation_id),
            working_fingerprint: &restored_fingerprints.working,
        })?;
        let revert_verify = match self.verify_snapshot_test_target(
            backend.as_ref(),
            project,
            &target_branch,
            &operation_id,
        ) {
            Ok(value) => value,
            Err(error) => {
                self.store().update_snapshot_test_run(
                    &test_run.test_run_id,
                    "REVERT_REQUIRED",
                    None,
                    None,
                    false,
                )?;
                bail!(
                    "REVERT_REQUIRED: run={} disposable_branch={} disposable_instance={} result={} recovery=verify-destroy-then-test-recover: {error:#}",
                    test_run.test_run_id,
                    target_branch,
                    target.instance.branch_instance_id,
                    result_path.display(),
                );
            }
        };
        let revert_evidence = json!({
            "restore":restore,
            "pending_materialization":pending,
            "verification":revert_verify,
        });
        drop(backend);
        let destroy = match self.destroy_branch(project, &target_branch, true) {
            Ok(value) => value,
            Err(error) => {
                self.store().update_snapshot_test_run(
                    &test_run.test_run_id,
                    "CLEANUP_REQUIRED",
                    None,
                    None,
                    false,
                )?;
                bail!(
                    "CLEANUP_REQUIRED: run={} disposable_branch={} disposable_instance={} result={} recovery=destroy-then-test-recover: {error:#}",
                    test_run.test_run_id,
                    target_branch,
                    target.instance.branch_instance_id,
                    result_path.display(),
                );
            }
        };
        let terminal_status = if test_passed {
            "SUCCEEDED"
        } else {
            "TEST_FAILED"
        };
        test_run = self.store().update_snapshot_test_run(
            &test_run.test_run_id,
            terminal_status,
            None,
            None,
            true,
        )?;
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: if test_passed { "SUCCEEDED" } else { "FAILED" },
            subject_status: terminal_status,
            request_hash: &content_hash(&json!({
                "source_snapshot_uuid":source_snapshot.snapshot_uuid,
                "workload_hash":workload_hash,
                "results_root":results_root,
            }))?,
            plan_hash: Some(&plan_hash),
            before: &serde_json::to_value(&source_before)?,
            after: &serde_json::to_value(&test_run)?,
            changes: &json!({
                "external_result":result_path,
                "reverted":true,
                "ephemeral_destroyed":destroy.cleanup_complete,
            }),
            warnings: &json!([]),
            next_actions: &json!([]),
        })?;
        if !test_passed {
            bail!(
                "SNAPSHOT_TEST_FAILED: run={} disposable_branch={} disposable_instance={} disposable_status=DESTROYED result={} recovery=none receipt={}",
                test_run.test_run_id,
                target_branch,
                target.instance.branch_instance_id,
                result_path.display(),
                receipt.receipt_id,
            );
        }
        Ok(SnapshotTestReport {
            schema_version: 1,
            project: project.to_owned(),
            source_branch_id: source.branch_id,
            source_snapshot_uuid: source_snapshot.snapshot_uuid,
            ephemeral_branch_id: target_branch,
            test_run,
            result_path: result_path.display().to_string(),
            result_sha256,
            revert_evidence,
            destroy,
            receipt,
        })
    }

    pub fn snapshot_test_recover(
        &self,
        project: &str,
        test_run_id: &str,
    ) -> Result<SnapshotTestRecoveryReport> {
        let operation_id = self.active_operation_id()?;
        let before = self
            .store()
            .snapshot_test_run(test_run_id)?
            .ok_or_else(|| anyhow!("snapshot test run {test_run_id:?} does not exist"))?;
        if matches!(before.status.as_str(), "SUCCEEDED" | "TEST_FAILED") {
            bail!("snapshot test run {test_run_id} is already terminal");
        }
        let source_instance = self
            .store()
            .branch_instance(&before.source_branch_instance_id)?
            .ok_or_else(|| anyhow!("snapshot test source instance is missing"))?;
        if source_instance.project_id != project {
            bail!(
                "snapshot test run {test_run_id} belongs to project {}",
                source_instance.project_id
            );
        }
        let target_instance_id = before
            .ephemeral_branch_instance_id
            .as_deref()
            .ok_or_else(|| anyhow!("snapshot test run has no ephemeral branch instance"))?;
        let target_instance = self
            .store()
            .branch_instance(target_instance_id)?
            .ok_or_else(|| anyhow!("snapshot test target instance is missing"))?;
        if target_instance.status != BranchInstanceStatus::Destroyed
            || target_instance.destroyed_operation_id.is_none()
            || target_instance.destroyed_at.is_none()
        {
            bail!(
                "RECOVERY_REQUIRES_DESTROYED_TARGET: verify/revert and destroy ephemeral branch {} before terminal recovery",
                target_instance.branch_id
            );
        }
        let recovery_evidence = json!({
            "recovered_from_status":before.status,
            "target_branch_instance_id":target_instance.branch_instance_id,
            "target_branch_id":target_instance.branch_id,
            "target_status":target_instance.status,
            "destroyed_operation_id":target_instance.destroyed_operation_id,
            "destroyed_at":target_instance.destroyed_at,
            "recovery_operation_id":operation_id,
        });
        let result_manifest = before
            .result_manifest
            .as_ref()
            .map(|_| None)
            .unwrap_or(Some(&recovery_evidence));
        let recovered = self.store().update_snapshot_test_run(
            test_run_id,
            "TEST_FAILED",
            None,
            result_manifest,
            true,
        )?;
        self.store().append_operation_event(
            &operation_id,
            "VERIFIED",
            "snapshot_test_destroyed_target_recovery_confirmed",
            &recovery_evidence,
            None,
            Some("snapshot-test-recovery-confirmed"),
        )?;
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "RECOVERED_TEST_FAILED",
            request_hash: &content_hash(&json!({"test_run_id":test_run_id}))?,
            plan_hash: None,
            before: &serde_json::to_value(&before)?,
            after: &serde_json::to_value(&recovered)?,
            changes: &recovery_evidence,
            warnings: &json!([]),
            next_actions: &json!([]),
        })?;
        Ok(SnapshotTestRecoveryReport {
            schema_version: 1,
            project: project.to_owned(),
            previous_status: before.status,
            test_run: recovered,
            ephemeral_instance: target_instance,
            receipt,
        })
    }

    pub fn snapshot_backup_verify(
        &self,
        project: &str,
        backup_id: &str,
        restore_drill: bool,
    ) -> Result<SnapshotBackupVerifyReport> {
        let operation_id = self.active_operation_id()?;
        let stored = self
            .store()
            .snapshot_backup(backup_id)?
            .ok_or_else(|| anyhow!("snapshot backup {backup_id:?} does not exist"))?;
        let instance = self
            .store()
            .branch_instance(&stored.branch_instance_id)?
            .ok_or_else(|| anyhow!("backup source branch instance is missing"))?;
        if instance.project_id != project {
            bail!(
                "backup {backup_id} belongs to project {}",
                instance.project_id
            );
        }
        let destination_root = manifest_path(&stored.manifest, "destination_root")?;
        let failure_domain_contract = stored
            .manifest
            .get("failure_domain_contract")
            .and_then(Value::as_str);
        let destination_failure_domain = if failure_domain_contract == Some("user-selected-path-v1")
        {
            let destination_user_root = manifest_path(&stored.manifest, "destination_user_root")?;
            if !destination_root.starts_with(&destination_user_root) {
                bail!("BACKUP_FAILURE_DOMAIN_DRIFT: payload escaped the selected backup root");
            }
            let current_volume = volume_failure_domain(&destination_user_root)?;
            if stored
                .manifest
                .get("destination_volume_failure_domain")
                .and_then(Value::as_str)
                .is_some_and(|expected| !expected.eq_ignore_ascii_case(&current_volume))
            {
                bail!("BACKUP_FAILURE_DOMAIN_DRIFT: destination volume identity changed");
            }
            user_path_failure_domain(&destination_user_root)?
        } else {
            volume_failure_domain(&destination_root)?
        };
        if !destination_failure_domain.eq_ignore_ascii_case(&stored.destination_failure_domain) {
            bail!("BACKUP_FAILURE_DOMAIN_DRIFT: destination failure-domain identity changed");
        }
        let payload_files = stored
            .manifest
            .get("payload_files")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("backup manifest payload_files is missing"))?;
        let mut files_verified = Vec::new();
        for expected in payload_files {
            let relative = expected
                .get("relative_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("backup manifest relative_path is missing"))?;
            let path = destination_root.join(relative);
            if !path.starts_with(&destination_root) || !path.is_file() {
                bail!("BACKUP_FILE_MISSING: {}", path.display());
            }
            let actual = backup_file_evidence(&destination_root, &path)?;
            if &actual != expected {
                bail!("BACKUP_HASH_MISMATCH: {}", path.display());
            }
            files_verified.push(actual);
        }
        let backend = self.connect_backend()?;
        let machine_id = stored
            .manifest
            .get("backup_machine_id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("backup manifest machine id is missing"))?;
        let machine = backend.machine_state(machine_id)?;
        if !machine.powered_off || machine.saved {
            bail!("BACKUP_NOT_COLD: backup machine must be PoweredOff/non-Saved");
        }
        self.store().append_operation_event(
            &operation_id,
            "VERIFIED",
            "snapshot_backup_hashes_verified",
            &json!({"backup_id":backup_id,"files":files_verified}),
            Some(&stored.source_fingerprint),
            Some("snapshot-backup-hashes-verified"),
        )?;
        let drill = if restore_drill {
            if let Some(existing) = stored.restore_drill.clone() {
                Some(existing)
            } else {
                let suffix = operation_id
                    .strip_prefix("op-")
                    .unwrap_or(&operation_id)
                    .chars()
                    .take(12)
                    .collect::<String>();
                let drill_name = format!("winbranch-backup-drill-{suffix}");
                let drill_directory = destination_root.join("restore-drills").join(&operation_id);
                if drill_directory.exists() {
                    bail!(
                        "BACKUP_RESTORE_DRILL_TARGET_EXISTS: {}",
                        drill_directory.display()
                    );
                }
                let drill_settings_file = drill_directory.join(format!("{drill_name}.vbox"));
                let drill_ownership = format!("winbranch-backup-drill/{project}/{operation_id}");
                let registered_machines = backend.list_machines()?;
                for abandoned_operation in self
                    .store()
                    .operations(project, None)?
                    .into_iter()
                    .filter(|candidate| {
                        candidate.operation == "snapshot.backup.verify"
                            && matches!(
                                candidate.status,
                                OperationStatus::Failed | OperationStatus::Interrupted
                            )
                            && candidate.request.get("backup_id").and_then(Value::as_str)
                                == Some(backup_id)
                            && candidate
                                .request
                                .get("restore_drill")
                                .and_then(Value::as_bool)
                                == Some(true)
                    })
                {
                    let abandoned_suffix = abandoned_operation
                        .operation_id
                        .strip_prefix("op-")
                        .unwrap_or(&abandoned_operation.operation_id)
                        .chars()
                        .take(12)
                        .collect::<String>();
                    let abandoned_drill_name = format!("winbranch-backup-drill-{abandoned_suffix}");
                    let machine = registered_machines
                        .iter()
                        .find(|machine| machine.name == abandoned_drill_name);
                    let (cleaned_machine_id, cleanup) = if let Some(machine) = machine {
                        let cleanup = delete_owned_machine_after_shutdown(
                            backend.as_ref(),
                            &OwnedMachineDeleteSpec {
                                machine_id: machine.id.clone(),
                                expected_name: abandoned_drill_name,
                                allowed_groups: vec!["/WinBranch/BackupDrills".to_owned()],
                                ownership_key: "WinBranch/Ownership".to_owned(),
                                expected_ownership_value: format!(
                                    "winbranch-backup-drill/{project}/{}",
                                    abandoned_operation.operation_id
                                ),
                            },
                        )?;
                        (Some(machine.id.clone()), Some(cleanup))
                    } else {
                        (None, None)
                    };
                    let abandoned_directory = destination_root
                        .join("restore-drills")
                        .join(&abandoned_operation.operation_id);
                    let directory_removed = if abandoned_directory.exists() {
                        fs::remove_dir(&abandoned_directory).with_context(|| {
                            format!(
                                "abandoned backup restore-drill directory is not empty after owned-resource cleanup: {}",
                                abandoned_directory.display()
                            )
                        })?;
                        true
                    } else {
                        false
                    };
                    if cleanup.is_some() || directory_removed {
                        self.store().append_operation_event(
                            &operation_id,
                            "RECOVERY_COMMITTED",
                            "snapshot_backup_abandoned_restore_drill_resources_cleaned",
                            &json!({
                                "backup_id":backup_id,
                                "abandoned_operation_id":abandoned_operation.operation_id,
                                "machine_id":cleaned_machine_id,
                                "machine_cleanup":cleanup,
                                "directory_removed":directory_removed,
                            }),
                            Some(&stored.source_fingerprint),
                            None,
                        )?;
                    }
                }
                let preflight_tree = stable_live_tree(backend.as_ref(), machine_id)?;
                let abandoned_return_snapshot = preflight_tree
                    .current_snapshot_id
                    .as_deref()
                    .and_then(|current| {
                        preflight_tree
                            .nodes
                            .iter()
                            .find(|node| node.snapshot_id == current)
                    })
                    .and_then(|node| {
                        let marker = serde_json::from_str::<Value>(&node.description).ok()?;
                        (marker.get("contract").and_then(Value::as_str)
                            == Some("winbranch-backup-restore-drill-v1")
                            && marker.get("backup_id").and_then(Value::as_str) == Some(backup_id))
                        .then(|| {
                            (
                                node.snapshot_id.clone(),
                                node.description.clone(),
                                marker
                                    .get("operation_id")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned),
                            )
                        })
                    });
                if let Some((snapshot_id, description, abandoned_operation_id)) =
                    abandoned_return_snapshot
                {
                    let abandoned_operation_id = abandoned_operation_id.ok_or_else(|| {
                        anyhow!(
                            "BACKUP_RESTORE_DRILL_CLEANUP_BLOCKED: return-snapshot marker has no operation_id"
                        )
                    })?;
                    let abandoned_operation = self
                        .store()
                        .operation(&abandoned_operation_id)?
                        .ok_or_else(|| {
                            anyhow!(
                                "BACKUP_RESTORE_DRILL_CLEANUP_BLOCKED: marker operation {abandoned_operation_id:?} is absent"
                            )
                        })?;
                    if !matches!(
                        abandoned_operation.status,
                        OperationStatus::Failed | OperationStatus::Interrupted
                    ) {
                        bail!(
                            "BACKUP_RESTORE_DRILL_CLEANUP_BLOCKED: marker operation {abandoned_operation_id:?} has status {}",
                            abandoned_operation.status
                        );
                    }
                    let abandoned_suffix = abandoned_operation_id
                        .strip_prefix("op-")
                        .unwrap_or(&abandoned_operation_id)
                        .chars()
                        .take(12)
                        .collect::<String>();
                    let abandoned_drill_name = format!("winbranch-backup-drill-{abandoned_suffix}");
                    if let Some(machine) = backend
                        .list_machines()?
                        .into_iter()
                        .find(|machine| machine.name == abandoned_drill_name)
                    {
                        delete_owned_machine_after_shutdown(
                            backend.as_ref(),
                            &OwnedMachineDeleteSpec {
                                machine_id: machine.id,
                                expected_name: abandoned_drill_name,
                                allowed_groups: vec!["/WinBranch/BackupDrills".to_owned()],
                                ownership_key: "WinBranch/Ownership".to_owned(),
                                expected_ownership_value: format!(
                                    "winbranch-backup-drill/{project}/{abandoned_operation_id}"
                                ),
                            },
                        )?;
                    }
                    let abandoned_snapshot_cleanup =
                        backend.delete_branch_snapshot(&DeleteBranchSnapshotSpec {
                            machine_id: machine_id.to_owned(),
                            snapshot_id,
                            expected_current_leaf_description: Some(description),
                        })?;
                    let abandoned_directory = destination_root
                        .join("restore-drills")
                        .join(&abandoned_operation_id);
                    if abandoned_directory.exists() {
                        fs::remove_dir(&abandoned_directory).with_context(|| {
                            format!(
                                "abandoned backup restore-drill directory is not empty after owned-resource cleanup: {}",
                                abandoned_directory.display()
                            )
                        })?;
                    }
                    self.store().append_operation_event(
                        &operation_id,
                        "RECOVERY_COMMITTED",
                        "snapshot_backup_abandoned_restore_drill_cleaned",
                        &json!({
                            "backup_id":backup_id,
                            "abandoned_operation_id":abandoned_operation_id,
                            "snapshot_cleanup":abandoned_snapshot_cleanup,
                        }),
                        Some(&stored.source_fingerprint),
                        Some("snapshot-backup-abandoned-restore-drill-cleaned"),
                    )?;
                }
                let backup_before_drill = stable_live_tree(backend.as_ref(), machine_id)?;
                let source_before = self
                    .store()
                    .active_branch_instance(&instance.project_id, &instance.branch_id)?
                    .filter(|active| active.branch_instance_id == stored.branch_instance_id)
                    .and_then(|active| active.vm_uuid)
                    .map(|source_vm| stable_live_tree(backend.as_ref(), &source_vm))
                    .transpose()?;
                self.store().append_operation_event(
                    &operation_id,
                    "SIDE_EFFECT_REQUESTED",
                    "snapshot_backup_restore_drill_requested",
                    &json!({
                        "backup_id":backup_id,
                        "backup_machine_id":machine_id,
                        "drill_name":drill_name,
                        "drill_settings_file":drill_settings_file,
                        "source_before":source_before,
                    }),
                    Some(&stored.source_fingerprint),
                    Some("snapshot-backup-restore-drill-requested"),
                )?;
                fs::create_dir_all(destination_root.join("Snapshots"))?;
                let return_snapshot_description = serde_json::to_string(&json!({
                    "contract":"winbranch-backup-restore-drill-v1",
                    "backup_id":backup_id,
                    "operation_id":operation_id,
                }))?;
                let snapshot = backend.take_branch_snapshot(&TakeBranchSnapshotSpec {
                    machine_id: machine_id.to_owned(),
                    name: format!(
                        "restore-drill-{}",
                        &operation_id[operation_id.len().saturating_sub(12)..]
                    ),
                    description_marker: return_snapshot_description.clone(),
                })?;
                fs::create_dir_all(&drill_directory)?;
                let drill_clone = backend.clone_branch_from_snapshot(&CloneBranchSnapshotSpec {
                    source_machine_id: machine_id.to_owned(),
                    snapshot_id: snapshot.snapshot_id.clone(),
                    expected_source_ownership_key: "WinBranch/Ownership".to_owned(),
                    expected_source_ownership_value: format!(
                        "winbranch-backup/{project}/{}",
                        stored.created_operation_id
                    ),
                    target_name: drill_name.clone(),
                    target_settings_file: virtualbox_path(&drill_settings_file),
                    target_group: "/WinBranch/BackupDrills".to_owned(),
                    target_ownership_key: "WinBranch/Ownership".to_owned(),
                    target_ownership_value: drill_ownership.clone(),
                    mode: BranchCloneMode::Full,
                    max_chain_depth: 8,
                })?;
                let guest_result = self
                    .verify_detached_backup_guest(
                        backend.as_ref(),
                        &instance.project_id,
                        &instance.base_id,
                        &drill_clone.machine.id,
                    )
                    .map_err(|error| {
                        if let Some(diagnostics) = restore_drill_log_diagnostics(&drill_directory) {
                            anyhow!(
                                "backup restore-drill guest verification failed: {error:#}; selected VBox.log diagnostics: {diagnostics}"
                            )
                        } else {
                            error
                        }
                    });
                let cleanup_result = delete_owned_machine_after_shutdown(
                    backend.as_ref(),
                    &OwnedMachineDeleteSpec {
                        machine_id: drill_clone.machine.id.clone(),
                        expected_name: drill_name.clone(),
                        allowed_groups: vec!["/WinBranch/BackupDrills".to_owned()],
                        ownership_key: "WinBranch/Ownership".to_owned(),
                        expected_ownership_value: drill_ownership,
                    },
                );
                let snapshot_cleanup_result =
                    backend.delete_branch_snapshot(&DeleteBranchSnapshotSpec {
                        machine_id: machine_id.to_owned(),
                        snapshot_id: snapshot.snapshot_id.clone(),
                        expected_current_leaf_description: Some(return_snapshot_description),
                    });
                let (cleanup, snapshot_cleanup) = match (cleanup_result, snapshot_cleanup_result) {
                    (Ok(cleanup), Ok(snapshot_cleanup)) => (cleanup, snapshot_cleanup),
                    (Err(cleanup_error), Ok(_)) => {
                        return Err(cleanup_error.context(
                            "backup restore-drill target cleanup failed after guest verification",
                        ));
                    }
                    (Ok(_), Err(snapshot_cleanup_error)) => {
                        return Err(snapshot_cleanup_error.context(
                            "backup restore-drill return-snapshot cleanup failed after guest verification",
                        ));
                    }
                    (Err(cleanup_error), Err(snapshot_cleanup_error)) => {
                        return Err(anyhow!(
                            "backup restore-drill target cleanup failed: {cleanup_error:#}; return-snapshot cleanup also failed: {snapshot_cleanup_error:#}"
                        ));
                    }
                };
                let guest = guest_result?;
                let drill_target_absent = !backend
                    .list_machines()?
                    .iter()
                    .any(|machine| machine.id == drill_clone.machine.id);
                if !drill_target_absent {
                    bail!("BACKUP_RESTORE_DRILL_CLEANUP_FAILED: drill VM remains registered");
                }
                let backup_after_drill = stable_live_tree(backend.as_ref(), machine_id)?;
                let backup_topology_restored = snapshot_fingerprints(&backup_before_drill)?.working
                    == snapshot_fingerprints(&backup_after_drill)?.working;
                if !backup_topology_restored {
                    bail!(
                        "BACKUP_RESTORE_DRILL_CLEANUP_FAILED: backup fingerprint changed after return-snapshot cleanup"
                    );
                }
                if drill_directory.exists() {
                    fs::remove_dir(&drill_directory).with_context(|| {
                        format!(
                            "backup restore-drill target directory was not empty after VM deletion: {}",
                            drill_directory.display()
                        )
                    })?;
                }
                let source_after = self
                    .store()
                    .active_branch_instance(&instance.project_id, &instance.branch_id)?
                    .filter(|active| active.branch_instance_id == stored.branch_instance_id)
                    .and_then(|active| active.vm_uuid)
                    .map(|source_vm| stable_live_tree(backend.as_ref(), &source_vm))
                    .transpose()?;
                let source_unchanged = match (&source_before, &source_after) {
                    (Some(before), Some(after)) => {
                        snapshot_fingerprints(before)?.working
                            == snapshot_fingerprints(after)?.working
                    }
                    (None, None) => true,
                    _ => false,
                };
                if !source_unchanged {
                    bail!("BACKUP_RESTORE_DRILL_SOURCE_CHANGED: source fingerprint changed");
                }
                let evidence = json!({
                    "schema_version":1,
                    "isolation":"disposable full clone under the user-selected backup root with frozen pre-boot snapshot",
                    "return_snapshot_uuid":snapshot.snapshot_id,
                    "drill_machine_id":drill_clone.machine.id,
                    "drill_clone":drill_clone,
                    "guest":guest,
                    "cleanup":cleanup,
                    "return_snapshot_cleanup":snapshot_cleanup,
                    "drill_target_absent":drill_target_absent,
                    "backup_topology_restored":backup_topology_restored,
                    "source_unchanged":source_unchanged,
                    "completed_at":Utc::now(),
                });
                self.store().append_operation_event(
                    &operation_id,
                    "SIDE_EFFECT_OBSERVED",
                    "snapshot_backup_restore_drill_observed",
                    &json!({"backup_id":backup_id,"restore_drill":evidence}),
                    Some(&stored.source_fingerprint),
                    Some("snapshot-backup-restore-drill-observed"),
                )?;
                Some(evidence)
            }
        } else {
            None
        };
        let backup =
            self.store()
                .verify_snapshot_backup(backup_id, &stored.manifest, drill.as_ref())?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "snapshot_backup_verification_committed",
            &json!({
                "backup_id":backup_id,
                "manifest_sha256":backup.manifest_sha256,
                "restore_drill":backup.restore_drill,
            }),
            Some(&stored.source_fingerprint),
            Some("snapshot-backup-verification-committed"),
        )?;
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: if backup.restore_drill.is_some() {
                "BACKUP_RESTORE_DRILLED"
            } else {
                "BACKUP_HASH_VERIFIED"
            },
            request_hash: &content_hash(&json!({"backup_id":backup_id,"restore_drill":restore_drill}))?,
            plan_hash: Some(&stored.manifest_sha256),
            before: &serde_json::to_value(&stored)?,
            after: &serde_json::to_value(&backup)?,
            changes: &json!({"verified_files":files_verified.len(),"restore_drill":backup.restore_drill.is_some()}),
            warnings: &json!([]),
            next_actions: &json!([]),
        })?;
        Ok(SnapshotBackupVerifyReport {
            schema_version: 1,
            project: project.to_owned(),
            backup,
            files_verified,
            restore_drill: drill,
            receipt,
        })
    }

    pub fn snapshot_backup_unbind_plan(
        &self,
        project: &str,
        backup_id: &str,
    ) -> Result<SnapshotBackupUnbindPlan> {
        let backup = self
            .store()
            .snapshot_backup(backup_id)?
            .ok_or_else(|| anyhow!("snapshot backup {backup_id:?} does not exist"))?;
        let instance = self
            .store()
            .branch_instance(&backup.branch_instance_id)?
            .ok_or_else(|| anyhow!("backup source branch instance is missing"))?;
        if instance.project_id != project {
            bail!(
                "backup {backup_id} belongs to project {}",
                instance.project_id
            );
        }
        if instance.status != BranchInstanceStatus::Active {
            bail!(
                "SNAPSHOT_BACKUP_SOURCE_INACTIVE: backup source branch instance is {}",
                instance.status
            );
        }
        let snapshot = self
            .store()
            .managed_snapshot(&backup.snapshot_uuid)?
            .ok_or_else(|| anyhow!("backup source snapshot is missing"))?;
        if snapshot.branch_instance_id != instance.branch_instance_id {
            bail!("SNAPSHOT_BACKUP_BINDING_DRIFT: backup source branch instance changed");
        }
        if snapshot.availability != SnapshotAvailability::Available {
            bail!(
                "SNAPSHOT_UNAVAILABLE: backup binding target is {}",
                snapshot.availability
            );
        }
        let blockers = self
            .store()
            .snapshot_delete_blockers(&snapshot.snapshot_uuid)?;
        let expected_reason = format!("BACKUP_REQUIRED:{backup_id}");
        let backup_protection_present = blockers
            .protection_reasons
            .iter()
            .any(|reason| reason == &expected_reason);
        let restore_drill_sha256 = backup
            .restore_drill
            .as_ref()
            .map(content_hash)
            .transpose()?;
        let plan_hash = content_hash(&json!({
            "policy":"snapshot-backup-unbind-v1",
            "project":project,
            "branch_id":instance.branch_id,
            "branch_instance_id":instance.branch_instance_id,
            "backup_id":backup.backup_id,
            "snapshot_uuid":snapshot.snapshot_uuid,
            "backup_manifest_sha256":backup.manifest_sha256,
            "backup_verified_at":backup.verified_at,
            "restore_drill_sha256":restore_drill_sha256,
            "backup_protection_present":backup_protection_present,
            "blockers":blockers,
        }))?;
        Ok(SnapshotBackupUnbindPlan {
            schema_version: 1,
            project: project.to_owned(),
            branch_id: instance.branch_id,
            branch_instance_id: instance.branch_instance_id,
            backup_id: backup.backup_id,
            snapshot_uuid: snapshot.snapshot_uuid,
            backup_manifest_sha256: backup.manifest_sha256,
            backup_verified: backup.verified_at.is_some(),
            backup_verified_at: backup.verified_at,
            restore_drilled: backup.restore_drill.is_some(),
            restore_drill_sha256,
            backup_protection_present,
            blockers,
            plan_hash,
        })
    }

    pub fn snapshot_backup_unbind(
        &self,
        project: &str,
        backup_id: &str,
        confirm_plan: &str,
    ) -> Result<SnapshotBackupUnbindReport> {
        let operation_id = self.active_operation_id()?;
        let plan = self.snapshot_backup_unbind_plan(project, backup_id)?;
        if confirm_plan != plan.plan_hash {
            bail!("PLAN_STALE: expected --confirm-plan {}", plan.plan_hash);
        }
        if !plan.backup_protection_present {
            bail!(
                "SNAPSHOT_BACKUP_PROTECTION_ABSENT: no removable BACKUP_REQUIRED:{backup_id} protection exists"
            );
        }
        self.store().append_operation_event(
            &operation_id,
            "INTENT",
            "snapshot_backup_unbind_plan_verified",
            &serde_json::to_value(&plan)?,
            None,
            Some("snapshot-backup-unbind-plan-verified"),
        )?;
        if !self.store().remove_backup_required_snapshot_protection(
            &plan.snapshot_uuid,
            backup_id,
            &plan.blockers,
        )? {
            bail!("PLAN_STALE: BACKUP_REQUIRED binding changed before removal");
        }
        let blockers = self.store().snapshot_delete_blockers(&plan.snapshot_uuid)?;
        let next_actions = if blockers.is_empty() {
            json!([format!(
                "winbranch snapshot delete {} --branch {} --dry-run --project {project}",
                plan.snapshot_uuid, plan.branch_id
            )])
        } else {
            json!([format!(
                "winbranch snapshot protections {} --branch {} --project {project}",
                plan.snapshot_uuid, plan.branch_id
            )])
        };
        let request_hash = content_hash(&json!({
            "project":project,
            "backup_id":backup_id,
            "snapshot_uuid":plan.snapshot_uuid,
            "confirm_plan":confirm_plan,
        }))?;
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "BACKUP_PROTECTION_UNBOUND",
            request_hash: &request_hash,
            plan_hash: Some(&plan.plan_hash),
            before: &serde_json::to_value(&plan.blockers)?,
            after: &serde_json::to_value(&blockers)?,
            changes: &json!({
                "removed_reason":"BACKUP_REQUIRED",
                "reference_id":backup_id,
                "snapshot_uuid":plan.snapshot_uuid,
            }),
            warnings: &json!(["backup record, backup files and source snapshot were preserved"]),
            next_actions: &next_actions,
        })?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "snapshot_backup_unbind_committed",
            &json!({
                "snapshot_uuid":plan.snapshot_uuid,
                "removed_reason":"BACKUP_REQUIRED",
                "reference_id":backup_id,
                "blockers":blockers,
                "receipt_id":receipt.receipt_id,
            }),
            None,
            Some("snapshot-backup-unbind-committed"),
        )?;
        Ok(SnapshotBackupUnbindReport {
            schema_version: 1,
            backup_id: backup_id.to_owned(),
            snapshot_uuid: plan.snapshot_uuid.clone(),
            plan,
            removed_reason: "BACKUP_REQUIRED".to_owned(),
            blockers,
            receipt,
        })
    }

    pub fn snapshot_backup_delete_plan(
        &self,
        project: &str,
        backup_id: &str,
    ) -> Result<SnapshotBackupDeletePlan> {
        let backup = self
            .store()
            .snapshot_backup(backup_id)?
            .ok_or_else(|| anyhow!("snapshot backup {backup_id:?} does not exist"))?;
        if backup.deleted_at.is_some() {
            bail!("SNAPSHOT_BACKUP_DELETED: backup {backup_id} is already deleted");
        }
        let instance = self
            .store()
            .branch_instance(&backup.branch_instance_id)?
            .ok_or_else(|| anyhow!("backup source branch instance is missing"))?;
        if instance.project_id != project {
            bail!(
                "backup {backup_id} belongs to project {}",
                instance.project_id
            );
        }
        let manifest = &backup.manifest;
        let manifest_project = backup_manifest_string(manifest, "project")?;
        let manifest_instance = backup_manifest_string(manifest, "source_branch_instance_id")?;
        let manifest_snapshot = backup_manifest_string(manifest, "source_snapshot_uuid")?;
        if manifest_project != project
            || manifest_instance != backup.branch_instance_id
            || !manifest_snapshot.eq_ignore_ascii_case(&backup.snapshot_uuid)
        {
            bail!("SNAPSHOT_BACKUP_MANIFEST_DRIFT: source identity does not match the backup row");
        }
        let destination_user_root =
            PathBuf::from(backup_manifest_string(manifest, "destination_user_root")?);
        let destination_root = PathBuf::from(backup_manifest_string(manifest, "destination_root")?);
        let destination_root = validate_backup_destination_root(
            &destination_user_root,
            &destination_root,
            &backup.created_operation_id,
        )?;
        let destination_user_root =
            fs::canonicalize(&destination_user_root).with_context(|| {
                format!(
                    "failed to canonicalize backup user root {}",
                    destination_user_root.display()
                )
            })?;
        let backup_machine_id = backup_manifest_string(manifest, "backup_machine_id")?.to_owned();
        let backup_machine_name =
            backup_manifest_string(manifest, "backup_machine_name")?.to_owned();
        let backup_settings_file =
            PathBuf::from(backup_manifest_string(manifest, "backup_settings_file")?);
        if backup_settings_file.parent() != Some(destination_root.as_path()) {
            bail!(
                "SNAPSHOT_BACKUP_PATH_ESCAPE: settings file {} is not directly under {}",
                backup_settings_file.display(),
                destination_root.display()
            );
        }
        validate_backup_payload_paths(manifest, &destination_root)?;

        let expected_ownership_value =
            format!("winbranch-backup/{project}/{}", backup.created_operation_id);
        let backend = self.connect_backend()?;
        let registered = backend
            .list_machines()?
            .into_iter()
            .find(|machine| machine.id.eq_ignore_ascii_case(&backup_machine_id));
        if registered
            .as_ref()
            .is_some_and(|machine| machine.name != backup_machine_name)
        {
            bail!("SNAPSHOT_BACKUP_IDENTITY_DRIFT: registered backup VM name changed");
        }
        let machine_registered = registered.is_some();
        let machine_state = if machine_registered {
            Some(backend.machine_state(&backup_machine_id)?)
        } else {
            None
        };
        let estimated_reclaimed_bytes = if destination_root.exists() {
            backup_directory_size(&destination_root)?
        } else {
            0
        };
        let snapshot_blockers = self
            .store()
            .snapshot_delete_blockers(&backup.snapshot_uuid)?;
        let expected_reason = format!("BACKUP_REQUIRED:{backup_id}");
        let backup_protection_present = snapshot_blockers
            .protection_reasons
            .iter()
            .any(|reason| reason == &expected_reason);
        let mut blockers = Vec::new();
        if backup_protection_present {
            blockers.push(format!(
                "SNAPSHOT_BACKUP_BOUND: run `snapshot backup unbind {backup_id} --dry-run` first"
            ));
        }
        if machine_state
            .as_ref()
            .is_some_and(|state| (!state.powered_off && !state.aborted) || state.saved)
        {
            blockers.push(
                "SNAPSHOT_BACKUP_NOT_COLD: deletion requires PoweredOff or Aborted, never Saved"
                    .to_owned(),
            );
        }
        if machine_registered && !destination_root.exists() {
            blockers.push(
                "SNAPSHOT_BACKUP_STORAGE_MISSING: registered backup VM has no owned destination root"
                    .to_owned(),
            );
        }
        let plan_hash = content_hash(&json!({
            "policy_version":SNAPSHOT_BACKUP_DELETE_POLICY_VERSION,
            "project":project,
            "branch_id":instance.branch_id,
            "branch_instance_id":instance.branch_instance_id,
            "backup_id":backup.backup_id,
            "snapshot_uuid":backup.snapshot_uuid,
            "backup_manifest_sha256":backup.manifest_sha256,
            "destination_user_root":destination_user_root,
            "destination_root":destination_root,
            "backup_machine_id":backup_machine_id,
            "backup_machine_name":backup_machine_name,
            "expected_ownership_value":expected_ownership_value,
            "machine_registered":machine_registered,
            "machine_state":machine_state,
            "estimated_reclaimed_bytes":estimated_reclaimed_bytes,
            "backup_protection_present":backup_protection_present,
            "snapshot_blockers":snapshot_blockers,
            "blockers":blockers,
        }))?;
        Ok(SnapshotBackupDeletePlan {
            schema_version: 1,
            policy_version: SNAPSHOT_BACKUP_DELETE_POLICY_VERSION.to_owned(),
            project: project.to_owned(),
            branch_id: instance.branch_id,
            branch_instance_id: instance.branch_instance_id,
            backup_id: backup.backup_id,
            snapshot_uuid: backup.snapshot_uuid,
            backup_manifest_sha256: backup.manifest_sha256,
            destination_user_root,
            destination_root,
            backup_machine_id,
            backup_machine_name,
            expected_ownership_value,
            machine_registered,
            machine_state,
            estimated_reclaimed_bytes,
            backup_protection_present,
            snapshot_blockers,
            blockers,
            plan_hash,
        })
    }

    pub fn snapshot_backup_delete(
        &self,
        project: &str,
        backup_id: &str,
        confirm_plan: &str,
    ) -> Result<SnapshotBackupDeleteReport> {
        let operation_id = self.active_operation_id()?;
        let plan = self.snapshot_backup_delete_plan(project, backup_id)?;
        if confirm_plan != plan.plan_hash {
            bail!("PLAN_STALE: expected --confirm-plan {}", plan.plan_hash);
        }
        if !plan.blockers.is_empty() {
            bail!(
                "SNAPSHOT_BACKUP_DELETE_BLOCKED: {}",
                plan.blockers.join("; ")
            );
        }
        self.store().append_operation_event(
            &operation_id,
            "INTENT",
            "snapshot_backup_delete_plan_verified",
            &serde_json::to_value(&plan)?,
            Some(&plan.plan_hash),
            Some("snapshot-backup-delete-plan-verified"),
        )?;
        let fresh_plan = self.snapshot_backup_delete_plan(project, backup_id)?;
        if fresh_plan.plan_hash != plan.plan_hash {
            bail!(
                "PLAN_STALE: backup delete inputs changed before side effect; expected {}",
                fresh_plan.plan_hash
            );
        }
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_REQUESTED",
            "snapshot_backup_delete_requested",
            &json!({
                "backup_id":backup_id,
                "backup_machine_id":plan.backup_machine_id,
                "destination_root":plan.destination_root,
            }),
            Some(&plan.plan_hash),
            Some("snapshot-backup-delete-requested"),
        )?;
        let backend = self.connect_backend()?;
        let delete_progress = if plan.machine_registered {
            Some(delete_owned_machine_after_shutdown(
                backend.as_ref(),
                &OwnedMachineDeleteSpec {
                    machine_id: plan.backup_machine_id.clone(),
                    expected_name: plan.backup_machine_name.clone(),
                    allowed_groups: vec!["/WinBranch/Backups".to_owned()],
                    ownership_key: "WinBranch/Ownership".to_owned(),
                    expected_ownership_value: plan.expected_ownership_value.clone(),
                },
            )?)
        } else {
            None
        };
        if backend
            .list_machines()?
            .iter()
            .any(|machine| machine.id.eq_ignore_ascii_case(&plan.backup_machine_id))
        {
            bail!("SNAPSHOT_BACKUP_DELETE_INCOMPLETE: backup VM remains registered");
        }
        self.store().append_operation_event(
            &operation_id,
            "SIDE_EFFECT_OBSERVED",
            "snapshot_backup_delete_observed",
            &json!({
                "backup_id":backup_id,
                "backup_machine_id":plan.backup_machine_id,
                "machine_registered":false,
                "delete_progress":delete_progress,
            }),
            Some(&plan.plan_hash),
            Some("snapshot-backup-delete-observed"),
        )?;
        if plan.destination_root.exists() {
            backup_directory_size(&plan.destination_root)?;
            fs::remove_dir_all(&plan.destination_root).with_context(|| {
                format!(
                    "failed to remove owned backup directory {}",
                    plan.destination_root.display()
                )
            })?;
        }
        if plan.destination_root.exists() {
            bail!("SNAPSHOT_BACKUP_DELETE_INCOMPLETE: backup directory remains");
        }
        let before = self
            .store()
            .snapshot_backup(backup_id)?
            .ok_or_else(|| anyhow!("snapshot backup disappeared before tombstone"))?;
        let request_hash = content_hash(&json!({
            "project":project,
            "backup_id":backup_id,
            "confirm_plan":confirm_plan,
        }))?;
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "BACKUP_DELETED",
            request_hash: &request_hash,
            plan_hash: Some(&plan.plan_hash),
            before: &serde_json::to_value(&before)?,
            after: &json!({
                "backup_id":backup_id,
                "machine_registered":false,
                "destination_root_exists":false,
            }),
            changes: &json!({
                "deleted_backup_machine_id":plan.backup_machine_id,
                "deleted_destination_root":plan.destination_root,
                "reclaimed_bytes":plan.estimated_reclaimed_bytes,
            }),
            warnings: &json!([
                "the backup payload cannot be restored after this operation",
                "source branch, snapshot tombstone, backup row and receipts are preserved as audit evidence"
            ]),
            next_actions: &json!([]),
        })?;
        let backup = self.store().mark_snapshot_backup_deleted(
            backup_id,
            &plan.backup_manifest_sha256,
            &operation_id,
            &receipt.receipt_id,
        )?;
        self.store().append_operation_event(
            &operation_id,
            "DB_COMMITTED",
            "snapshot_backup_delete_committed",
            &json!({
                "backup_id":backup_id,
                "delete_receipt_id":receipt.receipt_id,
                "deleted_at":backup.deleted_at,
            }),
            Some(&plan.plan_hash),
            Some("snapshot-backup-delete-committed"),
        )?;
        Ok(SnapshotBackupDeleteReport {
            schema_version: 1,
            reclaimed_bytes: plan.estimated_reclaimed_bytes,
            plan,
            delete_progress,
            backup,
            receipt,
        })
    }

    pub fn resume_snapshot_operation(&self, source_operation_id: &str) -> Result<Value> {
        let recovery_operation_id = self.active_operation_id()?;
        let source = self
            .store()
            .operation(source_operation_id)?
            .ok_or_else(|| anyhow!("operation {source_operation_id:?} does not exist"))?;
        if !matches!(
            source.status,
            OperationStatus::Failed | OperationStatus::Interrupted
        ) {
            bail!(
                "operation {source_operation_id:?} cannot be recovered from status {}",
                source.status
            );
        }
        let supported = matches!(
            source.operation.as_str(),
            "snapshot.create"
                | "snapshot.checkout"
                | "snapshot.verify"
                | "snapshot.reconcile"
                | "snapshot.delete"
                | "branch.clone.snapshot"
                | "snapshot.backup.create"
                | "snapshot.backup.verify"
        );
        if !supported {
            bail!(
                "operation type {:?} is not a snapshot recovery operation",
                source.operation
            );
        }
        let events = self.store().operation_events(source_operation_id)?;
        let committed_checkpoint = events
            .iter()
            .find(|event| snapshot_recovery_commit_checkpoint(&event.checkpoint));
        let delete_tombstone = if source.operation == "snapshot.delete" {
            if let (Some(branch_id), Some(reference)) = (
                source.branch_id.as_deref(),
                source.request.get("reference").and_then(Value::as_str),
            ) {
                self.store()
                    .active_branch_instance(&source.project_id, branch_id)?
                    .map(|instance| {
                        self.store()
                            .resolve_snapshot_ref(&instance.branch_instance_id, reference)
                    })
                    .transpose()?
                    .filter(|snapshot| snapshot.availability == SnapshotAvailability::Deleted)
            } else {
                None
            }
        } else {
            None
        };
        let managed_snapshots = self
            .store()
            .managed_snapshots_created_by_operation(source_operation_id)?;
        let restored_materializations = self
            .store()
            .materializations_restored_by_operation(source_operation_id)?;
        let verified_materializations = self
            .store()
            .materializations_verified_by_operation(source_operation_id)?;
        let backups = self
            .store()
            .snapshot_backups_created_by_operation(source_operation_id)?;
        let durable_commit_exists = committed_checkpoint.is_some()
            || match source.operation.as_str() {
                "snapshot.create" => {
                    !managed_snapshots.is_empty()
                        && restored_materializations.iter().any(|materialization| {
                            materialization.origin == MaterializationOrigin::Capture
                        })
                }
                "snapshot.checkout" => restored_materializations
                    .iter()
                    .any(|value| value.origin == MaterializationOrigin::Checkout),
                "snapshot.verify" => verified_materializations
                    .iter()
                    .any(|value| value.verification_state == VerificationState::Verified),
                "snapshot.delete" => delete_tombstone.is_some(),
                "branch.clone.snapshot" => restored_materializations
                    .iter()
                    .any(|value| value.origin == MaterializationOrigin::Clone),
                "snapshot.backup.create" => !backups.is_empty(),
                "snapshot.reconcile" => committed_checkpoint.is_some(),
                "snapshot.backup.verify" => committed_checkpoint.is_some(),
                _ => false,
            };
        let durable_evidence = json!({
            "managed_snapshots":managed_snapshots,
            "materializations":restored_materializations,
            "materialization_verifications":verified_materializations,
            "backups":backups,
            "delete_tombstone":delete_tombstone,
            "committed_checkpoint":committed_checkpoint,
        });
        if durable_commit_exists {
            return self.finish_snapshot_recovery_decision(
                &recovery_operation_id,
                &source,
                "COMMITTED_FROM_DURABLE_EVIDENCE",
                &durable_evidence,
                &json!([]),
            );
        }

        let mut side_effect_requested = events
            .iter()
            .any(|event| event.event_type == "SIDE_EFFECT_REQUESTED");
        if source.operation == "branch.clone.snapshot" && side_effect_requested {
            let target_branch = required_request_string(&source.request, "target_branch")?;
            let target_directory = self
                .workspace()
                .join("state")
                .join("vms")
                .join(&source.project_id)
                .join("branches")
                .join(target_branch);
            let backend = self.connect_backend()?;
            let target_vm_absent = !backend
                .list_machines()?
                .iter()
                .any(|machine| machine.name.eq_ignore_ascii_case(target_branch));
            let anchor_side_effect = events.iter().any(|event| {
                matches!(
                    event.checkpoint.as_str(),
                    "branch_clone_anchor_requested"
                        | "branch_clone_anchor_observed"
                        | "branch_clone_anchor_committed"
                )
            });
            if target_vm_absent && !target_directory.exists() && !anchor_side_effect {
                side_effect_requested = false;
                self.store().append_operation_event(
                    &recovery_operation_id,
                    "RECOVERY_EVIDENCE",
                    "branch_clone_requested_but_not_started",
                    &json!({
                        "source_operation_id":source_operation_id,
                        "target_branch":target_branch,
                        "target_vm_absent":true,
                        "target_path_absent":true,
                    }),
                    None,
                    Some("branch-clone-no-side-effect-observed"),
                )?;
            }
        }
        if source.operation == "branch.clone.snapshot" && side_effect_requested {
            let source_branch = required_request_string(&source.request, "source_branch")?;
            let target_branch = required_request_string(&source.request, "target_branch")?;
            let committed_anchor = events
                .iter()
                .find(|event| event.checkpoint == "branch_clone_anchor_committed")
                .and_then(|event| event.payload.get("snapshot_uuid"))
                .and_then(Value::as_str)
                .and_then(|snapshot_uuid| {
                    managed_snapshots
                        .iter()
                        .find(|snapshot| snapshot.snapshot_uuid == snapshot_uuid)
                });
            let target_directory = self
                .workspace()
                .join("state")
                .join("vms")
                .join(&source.project_id)
                .join("branches")
                .join(target_branch);
            let backend = self.connect_backend()?;
            let target_vm_absent = !backend
                .list_machines()?
                .iter()
                .any(|machine| machine.name.eq_ignore_ascii_case(target_branch));
            if let Some(anchor) = committed_anchor
                && anchor.role == SnapshotRole::CloneAnchor
                && anchor.availability == SnapshotAvailability::Available
                && source
                    .request
                    .get("source_working")
                    .and_then(Value::as_bool)
                    == Some(true)
                && target_vm_absent
                && !target_directory.exists()
            {
                if let Some(incomplete) = self
                    .store()
                    .native_branch(&source.project_id, target_branch)?
                {
                    if incomplete.vm_uuid.is_some()
                        || !matches!(
                            incomplete.state,
                            NativeBranchState::Planned | NativeBranchState::Cloning
                        )
                    {
                        bail!(
                            "RECOVERY_EVIDENCE_CONFLICT: committed clone anchor has a non-empty target binding"
                        );
                    }
                    self.store().destroy_native_branch_record(
                        &source.project_id,
                        target_branch,
                        &recovery_operation_id,
                    )?;
                }
                if source
                    .request
                    .get("stop")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    self.stop_branch(&source.project_id, Some(source_branch), false)?;
                }
                let result =
                    self.branch_clone_from_snapshot(
                        &source.project_id,
                        source_branch,
                        Some(&anchor.snapshot_uuid),
                        false,
                        None,
                        target_branch,
                        serde_json::from_value(source.request.get("mode").cloned().ok_or_else(
                            || anyhow!("source clone operation has no persisted mode"),
                        )?)?,
                        !source
                            .request
                            .get("no_use")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    )?;
                return Ok(json!({
                    "schema_version":1,
                    "source_operation_id":source_operation_id,
                    "disposition":"RESTARTED_FROM_COMMITTED_CLONE_ANCHOR",
                    "anchor_snapshot_uuid":anchor.snapshot_uuid,
                    "anchor_side_effect_repeated":false,
                    "target_clone_restarted":true,
                    "result":result,
                }));
            }
        }
        if source.operation == "branch.clone.snapshot" && side_effect_requested {
            let source_branch = required_request_string(&source.request, "source_branch")?;
            let target_branch = required_request_string(&source.request, "target_branch")?;
            let observed = events
                .iter()
                .find(|event| event.checkpoint == "branch_clone_vbox_observed");
            let mut target = self
                .store()
                .native_branch(&source.project_id, target_branch)?;
            if let (Some(observed), Some(incomplete)) = (observed, target.as_ref())
                && incomplete.vm_uuid.is_none()
                && matches!(
                    incomplete.state,
                    NativeBranchState::Planned | NativeBranchState::Cloning
                )
            {
                let observed_vm_uuid = required_value_string(
                    &observed.payload,
                    "target_vm_uuid",
                    "clone observation",
                )?;
                let source_snapshot_uuid = required_value_string(
                    &observed.payload,
                    "source_snapshot_uuid",
                    "clone observation",
                )?;
                let target_root_medium_uuid = required_value_string(
                    &observed.payload,
                    "target_root_medium_uuid",
                    "clone observation",
                )?;
                let target_leaf_medium_uuid = required_value_string(
                    &observed.payload,
                    "target_leaf_medium_uuid",
                    "clone observation",
                )?;
                let target_mac_address = required_value_string(
                    &observed.payload,
                    "target_mac_address",
                    "clone observation",
                )?;
                let expected_target_attachments: Vec<StorageAttachment> =
                    serde_json::from_value(
                        observed
                            .payload
                            .get("target_attachments")
                            .cloned()
                            .ok_or_else(|| {
                                anyhow!(
                                    "RECOVERY_EVIDENCE_CONFLICT: clone observation omitted target attachments"
                                )
                            })?,
                    )?;
                let expected_target_fingerprint = observed
                    .payload
                    .get("target_fingerprints")
                    .and_then(|value| value.get("working"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        anyhow!(
                            "RECOVERY_EVIDENCE_CONFLICT: clone observation omitted target fingerprint"
                        )
                    })?;
                let expected_source_fingerprint = observed
                    .payload
                    .get("source_working_fingerprint")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        anyhow!(
                            "RECOVERY_EVIDENCE_CONFLICT: clone observation omitted source fingerprint"
                        )
                    })?;
                let backend = self.connect_backend()?;
                let registered = backend.list_machines()?.iter().any(|machine| {
                    machine.id == observed_vm_uuid
                        && machine.name.eq_ignore_ascii_case(target_branch)
                });
                let target_live = registered
                    .then(|| stable_live_tree(backend.as_ref(), observed_vm_uuid))
                    .transpose()?;
                let source_context =
                    self.snapshot_context(&source.project_id, Some(source_branch))?;
                let source_live = stable_live_tree(backend.as_ref(), &source_context.vm_uuid)?;
                let source_matches =
                    snapshot_fingerprints(&source_live)?.working == expected_source_fingerprint;
                let target_matches = target_live.as_ref().is_some_and(|live| {
                    live.machine_state.powered_off
                        && !live.machine_state.saved
                        && live.session_state_code == 1
                        && live.nodes.is_empty()
                        && live.current_snapshot_id.is_none()
                        && snapshot_fingerprints(live).is_ok_and(|fingerprints| {
                            fingerprints.working == expected_target_fingerprint
                        })
                        && verify_attachment_chains(
                            &expected_target_attachments,
                            &live.working_attachments,
                        )
                        .is_ok()
                });
                if registered && source_matches && target_matches {
                    self.store().set_native_branch_resources(
                        &source.project_id,
                        target_branch,
                        observed_vm_uuid,
                        &source_context.vm_uuid,
                        source_snapshot_uuid,
                        target_root_medium_uuid,
                        target_leaf_medium_uuid,
                        target_mac_address,
                    )?;
                    self.store().append_operation_event(
                        &recovery_operation_id,
                        "RECOVERY_COMMITTED",
                        "branch_clone_observed_resources_rebound",
                        &json!({
                            "source_operation_id":source_operation_id,
                            "target_branch":target_branch,
                            "target_vm_uuid":observed_vm_uuid,
                            "source_snapshot_uuid":source_snapshot_uuid,
                            "side_effect_repeated":false,
                        }),
                        Some(expected_target_fingerprint),
                        Some("branch-clone-observed-resources-rebound"),
                    )?;
                    target = self
                        .store()
                        .native_branch(&source.project_id, target_branch)?;
                }
            }
            let target_vm_uuid = target
                .as_ref()
                .and_then(|value| value.vm_uuid.as_deref())
                .map(str::to_owned);
            if let (Some(observed), Some(target), Some(target_vm_uuid)) =
                (observed, target, target_vm_uuid.as_deref())
            {
                let observed_vm_uuid = observed
                    .payload
                    .get("target_vm_uuid")
                    .and_then(Value::as_str);
                let source_snapshot_uuid = observed
                    .payload
                    .get("source_snapshot_uuid")
                    .and_then(Value::as_str);
                let source_instance_id = observed
                    .payload
                    .get("source_branch_instance_id")
                    .and_then(Value::as_str);
                let source_working_fingerprint = observed
                    .payload
                    .get("source_working_fingerprint")
                    .and_then(Value::as_str);
                let target_working_fingerprint = observed
                    .payload
                    .get("target_fingerprints")
                    .and_then(|value| value.get("working"))
                    .and_then(Value::as_str);
                let mode = observed.payload.get("mode").and_then(Value::as_str);
                let target_attachments = observed
                    .payload
                    .get("target_attachments")
                    .cloned()
                    .map(serde_json::from_value::<Vec<StorageAttachment>>)
                    .transpose()?;
                let source_attachments = observed
                    .payload
                    .get("source_attachments")
                    .cloned()
                    .map(serde_json::from_value::<Vec<StorageAttachment>>)
                    .transpose()?;
                let target_instance = self
                    .store()
                    .active_branch_instance(&source.project_id, target_branch)?;
                let source_context =
                    self.snapshot_context(&source.project_id, Some(source_branch))?;
                let backend = self.connect_backend()?;
                let target_registered = backend.list_machines()?.iter().any(|machine| {
                    machine.id == target_vm_uuid && machine.name.eq_ignore_ascii_case(target_branch)
                });
                let target_live = target_registered
                    .then(|| stable_live_tree(backend.as_ref(), target_vm_uuid))
                    .transpose()?;
                let source_live = stable_live_tree(backend.as_ref(), &source_context.vm_uuid)?;
                let source_live_fingerprints = snapshot_fingerprints(&source_live)?;
                let structural_match = match (
                    target_instance.as_ref(),
                    target_live.as_ref(),
                    target_attachments.as_ref(),
                    source_attachments.as_ref(),
                ) {
                    (Some(instance), Some(live), Some(expected_target), Some(_)) => {
                        observed_vm_uuid == Some(target_vm_uuid)
                            && source_instance_id
                                == Some(source_context.instance.branch_instance_id.as_str())
                            && source_snapshot_uuid == instance.source_base_snapshot_uuid.as_deref()
                            && source_snapshot_uuid == target.snapshot_uuid.as_deref()
                            && instance.vm_uuid.as_deref() == Some(target_vm_uuid)
                            && source_working_fingerprint
                                == Some(source_live_fingerprints.working.as_str())
                            && target_working_fingerprint
                                == Some(snapshot_fingerprints(live)?.working.as_str())
                            && live.machine.id == target_vm_uuid
                            && live.machine.name.eq_ignore_ascii_case(target_branch)
                            && live.machine_state.powered_off
                            && !live.machine_state.saved
                            && live.session_state_code == 1
                            && live.current_snapshot_id.is_none()
                            && live.nodes.is_empty()
                            && verify_attachment_chains(expected_target, &live.working_attachments)
                                .is_ok()
                    }
                    _ => false,
                };
                if structural_match {
                    let target_instance = target_instance.expect("matched target instance");
                    let source_snapshot_uuid =
                        source_snapshot_uuid.expect("matched source snapshot");
                    let source_snapshot = self
                        .store()
                        .managed_snapshot(source_snapshot_uuid)?
                        .filter(|snapshot| {
                            snapshot.branch_instance_id
                                == source_context.instance.branch_instance_id
                                && snapshot.availability == SnapshotAvailability::Available
                        })
                        .ok_or_else(|| {
                            anyhow!(
                                "RECOVERY_EVIDENCE_CONFLICT: clone source snapshot is no longer available"
                            )
                        })?;
                    if let Some(identity) = source_context.branch.agent_identity.as_ref() {
                        self.store().set_native_branch_agent_identity(
                            &source.project_id,
                            target_branch,
                            identity,
                        )?;
                    }
                    if let Some(kb_state) = source_context.branch.kb_state.as_ref() {
                        self.store().set_native_branch_kb_state(
                            &source.project_id,
                            target_branch,
                            kb_state,
                        )?;
                    }
                    self.store().set_native_branch_debug_state(
                        &source.project_id,
                        target_branch,
                        false,
                        None,
                    )?;
                    let clone_mode = match mode {
                        Some("linked") => "LINKED",
                        Some("full") => "FULL",
                        _ => {
                            bail!("RECOVERY_EVIDENCE_CONFLICT: clone observation has no valid mode")
                        }
                    };
                    let source_attachments =
                        source_attachments.expect("matched source attachments");
                    let target_attachments =
                        target_attachments.expect("matched target attachments");
                    let edge = self.store().record_branch_clone_edge(
                        &source_context.instance.branch_instance_id,
                        &target_instance.branch_instance_id,
                        source_snapshot_uuid,
                        clone_mode,
                        &serde_json::to_value(&source_attachments)?,
                        &serde_json::to_value(&target_attachments)?,
                        SNAPSHOT_POLICY_VERSION,
                        source_operation_id,
                    )?;
                    let target_fingerprints = snapshot_fingerprints(
                        target_live.as_ref().expect("matched target live tree"),
                    )?;
                    let captured_lifecycle = source_snapshot
                        .state_bundle
                        .get("state")
                        .and_then(Value::as_str)
                        .unwrap_or("READY");
                    let materialization =
                        self.store().append_materialization(NewMaterialization {
                            branch_instance_id: &target_instance.branch_instance_id,
                            snapshot_uuid: None,
                            source_snapshot_uuid: Some(source_snapshot_uuid),
                            origin: MaterializationOrigin::Clone,
                            verification_state: VerificationState::Pending,
                            captured_lifecycle: Some(captured_lifecycle),
                            restored_by_operation_id: Some(source_operation_id),
                            working_fingerprint: &target_fingerprints.working,
                        })?;
                    self.store().append_operation_event(
                        &recovery_operation_id,
                        "RECOVERY_COMMITTED",
                        "branch_clone_bound_recovery_committed",
                        &json!({
                            "source_operation_id":source_operation_id,
                            "target_branch_instance_id":target_instance.branch_instance_id,
                            "target_vm_uuid":target_vm_uuid,
                            "clone_edge":edge,
                            "materialization":materialization,
                            "live":target_live,
                        }),
                        Some(&target_fingerprints.working),
                        Some("branch-clone-bound-recovery-committed"),
                    )?;
                    return self.finish_snapshot_recovery_decision(
                        &recovery_operation_id,
                        &source,
                        "RECOVERED_CLONE_PENDING",
                        &json!({
                            "target_branch":target_branch,
                            "target_branch_instance_id":target_instance.branch_instance_id,
                            "target_vm_uuid":target_vm_uuid,
                            "clone_edge":edge,
                            "materialization":materialization,
                            "structural_match":true,
                        }),
                        &json!([format!(
                            "winbranch snapshot verify --branch {target_branch} --start-and-return --project {}",
                            source.project_id
                        )]),
                    );
                }
            }
        }
        if source.operation == "snapshot.backup.create" && side_effect_requested {
            let observed = events
                .iter()
                .find(|event| event.checkpoint == "snapshot_backup_full_clone_observed");
            let plan_event = events
                .iter()
                .find(|event| event.checkpoint == "snapshot_backup_destination_verified");
            if let (Some(observed), Some(plan_event)) = (observed, plan_event) {
                let plan = plan_event
                    .payload
                    .get("plan")
                    .ok_or_else(|| anyhow!("backup recovery plan evidence is missing"))?;
                let source_fingerprint =
                    required_value_string(plan, "source_fingerprint", "backup recovery plan")?;
                let source_snapshot_uuid =
                    required_value_string(plan, "source_snapshot_uuid", "backup recovery plan")?;
                let destination_failure_domain = required_value_string(
                    plan,
                    "destination_failure_domain",
                    "backup recovery plan",
                )?;
                let destination_root = manifest_path(plan, "destination_root")?;
                let settings_file = manifest_path(&observed.payload, "target_settings_file")?;
                if !settings_file.starts_with(&destination_root) {
                    bail!("BACKUP_MEDIA_ESCAPE: observed settings file escaped destination root");
                }
                let backup_machine_id = required_value_string(
                    &observed.payload,
                    "backup_machine_id",
                    "backup clone observation",
                )?;
                let backup_machine_name = required_value_string(
                    &observed.payload,
                    "backup_machine_name",
                    "backup clone observation",
                )?;
                let target_attachments: Vec<StorageAttachment> = serde_json::from_value(
                    observed
                        .payload
                        .get("target_attachments")
                        .cloned()
                        .ok_or_else(|| anyhow!("backup clone observation omitted attachments"))?,
                )?;
                let expected_target_fingerprint = observed
                    .payload
                    .get("target_fingerprints")
                    .and_then(|value| value.get("working"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("backup clone observation omitted fingerprint"))?;
                let context =
                    self.snapshot_context(&source.project_id, source.branch_id.as_deref())?;
                if context.instance.branch_instance_id
                    != required_value_string(
                        plan,
                        "source_branch_instance_id",
                        "backup recovery plan",
                    )?
                {
                    bail!("RECOVERY_EVIDENCE_CONFLICT: backup source branch instance changed");
                }
                let source_snapshot = self
                    .store()
                    .managed_snapshot(source_snapshot_uuid)?
                    .filter(|snapshot| {
                        snapshot.branch_instance_id == context.instance.branch_instance_id
                            && snapshot.availability == SnapshotAvailability::Available
                    })
                    .ok_or_else(|| {
                        anyhow!("RECOVERY_EVIDENCE_CONFLICT: backup source snapshot changed")
                    })?;
                let backend = self.connect_backend()?;
                let registered = backend.list_machines()?.iter().any(|machine| {
                    machine.id == backup_machine_id && machine.name == backup_machine_name
                });
                if !registered {
                    bail!("RECOVERY_EVIDENCE_CONFLICT: observed backup VM is not registered");
                }
                let backup_live = stable_unlocked_live_tree(
                    backend.as_ref(),
                    backup_machine_id,
                    Duration::from_secs(30),
                )?;
                if !backup_live.machine_state.powered_off
                    || backup_live.machine_state.saved
                    || snapshot_fingerprints(&backup_live)?.working != expected_target_fingerprint
                    || verify_attachment_chains(
                        &target_attachments,
                        &backup_live.working_attachments,
                    )
                    .is_err()
                {
                    bail!("RECOVERY_EVIDENCE_CONFLICT: observed backup VM changed");
                }
                let source_live = stable_live_tree(backend.as_ref(), &context.vm_uuid)?;
                if snapshot_fingerprints(&source_live)?.working != source_fingerprint {
                    bail!("BACKUP_SOURCE_CHANGED: source changed before backup recovery commit");
                }
                let payload_directory = destination_root.join("manifest");
                fs::create_dir_all(&payload_directory)?;
                let config_copy = payload_directory.join("backup-config.vbox");
                copy_file_with_retry(&settings_file, &config_copy, Duration::from_secs(30))?;
                fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&config_copy)?
                    .sync_all()?;
                let mut payload_files =
                    vec![backup_file_evidence(&destination_root, &config_copy)?];
                for attachment in &target_attachments {
                    if attachment.device_type != 3 {
                        continue;
                    }
                    for medium in &attachment.medium_chain {
                        let path = Path::new(&medium.location);
                        if !path.starts_with(&destination_root) {
                            bail!(
                                "BACKUP_MEDIA_ESCAPE: cloned medium {} escaped destination root {}",
                                path.display(),
                                destination_root.display()
                            );
                        }
                        payload_files.push(backup_file_evidence(&destination_root, path)?);
                    }
                }
                payload_files.sort_by(|left, right| {
                    left["relative_path"]
                        .as_str()
                        .cmp(&right["relative_path"].as_str())
                });
                payload_files
                    .dedup_by(|left, right| left["relative_path"] == right["relative_path"]);
                let manifest = json!({
                    "schema_version":1,
                    "project":source.project_id,
                    "source_branch_id":context.branch_id,
                    "source_branch_instance_id":context.instance.branch_instance_id,
                    "source_vm_uuid":context.vm_uuid,
                    "source_snapshot_uuid":source_snapshot.snapshot_uuid,
                    "source_fingerprint":source_fingerprint,
                    "failure_domain_contract":plan.get("failure_domain_contract"),
                    "source_volume_failure_domain":plan.get("source_volume_failure_domain"),
                    "destination_user_root":plan.get("destination_user_root"),
                    "destination_root":destination_root,
                    "destination_failure_domain":destination_failure_domain,
                    "destination_volume_failure_domain":plan.get("destination_volume_failure_domain"),
                    "physical_volume_separation":plan.get("physical_volume_separation"),
                    "backup_machine_id":backup_machine_id,
                    "backup_machine_name":backup_machine_name,
                    "backup_settings_file":settings_file,
                    "payload_files":payload_files,
                    "clone_recovery_evidence":observed.payload,
                });
                let backup = self.store().create_snapshot_backup(
                    &context.instance.branch_instance_id,
                    &source_snapshot.snapshot_uuid,
                    source_fingerprint,
                    destination_failure_domain,
                    &manifest,
                    source_operation_id,
                )?;
                self.store().append_operation_event(
                    &recovery_operation_id,
                    "RECOVERY_COMMITTED",
                    "snapshot_backup_observed_recovery_committed",
                    &json!({
                        "source_operation_id":source_operation_id,
                        "backup":backup,
                        "side_effect_repeated":false,
                    }),
                    Some(source_fingerprint),
                    Some("snapshot-backup-observed-recovery-committed"),
                )?;
                return self.finish_snapshot_recovery_decision(
                    &recovery_operation_id,
                    &source,
                    "RECOVERED_BACKUP_CREATED_UNVERIFIED",
                    &json!({
                        "backup":backup,
                        "backup_machine_id":backup_machine_id,
                        "destination_root":destination_root,
                        "side_effect_repeated":false,
                    }),
                    &json!([format!(
                        "winbranch snapshot backup verify {} --restore-drill --project {}",
                        backup.backup_id, source.project_id
                    )]),
                );
            }
        }
        if source.operation == "snapshot.backup.verify" && side_effect_requested {
            let backup_id = required_request_string(&source.request, "backup_id")?;
            if let Some(observed) = events
                .iter()
                .find(|event| event.checkpoint == "snapshot_backup_restore_drill_observed")
                && observed.payload.get("backup_id").and_then(Value::as_str) == Some(backup_id)
                && let Some(restore_drill) = observed.payload.get("restore_drill")
            {
                let stored = self
                    .store()
                    .snapshot_backup(backup_id)?
                    .ok_or_else(|| anyhow!("snapshot backup {backup_id:?} does not exist"))?;
                let backup = self.store().verify_snapshot_backup(
                    backup_id,
                    &stored.manifest,
                    Some(restore_drill),
                )?;
                self.store().append_operation_event(
                    &recovery_operation_id,
                    "RECOVERY_COMMITTED",
                    "snapshot_backup_restore_drill_recovery_committed",
                    &json!({
                        "source_operation_id":source_operation_id,
                        "backup":backup,
                        "restore_drill":restore_drill,
                        "side_effect_repeated":false,
                    }),
                    Some(&stored.source_fingerprint),
                    Some("snapshot-backup-restore-drill-recovery-committed"),
                )?;
                return self.finish_snapshot_recovery_decision(
                    &recovery_operation_id,
                    &source,
                    "RECOVERED_BACKUP_RESTORE_DRILL",
                    &json!({
                        "backup":backup,
                        "restore_drill":restore_drill,
                        "side_effect_repeated":false,
                    }),
                    &json!([]),
                );
            }
        }
        if source.operation == "snapshot.create" && side_effect_requested {
            let context = self.snapshot_context(&source.project_id, source.branch_id.as_deref())?;
            let backend = self.connect_backend()?;
            let live = stable_live_tree(backend.as_ref(), &context.vm_uuid)?;
            let fingerprints = snapshot_fingerprints(&live)?;
            let intent_working = events
                .iter()
                .find(|event| event.checkpoint == "snapshot_create_intent")
                .and_then(|event| event.payload.get("before_fingerprints"))
                .and_then(|value| value.get("working"))
                .and_then(Value::as_str);
            let marker_exists = live.nodes.iter().any(|node| {
                serde_json::from_str::<SnapshotMarker>(&node.description)
                    .is_ok_and(|marker| marker.operation_id == source_operation_id)
            });
            if !marker_exists && intent_working == Some(fingerprints.working.as_str()) {
                side_effect_requested = false;
                self.store().append_operation_event(
                    &recovery_operation_id,
                    "RECOVERY_EVIDENCE",
                    "snapshot_create_requested_but_not_started",
                    &json!({
                        "source_operation_id":source_operation_id,
                        "before_fingerprint":intent_working,
                        "live_fingerprint":fingerprints.working.clone(),
                        "matching_marker_absent":true,
                    }),
                    Some(&fingerprints.working),
                    Some("snapshot-create-no-side-effect-observed"),
                )?;
            }
        }
        if source.operation == "snapshot.checkout" && side_effect_requested {
            let context = self.snapshot_context(&source.project_id, source.branch_id.as_deref())?;
            let target = self.store().resolve_snapshot_ref(
                &context.instance.branch_instance_id,
                required_request_string(&source.request, "reference")?,
            )?;
            let observed = events
                .iter()
                .find(|event| event.checkpoint == "snapshot_checkout_restore_observed");
            if let Some(observed) = observed {
                let backend = self.connect_backend()?;
                let live = stable_live_tree(backend.as_ref(), &context.vm_uuid)?;
                let fingerprints = snapshot_fingerprints(&live)?;
                let observed_working = observed
                    .payload
                    .get("after_fingerprints")
                    .and_then(|value| value.get("working"))
                    .and_then(Value::as_str);
                let expected_attachments: Vec<StorageAttachment> =
                    serde_json::from_value(target.attachment_chains.clone())?;
                let structural_match = live.current_snapshot_id.as_deref()
                    == Some(target.snapshot_uuid.as_str())
                    && !live.current_state_modified
                    && live.machine_state.powered_off
                    && !live.machine_state.saved
                    && observed_working == Some(fingerprints.working.as_str())
                    && verify_attachment_roots(&expected_attachments, &live.working_attachments)
                        .is_ok();
                if structural_match {
                    self.isolate_snapshot_transport(
                        &source.project_id,
                        &context,
                        backend.as_ref(),
                    )?;
                    let captured_lifecycle = target
                        .state_bundle
                        .get("state")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            anyhow!("snapshot state bundle has no captured lifecycle")
                        })?;
                    let materialization =
                        self.store().append_materialization(NewMaterialization {
                            branch_instance_id: &context.instance.branch_instance_id,
                            snapshot_uuid: Some(&target.snapshot_uuid),
                            source_snapshot_uuid: None,
                            origin: MaterializationOrigin::Checkout,
                            verification_state: VerificationState::Pending,
                            captured_lifecycle: Some(captured_lifecycle),
                            restored_by_operation_id: Some(source_operation_id),
                            working_fingerprint: &fingerprints.working,
                        })?;
                    return self.finish_snapshot_recovery_decision(
                        &recovery_operation_id,
                        &source,
                        "RECOVERED_CHECKOUT_PENDING",
                        &json!({
                            "target":target,
                            "materialization":materialization,
                            "live":live,
                            "transport":"DISABLED_UNTRUSTED",
                        }),
                        &json!([format!(
                            "winbranch snapshot verify --branch {} --project {}",
                            context.branch_id, source.project_id
                        )]),
                    );
                }
            }
        }
        if source.operation == "snapshot.delete" && side_effect_requested {
            let context = self.snapshot_context(&source.project_id, source.branch_id.as_deref())?;
            let target = self.store().resolve_snapshot_ref(
                &context.instance.branch_instance_id,
                required_request_string(&source.request, "reference")?,
            )?;
            let intent = events
                .iter()
                .find(|event| event.checkpoint == "snapshot_delete_plan_verified");
            let observed = events
                .iter()
                .find(|event| event.checkpoint == "snapshot_delete_vbox_observed");
            if let (Some(intent), Some(observed)) = (intent, observed) {
                let backend = self.connect_backend()?;
                let live = stable_live_tree(backend.as_ref(), &context.vm_uuid)?;
                let fingerprints = snapshot_fingerprints(&live)?;
                let planned_target = intent
                    .payload
                    .get("target")
                    .and_then(|value| value.get("snapshot_uuid"))
                    .and_then(Value::as_str);
                let observed_working = observed
                    .payload
                    .get("after_fingerprints")
                    .and_then(|value| value.get("working"))
                    .and_then(Value::as_str);
                if planned_target == Some(target.snapshot_uuid.as_str())
                    && observed_working == Some(fingerprints.working.as_str())
                    && !live
                        .nodes
                        .iter()
                        .any(|node| node.snapshot_id == target.snapshot_uuid)
                {
                    let decision = self.finish_snapshot_recovery_decision(
                        &recovery_operation_id,
                        &source,
                        "RECOVERED_DELETE_TOMBSTONE",
                        &json!({
                            "target_snapshot_uuid":target.snapshot_uuid,
                            "intent":intent,
                            "observed":observed,
                            "live":live,
                        }),
                        &json!([]),
                    )?;
                    let receipt_id = decision
                        .get("receipt")
                        .and_then(|value| value.get("receipt_id"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow!("recovery decision omitted receipt ID"))?;
                    self.store().set_snapshot_availability(
                        &target.snapshot_uuid,
                        SnapshotAvailability::Deleted,
                        Some(receipt_id),
                    )?;
                    return Ok(json!({
                        "decision":decision,
                        "snapshot":self.store().managed_snapshot(&target.snapshot_uuid)?,
                    }));
                }
            }
        }
        if source.operation == "snapshot.create" && side_effect_requested {
            let reconcile =
                self.snapshot_reconcile(&source.project_id, source.branch_id.as_deref())?;
            if reconcile.recovery.as_ref().is_some_and(|recovery| {
                recovery.get("source_operation_id").and_then(Value::as_str)
                    == Some(source_operation_id)
            }) {
                return self.finish_snapshot_recovery_decision(
                    &recovery_operation_id,
                    &source,
                    "RECOVERED_CREATE_BIND",
                    &serde_json::to_value(&reconcile)?,
                    &json!([]),
                );
            }
        }

        if !side_effect_requested {
            let result = match source.operation.as_str() {
                "snapshot.create" => serde_json::to_value(
                    self.snapshot_create(
                        &source.project_id,
                        source
                            .request
                            .get("branch")
                            .and_then(Value::as_str)
                            .or(source.branch_id.as_deref()),
                        required_request_string(&source.request, "name")?,
                        source.request.get("description").and_then(Value::as_str),
                    )?,
                )?,
                "snapshot.checkout" => serde_json::to_value(
                    self.snapshot_checkout(
                        &source.project_id,
                        source
                            .request
                            .get("branch")
                            .and_then(Value::as_str)
                            .or(source.branch_id.as_deref()),
                        required_request_string(&source.request, "reference")?,
                        source
                            .request
                            .get("preserve_current_as")
                            .and_then(Value::as_str),
                        source
                            .request
                            .get("discard_working_state")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        source.request.get("confirm_plan").and_then(Value::as_str),
                    )?,
                )?,
                "snapshot.verify" => serde_json::to_value(
                    self.snapshot_verify(
                        &source.project_id,
                        source
                            .request
                            .get("branch")
                            .and_then(Value::as_str)
                            .or(source.branch_id.as_deref()),
                        source
                            .request
                            .get("start_and_return")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    )?,
                )?,
                "snapshot.reconcile" => serde_json::to_value(
                    self.snapshot_reconcile(
                        &source.project_id,
                        source
                            .request
                            .get("branch")
                            .and_then(Value::as_str)
                            .or(source.branch_id.as_deref()),
                    )?,
                )?,
                "snapshot.delete" => serde_json::to_value(
                    self.snapshot_delete(
                        &source.project_id,
                        source
                            .request
                            .get("branch")
                            .and_then(Value::as_str)
                            .or(source.branch_id.as_deref()),
                        required_request_string(&source.request, "reference")?,
                        required_request_string(&source.request, "confirm_plan")?,
                    )?,
                )?,
                "branch.clone.snapshot" => {
                    let source_branch = required_request_string(&source.request, "source_branch")?;
                    let target_branch = required_request_string(&source.request, "target_branch")?;
                    if events
                        .iter()
                        .any(|event| event.checkpoint == "branch_clone_plan")
                        && let Some(incomplete) = self
                            .store()
                            .native_branch(&source.project_id, target_branch)?
                        && incomplete.vm_uuid.is_none()
                        && matches!(
                            incomplete.state,
                            NativeBranchState::Planned | NativeBranchState::Cloning
                        )
                    {
                        self.store().destroy_native_branch_record(
                            &source.project_id,
                            target_branch,
                            &recovery_operation_id,
                        )?;
                    }
                    if source
                        .request
                        .get("stop")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        self.stop_branch(&source.project_id, Some(source_branch), false)?;
                    }
                    serde_json::to_value(
                        self.branch_clone_from_snapshot(
                            &source.project_id,
                            source_branch,
                            source
                                .request
                                .get("source_snapshot")
                                .and_then(Value::as_str),
                            source
                                .request
                                .get("source_working")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                            source.request.get("checkpoint").and_then(Value::as_str),
                            target_branch,
                            serde_json::from_value(
                                source.request.get("mode").cloned().ok_or_else(|| {
                                    anyhow!("source clone operation has no persisted mode")
                                })?,
                            )?,
                            !source
                                .request
                                .get("no_use")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                        )?,
                    )?
                }
                "snapshot.backup.create" => serde_json::to_value(
                    self.snapshot_backup_create(
                        &source.project_id,
                        source
                            .request
                            .get("branch")
                            .and_then(Value::as_str)
                            .or(source.branch_id.as_deref()),
                        required_request_string(&source.request, "reference")?,
                        Path::new(required_request_string(&source.request, "destination")?),
                    )?,
                )?,
                "snapshot.backup.verify" => serde_json::to_value(
                    self.snapshot_backup_verify(
                        &source.project_id,
                        required_request_string(&source.request, "backup_id")?,
                        source
                            .request
                            .get("restore_drill")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    )?,
                )?,
                _ => unreachable!("supported operation matched above"),
            };
            return Ok(json!({
                "schema_version":1,
                "source_operation_id":source_operation_id,
                "disposition":"RESTARTED_BEFORE_SIDE_EFFECT",
                "side_effect_repeated":false,
                "result":result,
            }));
        }

        self.finish_snapshot_recovery_decision(
            &recovery_operation_id,
            &source,
            "QUARANTINED_MANUAL_ACTION",
            &json!({
                "events":events,
                "durable_evidence":durable_evidence,
                "reason":"a side effect was requested but live/durable evidence was insufficient for an idempotent commit",
            }),
            &json!([
                format!("winbranch operation show {source_operation_id}"),
                format!("winbranch snapshot reconcile --branch {} --project {}",source.branch_id.as_deref().unwrap_or("<branch>"),source.project_id),
                "preserve the VM, snapshot tree, target path and operation journal before manual intervention",
            ]),
        )
    }

    fn finish_snapshot_recovery_decision(
        &self,
        recovery_operation_id: &str,
        source: &winbranch_state::OperationRecord,
        disposition: &str,
        evidence: &Value,
        next_actions: &Value,
    ) -> Result<Value> {
        let request_hash = content_hash(&json!({
            "source_operation_id":source.operation_id,
            "source_request":source.request,
            "disposition":disposition,
        }))?;
        let receipt = self.store().create_operation_receipt(NewOperationReceipt {
            operation_id: recovery_operation_id,
            outcome: if disposition.starts_with("QUARANTINED") {
                "NEEDS_USER_ACTION"
            } else {
                "SUCCEEDED"
            },
            subject_status: disposition,
            request_hash: &request_hash,
            plan_hash: None,
            before: &serde_json::to_value(source)?,
            after: evidence,
            changes: &json!({"side_effect_repeated":false}),
            warnings: &json!([]),
            next_actions,
        })?;
        Ok(json!({
            "schema_version":1,
            "source_operation_id":source.operation_id,
            "source_operation":source.operation,
            "disposition":disposition,
            "side_effect_repeated":false,
            "evidence":evidence,
            "next_actions":next_actions,
            "receipt":receipt,
        }))
    }

    pub fn ensure_branch_materialization_verified(
        &self,
        project: &str,
        branch_id: &str,
    ) -> Result<()> {
        if let Ok(operation_id) = self.active_operation_id()
            && let Some(operation) = self.store().operation(&operation_id)?
        {
            let direct_verify_context = matches!(
                operation.operation.as_str(),
                "snapshot.verify" | "snapshot.reconcile" | "snapshot.test"
            );
            let resumed_verify_context = if operation.operation == "operation.resume" {
                operation
                    .request
                    .get("source_operation_id")
                    .and_then(Value::as_str)
                    .map(|source_id| self.store().operation(source_id))
                    .transpose()?
                    .flatten()
                    .is_some_and(|source| {
                        matches!(
                            source.operation.as_str(),
                            "snapshot.verify" | "snapshot.reconcile" | "snapshot.test"
                        )
                    })
            } else {
                false
            };
            if direct_verify_context || resumed_verify_context {
                return Ok(());
            }
        }
        let Some(instance) = self.store().active_branch_instance(project, branch_id)? else {
            return Ok(());
        };
        let Some(materialization) = self
            .store()
            .current_materialization(&instance.branch_instance_id)?
        else {
            return Ok(());
        };
        if materialization.verification_state != VerificationState::Verified {
            bail!(
                "MATERIALIZATION_{}: branch guest operations are blocked; run `winbranch snapshot verify --branch {} --project {}` or reconcile drift first",
                materialization.verification_state,
                branch_id,
                project
            );
        }
        Ok(())
    }

    fn snapshot_context(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<SnapshotContext> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self.native_branch_with_project_hint(project, &branch_id)?;
        let instance = self
            .store()
            .ensure_active_branch_instance(project, &branch_id, None)?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} has no VM UUID"))?;
        self.store().bind_branch_instance_machine(
            &instance.branch_instance_id,
            &vm_uuid,
            branch
                .snapshot_uuid
                .as_deref()
                .ok_or_else(|| anyhow!("branch source base snapshot UUID is missing"))?,
        )?;
        Ok(SnapshotContext {
            branch_id,
            branch,
            instance,
            vm_uuid,
        })
    }

    fn recoverable_snapshot_create(
        &self,
        context: &SnapshotContext,
        node: &BranchSnapshotNode,
    ) -> Result<Option<RecoverableSnapshotCreate>> {
        let Ok(marker) = serde_json::from_str::<SnapshotMarker>(&node.description) else {
            return Ok(None);
        };
        if marker.contract != SNAPSHOT_CONTRACT
            || marker.branch_instance_id != context.instance.branch_instance_id
            || marker.vm_uuid != context.vm_uuid
            || marker.recipe_hash != context.branch.recipe_hash
        {
            return Ok(None);
        }
        let Some(operation) = self.store().operation(&marker.operation_id)? else {
            return Ok(None);
        };
        if operation.operation != "snapshot.create"
            || operation.project_id != context.instance.project_id
            || operation.branch_id.as_deref() != Some(context.branch_id.as_str())
            || !matches!(
                operation.status,
                OperationStatus::Failed | OperationStatus::Interrupted
            )
            || operation.request.get("name").and_then(Value::as_str) != Some(node.name.as_str())
        {
            return Ok(None);
        }
        let events = self.store().operation_events(&operation.operation_id)?;
        if events
            .iter()
            .any(|event| event.checkpoint == "snapshot_create_db_committed")
            || !events
                .iter()
                .any(|event| event.checkpoint == "snapshot_create_vbox_requested")
        {
            return Ok(None);
        }
        let Some(intent) = events
            .iter()
            .find(|event| event.checkpoint == "snapshot_create_intent")
        else {
            return Ok(None);
        };
        let expected_parent = intent
            .payload
            .get("expected_parent")
            .and_then(Value::as_str);
        if expected_parent != node.parent_snapshot_id.as_deref() || node.online {
            return Ok(None);
        }
        let Some(state_bundle) = intent.payload.get("state_bundle").cloned() else {
            return Ok(None);
        };
        Ok(Some(RecoverableSnapshotCreate {
            source_operation_id: operation.operation_id,
            node: node.clone(),
            state_bundle,
            description: operation
                .request
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned),
        }))
    }

    fn ensure_snapshot_mutation_allowed(&self, context: &SnapshotContext) -> Result<()> {
        self.ensure_snapshot_checkout_allowed(context)?;
        self.ensure_branch_materialization_verified(
            &context.instance.project_id,
            &context.branch_id,
        )
    }

    fn ensure_snapshot_checkout_allowed(&self, context: &SnapshotContext) -> Result<()> {
        if !matches!(
            context.branch.state,
            NativeBranchState::Ready
                | NativeBranchState::Failed
                | NativeBranchState::NeedsUserAction
        ) {
            bail!(
                "SNAPSHOT_LIFECYCLE_UNSTABLE: snapshot mutation requires READY, FAILED, or NEEDS_USER_ACTION; got {}",
                context.branch.state
            );
        }
        Ok(())
    }

    fn ensure_live_mutation_safe(
        &self,
        context: &SnapshotContext,
        live: &SnapshotTreeReport,
        fingerprints: &SnapshotFingerprints,
        allow_managed_working_changes: bool,
    ) -> Result<()> {
        if live.machine.id != context.vm_uuid {
            bail!("VM_IDENTITY_DRIFT: live VM UUID differs from stored branch VM");
        }
        if !live.machine_state.powered_off || live.machine_state.saved {
            bail!("COLD_POINT_REQUIRED: snapshot mutation requires PoweredOff/non-Saved state");
        }
        let stored = self
            .store()
            .managed_snapshots(&context.instance.branch_instance_id)?;
        let materialization = self
            .store()
            .current_materialization(&context.instance.branch_instance_id)?;
        let previous = self
            .store()
            .last_snapshot_observation(&context.instance.branch_instance_id)?;
        let (classification, drift) = compare_stored_live(
            &context.instance,
            &stored,
            live,
            materialization.as_ref(),
            previous.as_ref(),
        );
        let managed_working_change = allow_managed_working_changes
            && classification == ReconcileClassification::DriftedExternal
            && live.current_state_modified
            && drift
                .iter()
                .all(|entry| entry.classification == ReconcileClassification::DriftedExternal)
            && materialization.as_ref().is_some_and(|materialization| {
                materialization.verification_state == VerificationState::Verified
                    && live.current_snapshot_id == materialization.snapshot_uuid
            });
        if classification != ReconcileClassification::Matched
            && !managed_working_change
            && !(stored.is_empty() && live.nodes.is_empty())
        {
            bail!(
                "SNAPSHOT_DRIFT: live snapshot state is {classification}; reconcile before mutation: {drift:?}"
            );
        }
        if let Some(materialization) = materialization
            && materialization.verification_state == VerificationState::Verified
            && effective_materialization_working_fingerprint(&materialization)
                != fingerprints.working
            && !managed_working_change
        {
            bail!("MATERIALIZATION_DRIFT: live working fingerprint differs from verified head");
        }
        Ok(())
    }

    fn isolate_snapshot_transport(
        &self,
        project: &str,
        context: &SnapshotContext,
        backend: &dyn HypervisorBackend,
    ) -> Result<()> {
        let serial = backend.serial_port_state(&context.vm_uuid)?;
        if serial.enabled {
            backend.configure_serial_pipe(&context.vm_uuid, false, "")?;
        }
        for redirect in backend.nat_redirects(&context.vm_uuid)? {
            backend.configure_nat_redirect(&context.vm_uuid, &redirect, false)?;
        }
        let isolated_serial = backend.serial_port_state(&context.vm_uuid)?;
        let isolated_redirects = backend.nat_redirects(&context.vm_uuid)?;
        if isolated_serial.enabled || !isolated_redirects.is_empty() {
            bail!("SNAPSHOT_TRANSPORT_NOT_ISOLATED: failed to disable restored UART/NAT state");
        }
        self.store()
            .set_native_branch_debug_state(project, &context.branch_id, false, None)?;
        if let Some(transport) = self
            .store()
            .branch_agent_transport(project, &context.branch_id)?
        {
            self.store().set_branch_agent_transport(
                project,
                &context.branch_id,
                false,
                &transport.host_ip,
                transport.host_port,
                transport.guest_port,
                &transport.nat_rule_name,
                &transport.firewall_rule_name,
                &transport.token_credential_id,
                transport.encrypted,
                &transport.tls_server_name,
                &transport.ca_certificate_sha256,
                &transport.client_certificate_sha256,
            )?;
        }
        Ok(())
    }

    fn record_materialization_retry(
        &self,
        context: &SnapshotContext,
        materialization: &MaterializationRecord,
        operation_id: &str,
        phase: &str,
        error: &anyhow::Error,
    ) -> Result<()> {
        if materialization.verification_state != VerificationState::Pending {
            return Ok(());
        }
        let next_action = format!(
            "winbranch snapshot verify --branch {} --project {} --start-and-return",
            context.branch_id, context.instance.project_id
        );
        let evidence = json!({
            "phase":phase,
            "error":format!("{error:#}"),
            "retryable":true,
            "materialization_state":"PENDING",
            "next_actions":[next_action],
        });
        let pending = self.store().verify_materialization(
            &context.instance.branch_instance_id,
            &materialization.materialization_id,
            VerificationState::Pending,
            &evidence,
            Some(operation_id),
        )?;
        self.store().append_operation_event(
            operation_id,
            "RETRYABLE",
            "snapshot_materialization_retry_pending",
            &json!({"materialization":pending,"evidence":evidence}),
            None,
            Some(&format!(
                "snapshot-verify-retry-{}-{phase}",
                materialization.materialization_id
            )),
        )?;
        Ok(())
    }

    fn record_materialization_drift(
        &self,
        context: &SnapshotContext,
        materialization: &MaterializationRecord,
        operation_id: &str,
        phase: &str,
        evidence: &Value,
    ) -> Result<()> {
        let drift_evidence = json!({
            "phase":phase,
            "branch_instance_id":context.instance.branch_instance_id,
            "materialization_id":materialization.materialization_id,
            "evidence":evidence,
            "next_action":format!(
                "winbranch snapshot reconcile --branch {} --project {}",
                context.branch_id, context.instance.project_id
            ),
        });
        let drifted = self.store().verify_materialization(
            &context.instance.branch_instance_id,
            &materialization.materialization_id,
            VerificationState::Drifted,
            &drift_evidence,
            Some(operation_id),
        )?;
        self.store().append_operation_event(
            operation_id,
            "DRIFTED",
            "snapshot_materialization_drifted",
            &json!({"materialization":drifted,"evidence":drift_evidence}),
            None,
            Some(&format!(
                "snapshot-verify-drift-{}-{phase}",
                materialization.materialization_id
            )),
        )?;
        Ok(())
    }

    fn verify_materialization_structure(
        &self,
        context: &SnapshotContext,
        materialization: &MaterializationRecord,
        live: &SnapshotTreeReport,
        allow_verified_boot_changes: bool,
    ) -> Result<Value> {
        if live.machine.id != context.vm_uuid
            || !live.machine_state.powered_off
            || live.machine_state.saved
            || live.session_state_code != 1
            || (!allow_verified_boot_changes && live.current_state_modified)
        {
            bail!(
                "MATERIALIZATION_DRIFT: VM identity/power/session/modified state does not match cold verification contract"
            );
        }
        if materialization.origin == MaterializationOrigin::Clone {
            if materialization.branch_instance_id != context.instance.branch_instance_id
                || materialization.snapshot_uuid.is_some()
                || materialization.source_snapshot_uuid.is_none()
                || live.current_snapshot_id.is_some()
                || !live.nodes.is_empty()
            {
                bail!(
                    "MATERIALIZATION_DRIFT: cloned branch must have an empty local snapshot tree and an immutable source snapshot UUID"
                );
            }
            if live.machine.name != context.branch.clone_name
                || context.instance.vm_uuid.as_deref() != Some(context.vm_uuid.as_str())
                || context.instance.base_id != context.branch.base_id
                || context.instance.recipe_hash != context.branch.recipe_hash
            {
                bail!(
                    "MATERIALIZATION_DRIFT: clone target VM/name/base/recipe ownership does not match durable branch state"
                );
            }
            let source_snapshot_uuid = materialization
                .source_snapshot_uuid
                .as_deref()
                .expect("clone source UUID was validated");
            let edge = self
                .store()
                .branch_clone_edge_for_target(&context.instance.branch_instance_id)?
                .ok_or_else(|| {
                    anyhow!("MATERIALIZATION_DRIFT: clone target has no durable source/target edge")
                })?;
            if edge.target_branch_instance_id != context.instance.branch_instance_id
                || edge.source_snapshot_uuid != source_snapshot_uuid
                || edge.policy_version != SNAPSHOT_POLICY_VERSION
                || !matches!(
                    (edge.clone_mode.as_str(), edge.dependency_state.as_str()),
                    ("LINKED", "ACTIVE") | ("FULL", "RELEASED")
                )
            {
                bail!(
                    "MATERIALIZATION_DRIFT: clone edge target/source/policy/dependency state does not match the materialization"
                );
            }
            let source_instance = self
                .store()
                .branch_instance(&edge.source_branch_instance_id)?
                .ok_or_else(|| {
                    anyhow!("MATERIALIZATION_DRIFT: clone source branch instance is missing")
                })?;
            let source_snapshot = self
                .store()
                .managed_snapshot(source_snapshot_uuid)?
                .filter(|snapshot| {
                    snapshot.branch_instance_id == source_instance.branch_instance_id
                        && snapshot.availability == SnapshotAvailability::Available
                })
                .ok_or_else(|| {
                    anyhow!(
                        "MATERIALIZATION_DRIFT: clone source snapshot is missing, unavailable or owned by another branch"
                    )
                })?;
            if source_instance.base_id != context.instance.base_id
                || source_instance.recipe_hash != context.instance.recipe_hash
                || source_snapshot
                    .state_bundle
                    .get("base_id")
                    .and_then(Value::as_str)
                    != Some(context.instance.base_id.as_str())
                || source_snapshot
                    .state_bundle
                    .get("recipe_hash")
                    .and_then(Value::as_str)
                    != Some(context.instance.recipe_hash.as_str())
                || source_snapshot
                    .state_bundle
                    .get("branch_instance_id")
                    .and_then(Value::as_str)
                    != Some(source_instance.branch_instance_id.as_str())
            {
                bail!(
                    "MATERIALIZATION_DRIFT: clone source base/recipe/ownership provenance does not match the target"
                );
            }
            let expected_target: Vec<StorageAttachment> = serde_json::from_value(
                edge.target_chain.clone(),
            )
            .context("MATERIALIZATION_DRIFT: durable clone target attachment chain is invalid")?;
            let source_chain: Vec<StorageAttachment> = serde_json::from_value(
                edge.source_chain.clone(),
            )
            .context("MATERIALIZATION_DRIFT: durable clone source attachment chain is invalid")?;
            verify_attachment_chains(&expected_target, &live.working_attachments)?;
            verify_clone_medium_relationship(
                &edge.clone_mode,
                &source_chain,
                &live.working_attachments,
            )?;
            let fingerprints = snapshot_fingerprints(live)?;
            if !allow_verified_boot_changes
                && fingerprints.working != materialization.working_fingerprint
            {
                bail!(
                    "MATERIALIZATION_DRIFT: clone target working fingerprint changed before verification"
                );
            }
            return Ok(json!({
                "branch_instance_id":context.instance.branch_instance_id,
                "vm_uuid":context.vm_uuid,
                "source_snapshot_uuid":materialization.source_snapshot_uuid,
                "recipe_hash":context.branch.recipe_hash,
                "base_id":context.branch.base_id,
                "clone_edge_id":edge.clone_edge_id,
                "clone_mode":edge.clone_mode,
                "clone_policy_version":edge.policy_version,
                "source_branch_instance_id":source_instance.branch_instance_id,
                "target_attachment_chain_verified":true,
                "source_medium_relationship_verified":true,
                "clone_target_storage_verified":true,
            }));
        }
        if live.current_snapshot_id != materialization.snapshot_uuid {
            bail!(
                "MATERIALIZATION_DRIFT: live current snapshot {:?} differs from expected {:?}",
                live.current_snapshot_id,
                materialization.snapshot_uuid
            );
        }
        let snapshot = materialization
            .snapshot_uuid
            .as_deref()
            .map(|uuid| self.store().managed_snapshot(uuid))
            .transpose()?
            .flatten()
            .ok_or_else(|| anyhow!("materialization does not reference a managed snapshot"))?;
        if snapshot.branch_instance_id != context.instance.branch_instance_id
            || snapshot.vm_uuid != context.vm_uuid
        {
            bail!("MATERIALIZATION_DRIFT: snapshot ownership/VM identity mismatch");
        }
        let expected: Vec<StorageAttachment> =
            serde_json::from_value(snapshot.attachment_chains.clone())?;
        verify_attachment_roots(&expected, &live.working_attachments)?;
        Ok(json!({
            "snapshot_uuid":snapshot.snapshot_uuid,
            "branch_instance_id":snapshot.branch_instance_id,
            "vm_uuid":snapshot.vm_uuid,
            "recipe_hash":context.branch.recipe_hash,
            "base_id":context.branch.base_id,
            "attachment_roots_verified":true,
        }))
    }

    fn verify_snapshot_test_target(
        &self,
        backend: &dyn HypervisorBackend,
        project: &str,
        branch_id: &str,
        operation_id: &str,
    ) -> Result<Value> {
        let context = self.snapshot_context(project, Some(branch_id))?;
        let materialization = self
            .store()
            .current_materialization(&context.instance.branch_instance_id)?
            .ok_or_else(|| anyhow!("snapshot test target has no materialization"))?;
        if materialization.verification_state != VerificationState::Pending {
            bail!(
                "snapshot test target materialization must be PENDING, got {}",
                materialization.verification_state
            );
        }
        let before = stable_live_tree(backend, &context.vm_uuid)?;
        let before_fingerprints = snapshot_fingerprints(&before)?;
        let structural =
            self.verify_materialization_structure(&context, &materialization, &before, false)?;
        let serial_before = backend.serial_port_state(&context.vm_uuid)?;
        let redirects_before = backend.nat_redirects(&context.vm_uuid)?;
        if serial_before.enabled || !redirects_before.is_empty() {
            bail!(
                "SNAPSHOT_TEST_TARGET_NOT_ISOLATED: UART or NAT redirect is enabled on ephemeral target"
            );
        }
        self.store().append_operation_event(
            operation_id,
            "SIDE_EFFECT_REQUESTED",
            "snapshot_test_target_verify_start_requested",
            &json!({
                "branch_instance_id":context.instance.branch_instance_id,
                "materialization_id":materialization.materialization_id,
                "structural":structural,
                "fingerprints":before_fingerprints,
            }),
            Some(&before_fingerprints.working),
            Some(&format!(
                "snapshot-test-target-verify-start-{}",
                materialization.materialization_id
            )),
        )?;
        let start =
            self.start_pending_snapshot_test_branch_with_backend(backend, project, branch_id)?;
        let identity =
            self.pending_snapshot_test_branch_identity_with_backend(backend, project, branch_id)?;
        let serial_running = backend.serial_port_state(&context.vm_uuid)?;
        let redirects_running = backend.nat_redirects(&context.vm_uuid)?;
        let shutdown_request = backend.request_guest_shutdown(&context.vm_uuid)?;
        let returned_state =
            wait_for_powered_off(backend, &context.vm_uuid, Duration::from_secs(300))?;
        if returned_state.saved {
            bail!("snapshot test target verification returned to Saved state");
        }
        if serial_running.enabled || !redirects_running.is_empty() {
            bail!(
                "SNAPSHOT_TEST_TARGET_NOT_ISOLATED: target enabled UART or NAT redirects while running"
            );
        }
        let captured_snapshot_uuid = materialization
            .snapshot_uuid
            .as_deref()
            .or(materialization.source_snapshot_uuid.as_deref())
            .ok_or_else(|| {
                anyhow!("snapshot test materialization has no captured snapshot UUID")
            })?;
        let captured = self
            .store()
            .managed_snapshot(captured_snapshot_uuid)?
            .ok_or_else(|| anyhow!("captured snapshot {captured_snapshot_uuid} is missing"))?;
        let identity_verification = verify_captured_windows_identity(
            captured.state_bundle.get("agent_identity"),
            &identity.windows,
        )?;
        let final_live =
            stable_unlocked_live_tree(backend, &context.vm_uuid, Duration::from_secs(30))?;
        let final_fingerprints = snapshot_fingerprints(&final_live)?;
        let final_structural =
            self.verify_materialization_structure(&context, &materialization, &final_live, true)?;
        let evidence = json!({
            "before_structural":structural,
            "after_structural":final_structural,
            "fingerprints":final_fingerprints,
            "guest":{
                "start":start,
                "identity":identity,
                "identity_verification":identity_verification,
                "serial_before":serial_before,
                "serial_running":serial_running,
                "nat_redirects_before":redirects_before,
                "nat_redirects_running":redirects_running,
                "shutdown_request":shutdown_request,
                "returned_state":returned_state,
            },
            "captured_state_bundle":captured.state_bundle,
        });
        let verified = self.store().verify_materialization(
            &context.instance.branch_instance_id,
            &materialization.materialization_id,
            VerificationState::Verified,
            &evidence,
            Some(operation_id),
        )?;
        let materialized_lifecycle = self.store().materialize_verified_branch_lifecycle(
            &context.instance.branch_instance_id,
            &materialization.materialization_id,
        )?;
        self.store().append_operation_event(
            operation_id,
            "VERIFIED",
            "snapshot_test_target_materialization_verified",
            &json!({
                "materialization":verified,
                "materialized_lifecycle":materialized_lifecycle,
                "evidence":evidence,
            }),
            Some(&final_fingerprints.working),
            Some(&format!(
                "snapshot-test-target-verified-{}",
                materialization.materialization_id
            )),
        )?;
        Ok(evidence)
    }

    fn clone_verify_retry_after_managed_guest_start(
        &self,
        context: &SnapshotContext,
    ) -> Result<bool> {
        for operation in self
            .store()
            .operations(&context.instance.project_id, Some(&context.branch_id))?
        {
            if operation.operation != "snapshot.verify"
                || !matches!(
                    operation.status,
                    winbranch_state::OperationStatus::Failed
                        | winbranch_state::OperationStatus::Interrupted
                )
            {
                continue;
            }
            if self
                .store()
                .operation_events(&operation.operation_id)?
                .iter()
                .any(|event| {
                    event.event_type == "SIDE_EFFECT_REQUESTED"
                        && event.checkpoint == "snapshot_verify_guest_start_requested"
                })
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

pub fn snapshot_fingerprints(report: &SnapshotTreeReport) -> Result<SnapshotFingerprints> {
    let mut nodes = report.nodes.clone();
    nodes.sort_by(|left, right| left.snapshot_id.cmp(&right.snapshot_id));
    let topology = nodes
        .iter()
        .map(|node| {
            json!({
                "uuid":node.snapshot_id,
                "parent":node.parent_snapshot_id,
                "online":node.online,
                "timestamp_ms":node.timestamp_ms,
            })
        })
        .collect::<Vec<_>>();
    let metadata = nodes
        .iter()
        .map(|node| {
            json!({
                "uuid":node.snapshot_id,
                "name":node.name,
                "description":node.description,
            })
        })
        .collect::<Vec<_>>();
    let topology = content_hash(&topology)?;
    let metadata = content_hash(&metadata)?;
    let working = content_hash(&json!({
        "topology":topology,
        "current_snapshot_uuid":report.current_snapshot_id,
        "modified":report.current_state_modified,
        "power_state":report.machine_state.state_code,
        "session_state":report.session_state_code,
        "attachments":report.working_attachments,
    }))?;
    Ok(SnapshotFingerprints {
        topology,
        metadata,
        working,
    })
}

fn stable_live_tree(backend: &dyn HypervisorBackend, vm_uuid: &str) -> Result<SnapshotTreeReport> {
    let first = backend.branch_snapshot_tree(vm_uuid)?;
    ensure_snapshot_tree_limit(first.nodes.len(), "live")?;
    let second = backend.branch_snapshot_tree(vm_uuid)?;
    ensure_snapshot_tree_limit(second.nodes.len(), "live")?;
    stable_live_reads(first, second)
}

fn cold_snapshot_session_ready(live: &SnapshotTreeReport) -> bool {
    live.machine_state.powered_off && !live.machine_state.saved && live.session_state_code == 1
}

fn delete_owned_machine_after_shutdown(
    backend: &dyn HypervisorBackend,
    spec: &OwnedMachineDeleteSpec,
) -> Result<ProgressReport> {
    for attempt in 1..=6 {
        match backend.delete_owned_machine(spec) {
            Ok(progress) => return Ok(progress),
            Err(error) => {
                if attempt == 6 || !owned_machine_cleanup_error_is_retryable(&error) {
                    return Err(error);
                }
                thread::sleep(Duration::from_secs(2));
            }
        }
    }
    unreachable!("bounded owned-machine cleanup loop always returns")
}

fn owned_machine_cleanup_error_is_retryable(error: &anyhow::Error) -> bool {
    let detail = format!("{error:#}");
    detail.contains("0x80BB0007")
        && (detail.contains("IMachine::Unregister") || detail.contains("IMachine::LockMachine"))
}

fn backup_manifest_string<'a>(manifest: &'a Value, key: &str) -> Result<&'a str> {
    manifest
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow!("SNAPSHOT_BACKUP_MANIFEST_INVALID: {key} is missing"))
}

fn validate_backup_destination_root(
    user_root: &Path,
    destination_root: &Path,
    created_operation_id: &str,
) -> Result<PathBuf> {
    if !user_root.is_absolute() || !destination_root.is_absolute() {
        bail!("SNAPSHOT_BACKUP_PATH_INVALID: backup roots must be absolute");
    }
    if !created_operation_id.starts_with("op-")
        || !created_operation_id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        bail!("SNAPSHOT_BACKUP_OPERATION_INVALID: unsafe creation operation id");
    }
    let user_root = fs::canonicalize(user_root)
        .with_context(|| format!("failed to canonicalize backup root {}", user_root.display()))?;
    let expected = user_root
        .join("winbranch-backups")
        .join(created_operation_id);
    if destination_root.exists() {
        let destination_root = fs::canonicalize(destination_root).with_context(|| {
            format!(
                "failed to canonicalize backup destination {}",
                destination_root.display()
            )
        })?;
        let expected = fs::canonicalize(&expected).with_context(|| {
            format!(
                "backup destination is not the expected operation root {}",
                expected.display()
            )
        })?;
        if destination_root != expected {
            bail!(
                "SNAPSHOT_BACKUP_PATH_ESCAPE: {} is not the exact owned operation root {}",
                destination_root.display(),
                expected.display()
            );
        }
        return Ok(destination_root);
    }
    let expected_parent = expected
        .parent()
        .ok_or_else(|| anyhow!("backup destination has no parent"))?;
    let actual_parent = destination_root
        .parent()
        .ok_or_else(|| anyhow!("backup destination has no parent"))?;
    let expected_parent = fs::canonicalize(expected_parent).with_context(|| {
        format!(
            "failed to canonicalize backup operation parent {}",
            expected_parent.display()
        )
    })?;
    let actual_parent = fs::canonicalize(actual_parent).with_context(|| {
        format!(
            "failed to canonicalize backup destination parent {}",
            actual_parent.display()
        )
    })?;
    if actual_parent != expected_parent
        || destination_root
            .file_name()
            .and_then(|value| value.to_str())
            != Some(created_operation_id)
    {
        bail!("SNAPSHOT_BACKUP_PATH_ESCAPE: absent destination is outside its owned root");
    }
    Ok(expected_parent.join(created_operation_id))
}

fn validate_backup_payload_paths(manifest: &Value, destination_root: &Path) -> Result<()> {
    let payloads = manifest
        .get("payload_files")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("SNAPSHOT_BACKUP_MANIFEST_INVALID: payload_files is missing"))?;
    if payloads.is_empty() {
        bail!("SNAPSHOT_BACKUP_MANIFEST_INVALID: payload_files is empty");
    }
    for payload in payloads {
        let relative = backup_manifest_string(payload, "relative_path")?;
        let relative = Path::new(relative);
        if relative.is_absolute()
            || !relative
                .components()
                .all(|component| matches!(component, std::path::Component::Normal(_)))
        {
            bail!(
                "SNAPSHOT_BACKUP_PATH_ESCAPE: unsafe payload path {}",
                relative.display()
            );
        }
        let payload_path = destination_root.join(relative);
        if payload_path.exists() {
            let payload_path = fs::canonicalize(&payload_path)?;
            if !payload_path.starts_with(destination_root) {
                bail!(
                    "SNAPSHOT_BACKUP_PATH_ESCAPE: payload {} escaped its owned root",
                    payload_path.display()
                );
            }
        }
    }
    Ok(())
}

fn backup_directory_size(directory: &Path) -> Result<u64> {
    let metadata = fs::symlink_metadata(directory)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!(
            "SNAPSHOT_BACKUP_PATH_UNSAFE: {} is not a regular directory",
            directory.display()
        );
    }
    let mut size = 0_u64;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            bail!(
                "SNAPSHOT_BACKUP_PATH_UNSAFE: reparse/symlink entry {} is not reclaimable",
                path.display()
            );
        }
        let entry_size = if metadata.is_dir() {
            backup_directory_size(&path)?
        } else if metadata.is_file() {
            metadata.len()
        } else {
            bail!(
                "SNAPSHOT_BACKUP_PATH_UNSAFE: special entry {} is not reclaimable",
                path.display()
            );
        };
        size = size
            .checked_add(entry_size)
            .ok_or_else(|| anyhow!("backup directory size overflow"))?;
    }
    Ok(size)
}

fn restore_drill_log_diagnostics(drill_directory: &Path) -> Option<String> {
    let log = fs::read_to_string(drill_directory.join("Logs").join("VBox.log")).ok()?;
    let mut selected = log
        .lines()
        .rev()
        .filter(|line| {
            let folded = line.to_ascii_lowercase();
            folded.contains("error")
                || folded.contains("fatal")
                || folded.contains("verr_")
                || folded.contains("guru")
        })
        .take(16)
        .collect::<Vec<_>>();
    selected.reverse();
    let diagnostics = selected.join(" | ").chars().take(8_192).collect::<String>();
    (!diagnostics.is_empty()).then_some(diagnostics)
}

fn virtualbox_path(path: &Path) -> String {
    let path = path.to_string_lossy();
    if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        path.strip_prefix(r"\\?\")
            .unwrap_or(path.as_ref())
            .to_owned()
    }
}

fn stable_live_reads(
    first: SnapshotTreeReport,
    second: SnapshotTreeReport,
) -> Result<SnapshotTreeReport> {
    let first_fingerprints = snapshot_fingerprints(&first)?;
    let second_fingerprints = snapshot_fingerprints(&second)?;
    if first_fingerprints != second_fingerprints {
        bail!("UNSTABLE_LIVE_STATE: VirtualBox snapshot state changed between preflight reads");
    }
    Ok(second)
}

fn ensure_snapshot_tree_limit(node_count: usize, source: &str) -> Result<()> {
    if node_count > MAX_SNAPSHOT_TREE_NODES {
        bail!(
            "SNAPSHOT_TREE_LIMIT_EXCEEDED: {source} tree has {node_count} nodes; the first release supports at most {MAX_SNAPSHOT_TREE_NODES} nodes and will not silently truncate or paginate mutation evidence"
        );
    }
    Ok(())
}

fn snapshot_recovery_commit_checkpoint(checkpoint: &str) -> bool {
    matches!(
        checkpoint,
        "snapshot_create_db_committed"
            | "snapshot_checkout_pending_committed"
            | "snapshot_materialization_verified"
            | "snapshot_delete_tombstoned"
            | "branch_clone_pending_committed"
            | "snapshot_backup_manifest_committed"
            | "snapshot_backup_verification_committed"
    )
}

fn stable_unlocked_live_tree(
    backend: &dyn HypervisorBackend,
    vm_uuid: &str,
    timeout: Duration,
) -> Result<SnapshotTreeReport> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let first = stable_live_tree(backend, vm_uuid)?;
        if cold_snapshot_session_ready(&first) {
            std::thread::sleep(Duration::from_millis(250));
            let second = stable_live_tree(backend, vm_uuid)?;
            if cold_snapshot_session_ready(&second) {
                return Ok(second);
            }
        }
        if std::time::Instant::now() >= deadline {
            bail!(
                "UNSTABLE_LIVE_STATE: VirtualBox machine did not become durably PoweredOff/non-Saved/Unlocked within {} seconds",
                timeout.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn compare_stored_live(
    instance: &BranchInstanceRecord,
    stored: &[ManagedSnapshotRecord],
    live: &SnapshotTreeReport,
    materialization: Option<&MaterializationRecord>,
    previous: Option<&SnapshotObservationRecord>,
) -> (ReconcileClassification, Vec<SnapshotDrift>) {
    let live_by_id = live
        .nodes
        .iter()
        .map(|node| (node.snapshot_id.as_str(), node))
        .collect::<HashMap<_, _>>();
    let stored_by_id = stored
        .iter()
        .filter(|snapshot| snapshot.availability != SnapshotAvailability::Deleted)
        .map(|snapshot| (snapshot.snapshot_uuid.as_str(), snapshot))
        .collect::<HashMap<_, _>>();
    let mut drift = Vec::new();
    for snapshot in stored_by_id.values() {
        let Some(node) = live_by_id.get(snapshot.snapshot_uuid.as_str()) else {
            drift.push(SnapshotDrift {
                snapshot_uuid: snapshot.snapshot_uuid.clone(),
                classification: ReconcileClassification::MissingManaged,
                detail: "managed UUID is absent from VirtualBox".to_owned(),
            });
            continue;
        };
        let marker = serde_json::from_str::<SnapshotMarker>(&node.description).ok();
        let marker_matches = marker.as_ref().is_some_and(|marker| {
            marker.contract == SNAPSHOT_CONTRACT
                && marker.branch_instance_id == instance.branch_instance_id
                && instance.vm_uuid.as_deref() == Some(marker.vm_uuid.as_str())
                && marker.recipe_hash == instance.recipe_hash
        });
        if !marker_matches
            || node.name != snapshot.vbox_name_at_create
            || node.parent_snapshot_id != snapshot.parent_snapshot_uuid
            || node.online
        {
            drift.push(SnapshotDrift {
                snapshot_uuid: snapshot.snapshot_uuid.clone(),
                classification: ReconcileClassification::ManagedDrift,
                detail: "managed UUID exists but marker/name/parent/offline metadata differs"
                    .to_owned(),
            });
        }
    }
    for node in &live.nodes {
        if stored_by_id.contains_key(node.snapshot_id.as_str()) {
            continue;
        }
        let marked = serde_json::from_str::<SnapshotMarker>(&node.description)
            .ok()
            .is_some_and(|marker| marker.contract == SNAPSHOT_CONTRACT);
        drift.push(SnapshotDrift {
            snapshot_uuid: node.snapshot_id.clone(),
            classification: if marked {
                ReconcileClassification::OrphanedMarked
            } else {
                ReconcileClassification::Foreign
            },
            detail: if marked {
                "live-only WinBranch marker has no managed row; automatic adoption is forbidden"
                    .to_owned()
            } else {
                "live-only foreign snapshot is not owned by WinBranch".to_owned()
            },
        });
    }
    if let Some(materialization) = materialization
        && materialization.verification_state == VerificationState::Verified
        && snapshot_fingerprints(live).is_ok_and(|fingerprints| {
            fingerprints.working != effective_materialization_working_fingerprint(materialization)
        })
    {
        drift.push(SnapshotDrift {
            snapshot_uuid: live
                .current_snapshot_id
                .clone()
                .unwrap_or_else(|| "working".to_owned()),
            classification: ReconcileClassification::DriftedExternal,
            detail: "live current/working state differs from verified materialization".to_owned(),
        });
    } else if materialization.is_none()
        && previous.is_some_and(|previous| {
            snapshot_fingerprints(live).is_ok_and(|fingerprints| {
                previous.working_fingerprint.as_deref() != Some(&fingerprints.working)
            })
        })
    {
        drift.push(SnapshotDrift {
            snapshot_uuid: live
                .current_snapshot_id
                .clone()
                .unwrap_or_else(|| "working".to_owned()),
            classification: ReconcileClassification::DriftedExternal,
            detail: "live state changed without a materialization journal".to_owned(),
        });
    }
    let classification = [
        ReconcileClassification::ManagedDrift,
        ReconcileClassification::MissingManaged,
        ReconcileClassification::OrphanedMarked,
        ReconcileClassification::Foreign,
        ReconcileClassification::DriftedExternal,
    ]
    .into_iter()
    .find(|classification| {
        drift
            .iter()
            .any(|entry| entry.classification == *classification)
    })
    .unwrap_or(ReconcileClassification::Matched);
    (classification, drift)
}

fn effective_materialization_working_fingerprint(materialization: &MaterializationRecord) -> &str {
    materialization
        .latest_verification_evidence
        .as_ref()
        .and_then(|evidence| evidence.get("fingerprints"))
        .and_then(|fingerprints| fingerprints.get("working"))
        .and_then(Value::as_str)
        .unwrap_or(&materialization.working_fingerprint)
}

impl NativeOrchestrator {
    fn snapshot_state_bundle(&self, context: &SnapshotContext) -> Result<Value> {
        let guest_bcd_debug_enabled = if context.branch.guest_debug_enabled {
            Some(true)
        } else {
            self.store()
                .current_materialization(&context.instance.branch_instance_id)?
                .filter(|materialization| {
                    materialization.verification_state == VerificationState::Verified
                })
                .and_then(|materialization| materialization.latest_verification_evidence)
                .and_then(|evidence| {
                    evidence
                        .get("expected_state_verification")
                        .and_then(|expected| expected.get("guest_debug"))
                        .and_then(|debug| debug.get("bcd_actual"))
                        .and_then(Value::as_bool)
                })
        };
        let bundle = json!({
            "schema_version":1,
            "state":context.branch.state,
            "project_id":context.instance.project_id,
            "branch_id":context.branch_id,
            "branch_instance_id":context.instance.branch_instance_id,
            "base_id":context.branch.base_id,
            "recipe_hash":context.branch.recipe_hash,
            "vm_uuid":context.vm_uuid,
            "source_base_snapshot_uuid":context.instance.source_base_snapshot_uuid,
            "agent_identity":context.branch.agent_identity,
            "kb_state":context.branch.kb_state,
            "guest_debug_enabled":context.branch.guest_debug_enabled,
            "guest_bcd_debug_enabled":guest_bcd_debug_enabled,
            "host_debugger_management":"EXTERNAL_USER_MANAGED",
        });
        ensure_snapshot_payload_secret_free(&bundle)?;
        Ok(bundle)
    }
}

fn ensure_snapshot_payload_secret_free(value: &Value) -> Result<()> {
    match value {
        Value::Object(values) => {
            for (key, value) in values {
                let normalized = key.to_ascii_lowercase().replace(['-', ' '], "_");
                if matches!(
                    normalized.as_str(),
                    "password"
                        | "secret"
                        | "token"
                        | "access_token"
                        | "refresh_token"
                        | "private_key"
                        | "client_private_key"
                        | "server_private_key"
                ) {
                    bail!(
                        "SNAPSHOT_SECRET_REJECTED: snapshot evidence cannot contain sensitive field {key:?}"
                    );
                }
                ensure_snapshot_payload_secret_free(value)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                ensure_snapshot_payload_secret_free(value)?;
            }
        }
        Value::String(value) if value.contains("-----BEGIN PRIVATE KEY-----") => {
            bail!(
                "SNAPSHOT_SECRET_REJECTED: snapshot evidence cannot contain private key material"
            );
        }
        _ => {}
    }
    Ok(())
}

fn stored_working_node(
    observation: Option<&SnapshotObservationRecord>,
    current_snapshot_uuid: Option<&str>,
) -> Value {
    json!({
        "kind":"WORKING_STATE",
        "current_snapshot_uuid":current_snapshot_uuid,
        "modified":observation.and_then(|value| value.current_state_modified),
        "power_state":observation.and_then(|value| value.power_state.as_deref()),
        "session_state_code":observation.and_then(|value| value.session_state.as_deref()),
        "attachment_chains":observation.and_then(|value| value.attachment_chains.as_ref()),
        "working_fingerprint":observation.and_then(|value| value.working_fingerprint.as_deref()),
        "observed_at":observation.map(|value| value.observed_at),
        "source":"stored",
        "freshness":if observation.is_some() { "last_observation" } else { "no_observation" },
    })
}

fn ensure_snapshot_checkout_confirmation(
    plan_hash: &str,
    working_state_modified: bool,
    preserve_current_as: Option<&str>,
    discard_working_state: bool,
    confirm_plan: Option<&str>,
) -> Result<()> {
    if preserve_current_as.is_some() && discard_working_state {
        bail!(
            "CHECKOUT_CHOICE_CONFLICT: --preserve-current-as and --discard-working-state are mutually exclusive"
        );
    }
    if confirm_plan.is_some() && confirm_plan != Some(plan_hash) {
        bail!("PLAN_STALE: expected --confirm-plan {plan_hash}");
    }
    if working_state_modified && preserve_current_as.is_none() {
        if !discard_working_state {
            bail!(
                "WORKING_STATE_MODIFIED: checkout would discard working state; preserve it with --preserve-current-as NAME or approve --discard-working-state --confirm-plan {plan_hash}"
            );
        }
        if confirm_plan != Some(plan_hash) {
            bail!(
                "PLAN_CONFIRMATION_REQUIRED: rerun with --discard-working-state --confirm-plan {plan_hash}"
            );
        }
    } else if discard_working_state && confirm_plan != Some(plan_hash) {
        bail!("PLAN_CONFIRMATION_REQUIRED: expected --confirm-plan {plan_hash}");
    }
    Ok(())
}

fn working_node(report: &SnapshotTreeReport, fingerprints: &SnapshotFingerprints) -> Value {
    json!({
        "kind":"WORKING_STATE",
        "current_snapshot_uuid":report.current_snapshot_id,
        "modified":report.current_state_modified,
        "power_state":machine_power_state(report),
        "session_state_code":report.session_state_code,
        "attachment_chains":report.working_attachments,
        "working_fingerprint":fingerprints.working,
    })
}

fn machine_power_state(report: &SnapshotTreeReport) -> &'static str {
    if report.machine_state.powered_off {
        "POWERED_OFF"
    } else if report.machine_state.saved {
        "SAVED"
    } else if report.machine_state.running {
        "RUNNING"
    } else if report.machine_state.aborted {
        "ABORTED"
    } else {
        "OTHER"
    }
}

fn validate_snapshot_name(name: &str) -> Result<()> {
    if !(1..=64).contains(&name.len())
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("INVALID_SNAPSHOT_NAME: use 1-64 ASCII letters, digits, '.', '_' or '-'");
    }
    Ok(())
}

fn required_request_string<'a>(request: &'a Value, field: &str) -> Result<&'a str> {
    request
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow!("source operation request has no {field:?}"))
}

fn required_value_string<'a>(value: &'a Value, field: &str, subject: &str) -> Result<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow!("RECOVERY_EVIDENCE_CONFLICT: {subject} omitted {field}"))
}

fn validate_description(description: Option<&str>) -> Result<()> {
    if description.is_some_and(|value| value.chars().count() > 500) {
        bail!("INVALID_SNAPSHOT_DESCRIPTION: descriptions are limited to 500 UTF-8 characters");
    }
    Ok(())
}

fn verify_attachment_roots(
    expected: &[StorageAttachment],
    actual: &[StorageAttachment],
) -> Result<()> {
    let expected_disks = expected
        .iter()
        .filter(|attachment| attachment.device_type == 3)
        .collect::<Vec<_>>();
    let actual_disks = actual
        .iter()
        .filter(|attachment| attachment.device_type == 3)
        .collect::<Vec<_>>();
    if expected_disks.len() != 1 || actual_disks.len() != 1 {
        bail!("UNSUPPORTED_STORAGE_LAYOUT: materialization verification requires one hard disk");
    }
    let expected_root = expected_disks[0]
        .medium_chain
        .last()
        .map(|medium| &medium.id);
    let actual_root = actual_disks[0].medium_chain.last().map(|medium| &medium.id);
    if expected_root != actual_root
        || expected_disks[0].controller != actual_disks[0].controller
        || expected_disks[0].port != actual_disks[0].port
        || expected_disks[0].device != actual_disks[0].device
    {
        bail!(
            "MATERIALIZATION_DRIFT: controller topology or medium root differs from captured snapshot"
        );
    }
    Ok(())
}

fn verify_attachment_chains(
    expected: &[StorageAttachment],
    actual: &[StorageAttachment],
) -> Result<()> {
    if expected.len() != actual.len() {
        bail!(
            "MATERIALIZATION_DRIFT: clone target attachment count changed from {} to {}",
            expected.len(),
            actual.len()
        );
    }
    for expected_attachment in expected {
        let actual_attachment = actual
            .iter()
            .find(|candidate| {
                candidate
                    .controller
                    .eq_ignore_ascii_case(&expected_attachment.controller)
                    && candidate.port == expected_attachment.port
                    && candidate.device == expected_attachment.device
                    && candidate.device_type == expected_attachment.device_type
            })
            .ok_or_else(|| {
                anyhow!(
                    "MATERIALIZATION_DRIFT: clone target attachment {}:{}/{} type {} is missing",
                    expected_attachment.controller,
                    expected_attachment.port,
                    expected_attachment.device,
                    expected_attachment.device_type
                )
            })?;
        if expected_attachment.medium_chain.len() != actual_attachment.medium_chain.len() {
            bail!(
                "MATERIALIZATION_DRIFT: clone target medium chain length changed at {}:{}/{}",
                expected_attachment.controller,
                expected_attachment.port,
                expected_attachment.device
            );
        }
        for (expected_medium, actual_medium) in expected_attachment
            .medium_chain
            .iter()
            .zip(&actual_attachment.medium_chain)
        {
            if !expected_medium.id.eq_ignore_ascii_case(&actual_medium.id)
                || normalized_medium_location(&expected_medium.location)
                    != normalized_medium_location(&actual_medium.location)
                || !expected_medium
                    .format
                    .eq_ignore_ascii_case(&actual_medium.format)
                || expected_medium.medium_type != actual_medium.medium_type
                || expected_medium.device_type != actual_medium.device_type
                || expected_medium.logical_size != actual_medium.logical_size
            {
                bail!(
                    "MATERIALIZATION_DRIFT: clone target medium chain changed at {}:{}/{}",
                    expected_attachment.controller,
                    expected_attachment.port,
                    expected_attachment.device
                );
            }
        }
    }
    Ok(())
}

fn verify_clone_medium_relationship(
    clone_mode: &str,
    source: &[StorageAttachment],
    target: &[StorageAttachment],
) -> Result<()> {
    let source_media = source
        .iter()
        .flat_map(|attachment| &attachment.medium_chain)
        .map(|medium| {
            (
                medium.id.to_ascii_lowercase(),
                normalized_medium_location(&medium.location),
            )
        })
        .collect::<Vec<_>>();
    let shares_source_medium = target
        .iter()
        .flat_map(|attachment| &attachment.medium_chain)
        .any(|medium| {
            let id = medium.id.to_ascii_lowercase();
            let location = normalized_medium_location(&medium.location);
            source_media
                .iter()
                .any(|source| source.0 == id || source.1 == location)
        });
    match clone_mode {
        "LINKED" if !shares_source_medium => bail!(
            "MATERIALIZATION_DRIFT: linked clone target no longer references its durable source medium chain"
        ),
        "FULL" if shares_source_medium => bail!(
            "MATERIALIZATION_DRIFT: full clone target references a source medium UUID or path"
        ),
        "LINKED" | "FULL" => Ok(()),
        value => bail!("MATERIALIZATION_DRIFT: unknown durable clone mode {value:?}"),
    }
}

fn normalized_medium_location(value: &str) -> String {
    Path::new(value)
        .components()
        .collect::<std::path::PathBuf>()
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn snapshot_is_current_ancestor(report: &SnapshotTreeReport, candidate: &str) -> bool {
    let mut cursor = report.current_snapshot_id.as_deref();
    for _ in 0..128 {
        let Some(uuid) = cursor else {
            return false;
        };
        if uuid == candidate {
            return true;
        }
        cursor = report
            .nodes
            .iter()
            .find(|node| node.snapshot_id == uuid)
            .and_then(|node| node.parent_snapshot_id.as_deref());
    }
    true
}

fn disk_plan_binding(observation: &DiskObservation) -> Value {
    json!({
        "volume_path":observation.volume_path,
        "capacity_bytes":observation.capacity_bytes,
        "required_free_after_bytes":observation.required_free_after_bytes,
        "estimated_peak_bytes":observation.estimated_peak_bytes,
        "required_free_before_bytes":observation.required_free_before_bytes,
        "policy_version":observation.policy_version,
    })
}

fn observe_and_require_disk_headroom(attachments: &[StorageAttachment]) -> Result<DiskObservation> {
    let disk = attachments
        .iter()
        .find(|attachment| attachment.device_type == 3)
        .and_then(|attachment| attachment.medium_chain.first())
        .ok_or_else(|| anyhow!("UNSUPPORTED_STORAGE_LAYOUT: active hard-disk medium is missing"))?;
    let parent = Path::new(&disk.location)
        .parent()
        .ok_or_else(|| anyhow!("active medium path has no parent volume"))?;
    let (free_bytes, capacity_bytes) = volume_space(parent)?;
    let required_free_after_bytes = MINIMUM_FREE_AFTER_BYTES.max(capacity_bytes * 15 / 100);
    let required_free_before_bytes =
        EXPECTED_GROWTH_BYTES.saturating_add(required_free_after_bytes);
    let observation = DiskObservation {
        volume_path: parent.display().to_string(),
        capacity_bytes,
        free_bytes,
        required_free_after_bytes,
        estimated_peak_bytes: EXPECTED_GROWTH_BYTES,
        required_free_before_bytes,
        policy_version: SNAPSHOT_POLICY_VERSION.to_owned(),
    };
    if free_bytes < required_free_before_bytes {
        bail!(
            "INSUFFICIENT_DISK_HEADROOM: volume {} has {} bytes free; snapshot policy requires {} bytes before mutation",
            observation.volume_path,
            free_bytes,
            required_free_before_bytes
        );
    }
    Ok(observation)
}

fn manifest_path(manifest: &Value, field: &str) -> Result<std::path::PathBuf> {
    let value = manifest
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("backup manifest {field} is missing"))?;
    let path = std::path::PathBuf::from(value);
    if !path.is_absolute() {
        bail!("backup manifest {field} must be absolute");
    }
    Ok(path)
}

fn backup_file_evidence(root: &Path, path: &Path) -> Result<Value> {
    let relative = path.strip_prefix(root).with_context(|| {
        format!(
            "backup payload {} is outside root {}",
            path.display(),
            root.display()
        )
    })?;
    let metadata = fs::metadata(path)
        .with_context(|| format!("failed to inspect backup payload {}", path.display()))?;
    if !metadata.is_file() {
        bail!("backup payload {} is not a regular file", path.display());
    }
    Ok(json!({
        "relative_path":relative.to_string_lossy(),
        "size_bytes":metadata.len(),
        "sha256":sha256_file(path)?,
    }))
}

fn copy_file_with_retry(source: &Path, destination: &Path, timeout: Duration) -> Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match fs::copy(source, destination) {
            Ok(_) => return Ok(()),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::WouldBlock
                ) && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to freeze backup config {} as {}",
                        source.display(),
                        destination.display()
                    )
                });
            }
        }
    }
}

fn volume_failure_domain(path: &Path) -> Result<String> {
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("failed to resolve failure domain for {}", path.display()))?;
    let component = canonical
        .components()
        .next()
        .ok_or_else(|| anyhow!("path {} has no volume component", canonical.display()))?;
    Ok(component.as_os_str().to_string_lossy().to_string())
}

fn user_path_failure_domain(path: &Path) -> Result<String> {
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("failed to resolve failure domain for {}", path.display()))?;
    let normalized = canonical
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_lowercase();
    if normalized.is_empty() {
        bail!("backup failure-domain path is empty");
    }
    Ok(format!("user-path:{normalized}"))
}

fn verify_captured_guest_expected_state(
    captured_bundle: Option<&Value>,
    additions: &GuestAdditionsInfo,
    agent_health: &Value,
    kb_verification: Option<&Value>,
    guest_debug_enabled: bool,
    agent_transport_status: &Value,
) -> Result<Value> {
    if !additions.system_active
        || additions.version.trim().is_empty()
        || !(additions.guest_control_active || additions.run_level >= 3)
    {
        bail!("MATERIALIZATION_DRIFT: Guest Additions is not ready for verified guest control");
    }
    let agent_version = agent_health
        .get("agent_version")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow!("MATERIALIZATION_DRIFT: agent health omitted agent_version"))?;
    let process_sid = agent_health
        .get("process_sid")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("MATERIALIZATION_DRIFT: agent health omitted process_sid"))?;
    if !process_sid.eq_ignore_ascii_case("S-1-5-18") {
        bail!("MATERIALIZATION_DRIFT: guest agent health did not run as LocalSystem");
    }
    let binary_sha256 = agent_health
        .get("binary_sha256")
        .and_then(Value::as_str)
        .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| {
            anyhow!("MATERIALIZATION_DRIFT: agent health omitted a valid binary SHA-256")
        })?;
    if agent_transport_status
        .get("enabled")
        .and_then(Value::as_bool)
        != Some(false)
    {
        bail!("MATERIALIZATION_DRIFT: guest agent TCP transport is not disabled");
    }

    let expected_debug = captured_bundle
        .and_then(|bundle| bundle.get("guest_bcd_debug_enabled"))
        .and_then(Value::as_bool);
    if expected_debug.is_some_and(|expected| expected != guest_debug_enabled) {
        bail!("MATERIALIZATION_DRIFT: captured guest debug state differs from live BCD state");
    }

    let captured_kb = captured_bundle
        .and_then(|bundle| bundle.get("kb_state"))
        .filter(|value| !value.is_null());
    let kb_evidence = match captured_kb {
        Some(expected) => {
            let requested = expected
                .get("requested_kb")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    anyhow!("MATERIALIZATION_DRIFT: captured KB state omitted requested_kb")
                })?;
            if expected.get("status").and_then(Value::as_str) != Some("VERIFIED") {
                bail!("MATERIALIZATION_DRIFT: captured KB state was not VERIFIED");
            }
            let actual = kb_verification.ok_or_else(|| {
                anyhow!("MATERIALIZATION_DRIFT: live KB verification evidence is missing")
            })?;
            if !actual
                .get("kb")
                .and_then(Value::as_str)
                .is_some_and(|value| value.eq_ignore_ascii_case(requested))
                || !(actual
                    .get("hotfix_found")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || actual
                        .get("package_match")
                        .and_then(Value::as_bool)
                        .unwrap_or(false))
            {
                bail!("MATERIALIZATION_DRIFT: live guest does not verify captured KB {requested}");
            }
            let expected_verification = expected.get("verification").unwrap_or(expected);
            let expected_build = expected_verification
                .get("build")
                .and_then(Value::as_str)
                .or_else(|| {
                    expected
                        .get("identity")
                        .and_then(|identity| identity.get("build"))
                        .and_then(Value::as_str)
                });
            let expected_ubr = expected_verification
                .get("ubr")
                .and_then(Value::as_u64)
                .or_else(|| {
                    expected
                        .get("identity")
                        .and_then(|identity| identity.get("ubr"))
                        .and_then(Value::as_u64)
                });
            if expected_build != actual.get("build").and_then(Value::as_str)
                || expected_ubr != actual.get("ubr").and_then(Value::as_u64)
            {
                bail!(
                    "MATERIALIZATION_DRIFT: live KB build/UBR differs from captured verification"
                );
            }
            json!({"captured":expected,"actual":actual,"matched":true})
        }
        None if kb_verification.is_some() => {
            bail!("MATERIALIZATION_DRIFT: live KB evidence exists without captured KB state")
        }
        None => json!({"captured":null,"actual":null,"matched":true}),
    };

    Ok(json!({
        "guest_additions":{
            "version":additions.version,
            "system_active":additions.system_active,
            "guest_control_active":additions.guest_control_active,
            "run_level":additions.run_level,
            "ready":true,
        },
        "agent":{
            "agent_version":agent_version,
            "process_sid":process_sid,
            "binary_sha256":binary_sha256,
            "ready":true,
        },
        "kb":kb_evidence,
        "guest_debug":{
            "product_control_expected":captured_bundle
                .and_then(|bundle| bundle.get("guest_debug_enabled")),
            "bcd_expected":expected_debug,
            "bcd_actual":guest_debug_enabled,
            "matched":expected_debug.is_none_or(|expected| expected == guest_debug_enabled),
        },
        "agent_transport":agent_transport_status,
        "matched":true,
    }))
}

fn verify_captured_windows_identity(
    captured_identity: Option<&Value>,
    actual: &WindowsIdentityProfile,
) -> Result<Value> {
    let Some(captured_identity) = captured_identity.filter(|value| !value.is_null()) else {
        return Ok(json!({
            "captured_identity_available":false,
            "actual":actual,
        }));
    };
    let expected = crate::native::windows_identity_profile(captured_identity);
    let mismatches = [
        ("family", expected.family.as_ref(), actual.family.as_ref()),
        (
            "release",
            expected.release.as_ref(),
            actual.release.as_ref(),
        ),
        (
            "architecture",
            expected.architecture.as_ref(),
            actual.architecture.as_ref(),
        ),
        (
            "edition",
            expected.edition.as_ref(),
            actual.edition.as_ref(),
        ),
        (
            "installation_type",
            expected.installation_type.as_ref(),
            actual.installation_type.as_ref(),
        ),
    ]
    .into_iter()
    .filter(|(_, expected, actual)| expected != actual)
    .map(|(field, expected, actual)| {
        json!({
            "field":field,
            "expected":expected,
            "actual":actual,
        })
    })
    .chain(
        (expected.build != actual.build)
            .then(|| json!({"field":"build","expected":expected.build,"actual":actual.build})),
    )
    .chain(
        (expected.ubr != actual.ubr)
            .then(|| json!({"field":"ubr","expected":expected.ubr,"actual":actual.ubr})),
    )
    .collect::<Vec<_>>();
    if !mismatches.is_empty() {
        bail!(
            "MATERIALIZATION_DRIFT: captured Windows identity differs from live guest: {}",
            serde_json::to_string(&mismatches)?
        );
    }
    Ok(json!({
        "captured_identity_available":true,
        "expected":expected,
        "actual":actual,
        "matched":true,
    }))
}

fn write_external_json_atomic(
    root: &Path,
    file_name: &str,
    value: &Value,
    operation_id: &str,
) -> Result<(std::path::PathBuf, String)> {
    let relative = Path::new(file_name);
    if relative.file_name().and_then(|value| value.to_str()) != Some(file_name) {
        bail!("snapshot test result file name must be a single UTF-8 path component");
    }
    fs::create_dir_all(root)
        .with_context(|| format!("failed to create result root {}", root.display()))?;
    let destination = root.join(file_name);
    if destination.exists() {
        bail!(
            "snapshot test result {} already exists; immutable results are never overwritten",
            destination.display()
        );
    }
    let temporary = root.join(format!(".{file_name}.{operation_id}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .with_context(|| format!("failed to create result temp file {}", temporary.display()))?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, &destination).with_context(|| {
        format!(
            "failed to atomically commit result {} from {}",
            destination.display(),
            temporary.display()
        )
    })?;
    let sha256 = sha256_file(&destination)?;
    Ok((destination, sha256))
}

fn observe_path_and_require_disk_headroom(path: &Path) -> Result<DiskObservation> {
    let (free_bytes, capacity_bytes) = volume_space(path)?;
    let required_free_after_bytes = MINIMUM_FREE_AFTER_BYTES.max(capacity_bytes * 15 / 100);
    let required_free_before_bytes =
        EXPECTED_GROWTH_BYTES.saturating_add(required_free_after_bytes);
    let observation = DiskObservation {
        volume_path: path.display().to_string(),
        capacity_bytes,
        free_bytes,
        required_free_after_bytes,
        estimated_peak_bytes: EXPECTED_GROWTH_BYTES,
        required_free_before_bytes,
        policy_version: SNAPSHOT_POLICY_VERSION.to_owned(),
    };
    if free_bytes < required_free_before_bytes {
        bail!(
            "INSUFFICIENT_DISK_HEADROOM: target volume {} has {} bytes free; clone policy requires {} bytes before mutation",
            observation.volume_path,
            free_bytes,
            required_free_before_bytes
        );
    }
    Ok(observation)
}

#[cfg(windows)]
fn volume_space(path: &Path) -> Result<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut available = 0_u64;
    let mut total = 0_u64;
    let mut total_free = 0_u64;
    let ok =
        unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, &mut total_free) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to inspect volume for {}", path.display()));
    }
    Ok((available, total))
}

#[cfg(not(windows))]
fn volume_space(_path: &Path) -> Result<(u64, u64)> {
    bail!("snapshot disk headroom inspection is only supported on Windows")
}

#[cfg(test)]
mod tests {
    use super::*;
    use winbranch_hypervisor::{
        BranchSnapshotNode, MachineStateInfo, MachineSummary, StorageMedium,
    };

    fn unavailable_backend() -> Result<Box<dyn HypervisorBackend>> {
        bail!("test backend unavailable")
    }

    #[test]
    fn owned_machine_cleanup_retry_is_limited_to_virtualbox_unlock_races() {
        assert!(owned_machine_cleanup_error_is_retryable(&anyhow!(
            "IMachine::Unregister failed (HRESULT 0x80BB0007)"
        )));
        assert!(owned_machine_cleanup_error_is_retryable(&anyhow!(
            "IMachine::LockMachine failed (HRESULT 0x80BB0007)"
        )));
        assert!(!owned_machine_cleanup_error_is_retryable(&anyhow!(
            "ownership marker mismatch (HRESULT 0x80BB0007)"
        )));
        assert!(!owned_machine_cleanup_error_is_retryable(&anyhow!(
            "IMachine::Unregister failed (HRESULT 0x80004005)"
        )));
    }

    #[test]
    fn restore_drill_diagnostics_select_only_relevant_log_lines() {
        let directory = tempfile::tempdir().unwrap();
        let logs = directory.path().join("Logs");
        fs::create_dir(&logs).unwrap();
        fs::write(
            logs.join("VBox.log"),
            "ordinary line\nVERR_NEM_VM_CREATE_FAILED\nanother line\nFatal error detail\n",
        )
        .unwrap();
        let diagnostics = restore_drill_log_diagnostics(directory.path()).unwrap();
        assert!(diagnostics.contains("VERR_NEM_VM_CREATE_FAILED"));
        assert!(diagnostics.contains("Fatal error detail"));
        assert!(!diagnostics.contains("ordinary line"));
    }

    #[test]
    fn virtualbox_paths_remove_windows_verbatim_prefix_only_at_api_boundary() {
        assert_eq!(
            virtualbox_path(Path::new(r"\\?\C:\backup\vm.vbox")),
            r"C:\backup\vm.vbox"
        );
        assert_eq!(
            virtualbox_path(Path::new(r"\\?\UNC\server\share\vm.vbox")),
            r"\\server\share\vm.vbox"
        );
        assert_eq!(
            virtualbox_path(Path::new(r"C:\backup\vm.vbox")),
            r"C:\backup\vm.vbox"
        );
    }

    #[test]
    fn backup_delete_path_validation_is_operation_exact_and_counts_regular_files() {
        let root = tempfile::tempdir().unwrap();
        let backups = root.path().join("winbranch-backups");
        let owned = backups.join("op-safe123");
        fs::create_dir_all(owned.join("manifest")).unwrap();
        fs::write(owned.join("disk.vdi"), b"disk").unwrap();
        fs::write(owned.join("manifest").join("backup-config.vbox"), b"cfg").unwrap();
        let validated =
            validate_backup_destination_root(root.path(), &owned, "op-safe123").unwrap();
        assert_eq!(backup_directory_size(&validated).unwrap(), 7);
        assert!(
            validate_backup_destination_root(root.path(), &owned, "op-other")
                .unwrap_err()
                .to_string()
                .contains("expected operation root")
        );
        assert!(
            validate_backup_payload_paths(
                &json!({"payload_files":[{"relative_path":"..\\escape.vdi"}]}),
                &validated,
            )
            .unwrap_err()
            .to_string()
            .contains("unsafe payload path")
        );
    }

    fn unavailable_reconcile_orchestrator() -> NativeOrchestrator {
        let store = winbranch_state::StateStore::open_memory().unwrap();
        store.save_project("lab", "recipe", &json!({})).unwrap();
        let iso = store
            .save_iso_fingerprint(winbranch_state::IsoFingerprint {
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
            .ensure_native_base(winbranch_state::NewNativeBase {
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
        store
            .set_native_branch_resources(
                "lab",
                "branch",
                "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                "cccccccc-cccc-cccc-cccc-cccccccccccc",
                "dddddddd-dddd-dddd-dddd-dddddddddddd",
                "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
                "080027000001",
            )
            .unwrap();
        NativeOrchestrator::new(store, ".", unavailable_backend)
    }

    fn tree(
        nodes: Vec<BranchSnapshotNode>,
        current: Option<&str>,
        modified: bool,
    ) -> SnapshotTreeReport {
        SnapshotTreeReport {
            machine: MachineSummary {
                id: "vm".to_owned(),
                name: "branch".to_owned(),
            },
            machine_state: MachineStateInfo {
                machine: MachineSummary {
                    id: "vm".to_owned(),
                    name: "branch".to_owned(),
                },
                state_code: 1,
                powered_off: true,
                saved: false,
                aborted: false,
                running: false,
            },
            session_state_code: 1,
            current_snapshot_id: current.map(str::to_owned),
            current_state_modified: modified,
            nodes,
            working_attachments: vec![StorageAttachment {
                controller: "SATA".to_owned(),
                port: 0,
                device: 0,
                device_type: 3,
                medium_chain: vec![StorageMedium {
                    id: "disk".to_owned(),
                    location: "C:\\disk.vdi".to_owned(),
                    format: "VDI".to_owned(),
                    medium_type: 0,
                    device_type: 3,
                    logical_size: 1,
                }],
            }],
        }
    }

    fn instance() -> BranchInstanceRecord {
        BranchInstanceRecord {
            branch_instance_id: "instance".to_owned(),
            project_id: "project".to_owned(),
            branch_id: "branch".to_owned(),
            base_id: "base".to_owned(),
            vm_uuid: Some("vm".to_owned()),
            source_base_snapshot_uuid: Some("base-snapshot".to_owned()),
            recipe_hash: "recipe".to_owned(),
            status: BranchInstanceStatus::Active,
            created_operation_id: None,
            destroyed_operation_id: None,
            created_at: Utc::now(),
            destroyed_at: None,
        }
    }

    fn managed_snapshot(id: &str, name: &str) -> ManagedSnapshotRecord {
        ManagedSnapshotRecord {
            snapshot_uuid: id.to_owned(),
            branch_instance_id: "instance".to_owned(),
            vm_uuid: "vm".to_owned(),
            parent_snapshot_uuid: None,
            name: name.to_owned(),
            vbox_name_at_create: name.to_owned(),
            user_description: None,
            role: SnapshotRole::Normal,
            availability: SnapshotAvailability::Available,
            online: false,
            state_bundle_schema_version: 1,
            state_bundle: json!({}),
            attachment_chains: json!([]),
            created_operation_id: "operation".to_owned(),
            created_at: Utc::now(),
            deleted_at: None,
            delete_receipt_id: None,
        }
    }

    fn matching_node(id: &str, name: &str) -> BranchSnapshotNode {
        BranchSnapshotNode {
            snapshot_id: id.to_owned(),
            name: name.to_owned(),
            description: serde_json::to_string(&SnapshotMarker {
                contract: SNAPSHOT_CONTRACT.to_owned(),
                branch_instance_id: "instance".to_owned(),
                vm_uuid: "vm".to_owned(),
                recipe_hash: "recipe".to_owned(),
                operation_id: "operation".to_owned(),
            })
            .unwrap(),
            timestamp_ms: 1,
            online: false,
            parent_snapshot_id: None,
            child_snapshot_ids: Vec::new(),
            attachments: Vec::new(),
        }
    }

    fn verified_materialization(working_fingerprint: &str) -> MaterializationRecord {
        MaterializationRecord {
            materialization_id: "materialization".to_owned(),
            branch_instance_id: "instance".to_owned(),
            snapshot_uuid: Some("managed".to_owned()),
            source_snapshot_uuid: None,
            origin: MaterializationOrigin::Checkout,
            initial_verification_state: VerificationState::Pending,
            verification_state: VerificationState::Verified,
            captured_lifecycle: Some("READY".to_owned()),
            restored_by_operation_id: Some("operation".to_owned()),
            working_fingerprint: working_fingerprint.to_owned(),
            created_at: Utc::now(),
            latest_verification_evidence: None,
        }
    }

    fn disk_attachment(ids: &[&str]) -> StorageAttachment {
        StorageAttachment {
            controller: "SATA".to_owned(),
            port: 0,
            device: 0,
            device_type: 3,
            medium_chain: ids
                .iter()
                .map(|id| StorageMedium {
                    id: (*id).to_owned(),
                    location: format!("C:\\{id}.vdi"),
                    format: "VDI".to_owned(),
                    medium_type: 0,
                    device_type: 3,
                    logical_size: 1024,
                })
                .collect(),
        }
    }

    fn ready_guest_additions() -> GuestAdditionsInfo {
        GuestAdditionsInfo {
            machine: winbranch_hypervisor::MachineSummary {
                id: "vm".to_owned(),
                name: "branch".to_owned(),
            },
            version: "7.2.6".to_owned(),
            run_level: 3,
            system_active: true,
            vbox_service_status: 0,
            vbox_service_timestamp_ms: 1,
            guest_control_active: true,
        }
    }

    #[test]
    fn fingerprints_are_order_independent_but_track_current_and_modified() {
        let a = BranchSnapshotNode {
            snapshot_id: "a".to_owned(),
            name: "A".to_owned(),
            description: "marker".to_owned(),
            timestamp_ms: 1,
            online: false,
            parent_snapshot_id: None,
            child_snapshot_ids: vec!["b".to_owned()],
            attachments: Vec::new(),
        };
        let b = BranchSnapshotNode {
            snapshot_id: "b".to_owned(),
            name: "B".to_owned(),
            description: "marker".to_owned(),
            timestamp_ms: 2,
            online: false,
            parent_snapshot_id: Some("a".to_owned()),
            child_snapshot_ids: Vec::new(),
            attachments: Vec::new(),
        };
        let first =
            snapshot_fingerprints(&tree(vec![a.clone(), b.clone()], Some("b"), false)).unwrap();
        let reordered = snapshot_fingerprints(&tree(vec![b, a], Some("b"), false)).unwrap();
        assert_eq!(first, reordered);
        let modified = snapshot_fingerprints(&tree(Vec::new(), None, true)).unwrap();
        let unmodified = snapshot_fingerprints(&tree(Vec::new(), None, false)).unwrap();
        assert_ne!(modified.working, unmodified.working);
    }

    #[test]
    fn stored_working_node_surfaces_last_observation_without_claiming_live_freshness() {
        let observation = SnapshotObservationRecord {
            observation_id: "observation-1".to_owned(),
            branch_instance_id: "instance".to_owned(),
            observed_at: Utc::now(),
            topology_fingerprint: Some("topology".to_owned()),
            metadata_fingerprint: Some("metadata".to_owned()),
            working_fingerprint: Some("working".to_owned()),
            current_snapshot_uuid: Some("snapshot-1".to_owned()),
            current_state_modified: Some(true),
            power_state: Some("POWERED_OFF".to_owned()),
            session_state: Some("1".to_owned()),
            attachment_chains: Some(json!(["disk-chain"])),
            live_tree: None,
            backend_version: Some("test".to_owned()),
            classification: ReconcileClassification::Matched,
            error: None,
        };
        let node = stored_working_node(Some(&observation), Some("snapshot-1"));
        assert_eq!(node.get("modified"), Some(&Value::Bool(true)));
        assert_eq!(
            node.get("power_state").and_then(Value::as_str),
            Some("POWERED_OFF")
        );
        assert_eq!(
            node.get("working_fingerprint").and_then(Value::as_str),
            Some("working")
        );
        assert_eq!(
            node.get("freshness").and_then(Value::as_str),
            Some("last_observation")
        );
        assert_eq!(node.get("source").and_then(Value::as_str), Some("stored"));
    }

    #[test]
    fn backend_unavailable_reconcile_is_unknown_repeatable_and_non_destructive() {
        let orchestrator = unavailable_reconcile_orchestrator();
        let before = orchestrator
            .store()
            .native_branch("lab", "branch")
            .unwrap()
            .unwrap();
        let first = orchestrator
            .snapshot_reconcile("lab", Some("branch"))
            .unwrap();
        let second = orchestrator
            .snapshot_reconcile("lab", Some("branch"))
            .unwrap();
        assert_eq!(first.classification, ReconcileClassification::Unknown);
        assert_eq!(second.classification, ReconcileClassification::Unknown);
        assert!(first.materialization.is_none());
        assert!(second.materialization.is_none());
        assert_ne!(
            first.observation.observation_id,
            second.observation.observation_id
        );
        assert!(first.observation.working_fingerprint.is_none());
        assert!(second.observation.working_fingerprint.is_none());
        let after = orchestrator
            .store()
            .native_branch("lab", "branch")
            .unwrap()
            .unwrap();
        assert_eq!(before.vm_uuid, after.vm_uuid);
        assert_eq!(before.state, after.state);
        assert_eq!(before.snapshot_uuid, after.snapshot_uuid);
        assert!(
            orchestrator
                .store()
                .current_materialization(
                    &orchestrator
                        .store()
                        .active_branch_instance("lab", "branch")
                        .unwrap()
                        .unwrap()
                        .branch_instance_id
                )
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn protect_query_and_plan_bound_unprotect_preserve_policy_reasons() {
        let orchestrator = unavailable_reconcile_orchestrator();
        let operation = orchestrator
            .store()
            .begin_operation(
                winbranch_state::NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch"),
                    operation: "snapshot.protect",
                    request: &json!({}),
                    previous_lifecycle: Some("PLANNED"),
                    checkpoint: "accepted",
                    owner_pid: 1,
                    owner_process_started_at: Some(1),
                    owner_user_sid: Some("sid"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: false,
                },
                &["project/lab/branch/branch/snapshots".to_owned()],
            )
            .unwrap();
        orchestrator.set_active_operation(Some(operation.operation_id.clone()));
        let instance = orchestrator
            .store()
            .active_branch_instance("lab", "branch")
            .unwrap()
            .unwrap();
        let snapshot_id = "11111111-1111-1111-1111-111111111111";
        orchestrator
            .store()
            .insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: snapshot_id,
                branch_instance_id: &instance.branch_instance_id,
                vm_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                parent_snapshot_uuid: None,
                name: "Protected",
                vbox_name_at_create: "Protected",
                user_description: None,
                role: SnapshotRole::Normal,
                state_bundle: &json!({"state":"READY"}),
                attachment_chains: &json!([]),
                created_operation_id: &operation.operation_id,
            })
            .unwrap();

        let invalid_backup = orchestrator
            .snapshot_protect("lab", Some("branch"), "Protected", Some("missing-backup"))
            .unwrap_err()
            .to_string();
        assert!(invalid_backup.contains("does not exist"));
        assert!(
            orchestrator
                .store()
                .snapshot_delete_blockers(snapshot_id)
                .unwrap()
                .is_empty(),
            "backup validation must happen before USER protection is written"
        );
        let protected = orchestrator
            .snapshot_protect("lab", Some("branch"), "Protected", None)
            .unwrap();
        assert_eq!(protected.blockers.protection_reasons, vec!["USER"]);
        orchestrator
            .store()
            .complete_operation(&operation.operation_id, None)
            .unwrap();
        let unprotect_operation = orchestrator
            .store()
            .begin_operation(
                winbranch_state::NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch"),
                    operation: "snapshot.unprotect",
                    request: &json!({}),
                    previous_lifecycle: Some("PLANNED"),
                    checkpoint: "accepted",
                    owner_pid: 1,
                    owner_process_started_at: Some(1),
                    owner_user_sid: Some("sid"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: false,
                },
                &["project/lab/branch/branch/snapshots".to_owned()],
            )
            .unwrap();
        orchestrator.set_active_operation(Some(unprotect_operation.operation_id.clone()));
        let queried = orchestrator
            .snapshot_protections("lab", Some("branch"), snapshot_id)
            .unwrap();
        assert_eq!(queried.snapshot.snapshot_uuid, snapshot_id);
        assert_eq!(queried.blockers.protection_reasons, vec!["USER"]);

        let stale = orchestrator
            .snapshot_unprotect_plan("lab", Some("branch"), snapshot_id)
            .unwrap();
        orchestrator
            .store()
            .protect_snapshot(snapshot_id, "ROLE", Some("baseline-policy"))
            .unwrap();
        let error = orchestrator
            .snapshot_unprotect("lab", Some("branch"), snapshot_id, &stale.plan_hash)
            .unwrap_err()
            .to_string();
        assert!(error.contains("PLAN_STALE"));
        assert!(
            orchestrator
                .store()
                .snapshot_delete_blockers(snapshot_id)
                .unwrap()
                .protection_reasons
                .contains(&"USER".to_owned())
        );

        let fresh = orchestrator
            .snapshot_unprotect_plan("lab", Some("branch"), snapshot_id)
            .unwrap();
        let removed = orchestrator
            .snapshot_unprotect("lab", Some("branch"), snapshot_id, &fresh.plan_hash)
            .unwrap();
        assert_eq!(removed.removed_reason, "USER");
        assert_eq!(
            removed.blockers.protection_reasons,
            vec!["ROLE:baseline-policy"]
        );
        assert_eq!(removed.receipt.subject_status, "USER_PROTECTION_REMOVED");
        let checkpoints = orchestrator
            .store()
            .operation_events(&operation.operation_id)
            .unwrap()
            .into_iter()
            .map(|event| event.checkpoint)
            .collect::<Vec<_>>();
        assert!(checkpoints.contains(&"snapshot_protect_committed".to_owned()));
        let unprotect_checkpoints = orchestrator
            .store()
            .operation_events(&unprotect_operation.operation_id)
            .unwrap()
            .into_iter()
            .map(|event| event.checkpoint)
            .collect::<Vec<_>>();
        assert!(unprotect_checkpoints.contains(&"snapshot_unprotect_committed".to_owned()));
    }

    #[test]
    fn backup_unbind_is_plan_bound_and_removes_only_the_exact_backup_reason() {
        let orchestrator = unavailable_reconcile_orchestrator();
        let protect_operation = orchestrator
            .store()
            .begin_operation(
                winbranch_state::NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch"),
                    operation: "snapshot.protect",
                    request: &json!({}),
                    previous_lifecycle: Some("PLANNED"),
                    checkpoint: "accepted",
                    owner_pid: 1,
                    owner_process_started_at: Some(1),
                    owner_user_sid: Some("sid"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: false,
                },
                &["project/lab/branch/branch/snapshots".to_owned()],
            )
            .unwrap();
        orchestrator.set_active_operation(Some(protect_operation.operation_id.clone()));
        let instance = orchestrator
            .store()
            .active_branch_instance("lab", "branch")
            .unwrap()
            .unwrap();
        let snapshot_id = "11111111-1111-1111-1111-111111111111";
        orchestrator
            .store()
            .insert_managed_snapshot(NewManagedSnapshot {
                snapshot_uuid: snapshot_id,
                branch_instance_id: &instance.branch_instance_id,
                vm_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                parent_snapshot_uuid: None,
                name: "BackupProtected",
                vbox_name_at_create: "BackupProtected",
                user_description: None,
                role: SnapshotRole::Normal,
                state_bundle: &json!({"state":"READY"}),
                attachment_chains: &json!([]),
                created_operation_id: &protect_operation.operation_id,
            })
            .unwrap();
        let manifest = json!({
            "destination_root":"C:\\backup\\fixture",
            "payload_files":[{"relative_path":"disk.vdi","sha256":"aa"}],
        });
        let backup = orchestrator
            .store()
            .create_snapshot_backup(
                &instance.branch_instance_id,
                snapshot_id,
                "source-fingerprint",
                "user-path:c:/backup",
                &manifest,
                &protect_operation.operation_id,
            )
            .unwrap();
        orchestrator
            .store()
            .verify_snapshot_backup(
                &backup.backup_id,
                &manifest,
                Some(&json!({"identity_verified":true,"returned_state":"POWERED_OFF"})),
            )
            .unwrap();
        let protected = orchestrator
            .snapshot_protect("lab", Some("branch"), snapshot_id, Some(&backup.backup_id))
            .unwrap();
        assert!(
            protected
                .blockers
                .protection_reasons
                .contains(&format!("BACKUP_REQUIRED:{}", backup.backup_id))
        );
        orchestrator
            .store()
            .complete_operation(&protect_operation.operation_id, None)
            .unwrap();

        let unbind_operation = orchestrator
            .store()
            .begin_operation(
                winbranch_state::NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch"),
                    operation: "snapshot.backup.unbind",
                    request: &json!({"backup_id":backup.backup_id}),
                    previous_lifecycle: Some("PLANNED"),
                    checkpoint: "accepted",
                    owner_pid: 1,
                    owner_process_started_at: Some(1),
                    owner_user_sid: Some("sid"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: false,
                },
                &[
                    format!("snapshot-backup/{}", backup.backup_id),
                    "project/lab/branch/branch/snapshots".to_owned(),
                ],
            )
            .unwrap();
        orchestrator.set_active_operation(Some(unbind_operation.operation_id.clone()));
        let plan = orchestrator
            .snapshot_backup_unbind_plan("lab", &backup.backup_id)
            .unwrap();
        assert!(plan.backup_protection_present);
        assert!(plan.backup_verified);
        assert!(plan.restore_drilled);
        assert_eq!(plan.snapshot_uuid, snapshot_id);
        let stale = orchestrator
            .snapshot_backup_unbind("lab", &backup.backup_id, "stale-plan")
            .unwrap_err()
            .to_string();
        assert!(stale.contains("PLAN_STALE"));

        let report = orchestrator
            .snapshot_backup_unbind("lab", &backup.backup_id, &plan.plan_hash)
            .unwrap();
        assert_eq!(report.removed_reason, "BACKUP_REQUIRED");
        assert_eq!(report.blockers.protection_reasons, vec!["USER"]);
        assert_eq!(report.receipt.subject_status, "BACKUP_PROTECTION_UNBOUND");
        assert!(
            orchestrator
                .store()
                .snapshot_backup(&backup.backup_id)
                .unwrap()
                .is_some()
        );
        assert!(
            !orchestrator
                .snapshot_backup_unbind_plan("lab", &backup.backup_id)
                .unwrap()
                .backup_protection_present
        );
    }

    #[test]
    fn current_lineage_detection_distinguishes_sibling_leaf() {
        let root = BranchSnapshotNode {
            snapshot_id: "root".to_owned(),
            name: "root".to_owned(),
            description: String::new(),
            timestamp_ms: 1,
            online: false,
            parent_snapshot_id: None,
            child_snapshot_ids: vec!["a".to_owned(), "b".to_owned()],
            attachments: Vec::new(),
        };
        let a = BranchSnapshotNode {
            snapshot_id: "a".to_owned(),
            name: "a".to_owned(),
            description: String::new(),
            timestamp_ms: 2,
            online: false,
            parent_snapshot_id: Some("root".to_owned()),
            child_snapshot_ids: Vec::new(),
            attachments: Vec::new(),
        };
        let b = BranchSnapshotNode {
            snapshot_id: "b".to_owned(),
            name: "b".to_owned(),
            description: String::new(),
            timestamp_ms: 3,
            online: false,
            parent_snapshot_id: Some("root".to_owned()),
            child_snapshot_ids: Vec::new(),
            attachments: Vec::new(),
        };
        let report = tree(vec![root, a, b], Some("b"), false);
        assert!(snapshot_is_current_ancestor(&report, "root"));
        assert!(snapshot_is_current_ancestor(&report, "b"));
        assert!(!snapshot_is_current_ancestor(&report, "a"));
    }

    #[test]
    fn stable_double_read_rejects_a_concurrent_virtualbox_mutation() {
        let first = tree(Vec::new(), None, false);
        assert!(
            !stable_live_reads(first.clone(), first.clone())
                .unwrap()
                .current_state_modified
        );
        let mut changed = first.clone();
        changed.current_state_modified = true;
        assert!(
            stable_live_reads(first.clone(), changed)
                .unwrap_err()
                .to_string()
                .contains("UNSTABLE_LIVE_STATE")
        );
        let mut changed_session = first.clone();
        changed_session.session_state_code = 2;
        assert!(
            stable_live_reads(first, changed_session)
                .unwrap_err()
                .to_string()
                .contains("UNSTABLE_LIVE_STATE")
        );
    }

    #[test]
    fn checkout_confirmation_rejects_stale_or_ambiguous_choices_before_side_effects() {
        ensure_snapshot_checkout_confirmation("fresh", false, None, false, None).unwrap();
        ensure_snapshot_checkout_confirmation("fresh", true, Some("Saved"), false, None).unwrap();
        ensure_snapshot_checkout_confirmation("fresh", true, None, true, Some("fresh")).unwrap();

        let stale = ensure_snapshot_checkout_confirmation(
            "fresh",
            true,
            Some("Saved"),
            false,
            Some("stale"),
        )
        .unwrap_err()
        .to_string();
        assert!(stale.contains("PLAN_STALE"));
        let undecided = ensure_snapshot_checkout_confirmation("fresh", true, None, false, None)
            .unwrap_err()
            .to_string();
        assert!(undecided.contains("WORKING_STATE_MODIFIED"));
        let unconfirmed = ensure_snapshot_checkout_confirmation("fresh", true, None, true, None)
            .unwrap_err()
            .to_string();
        assert!(unconfirmed.contains("PLAN_CONFIRMATION_REQUIRED"));
        let conflicting = ensure_snapshot_checkout_confirmation(
            "fresh",
            true,
            Some("Saved"),
            true,
            Some("fresh"),
        )
        .unwrap_err()
        .to_string();
        assert!(conflicting.contains("CHECKOUT_CHOICE_CONFLICT"));
    }

    #[test]
    fn cold_snapshot_session_requires_powered_off_non_saved_and_unlocked() {
        let ready = tree(Vec::new(), None, false);
        assert!(cold_snapshot_session_ready(&ready));
        let mut unlocking = ready.clone();
        unlocking.session_state_code = 2;
        assert!(!cold_snapshot_session_ready(&unlocking));
        let mut running = ready.clone();
        running.machine_state.powered_off = false;
        running.machine_state.running = true;
        assert!(!cold_snapshot_session_ready(&running));
        let mut saved = ready;
        saved.machine_state.saved = true;
        assert!(!cold_snapshot_session_ready(&saved));
    }

    #[test]
    fn reconcile_classifies_matched_and_managed_marker_drift_without_losing_ownership() {
        let stored = vec![managed_snapshot("managed", "Managed")];
        let live = tree(
            vec![matching_node("managed", "Managed")],
            Some("managed"),
            false,
        );
        assert_eq!(
            compare_stored_live(&instance(), &stored, &live, None, None),
            (ReconcileClassification::Matched, Vec::new())
        );

        let mut damaged = live;
        damaged.nodes[0].description = "damaged marker".to_owned();
        let (classification, drift) =
            compare_stored_live(&instance(), &stored, &damaged, None, None);
        assert_eq!(classification, ReconcileClassification::ManagedDrift);
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].snapshot_uuid, "managed");
        assert_eq!(
            drift[0].classification,
            ReconcileClassification::ManagedDrift
        );
    }

    #[test]
    fn reconcile_matrix_and_precedence_cover_missing_orphaned_foreign_and_external_drift() {
        let stored = vec![managed_snapshot("managed", "Managed")];
        let (classification, drift) = compare_stored_live(
            &instance(),
            &stored,
            &tree(Vec::new(), None, false),
            None,
            None,
        );
        assert_eq!(classification, ReconcileClassification::MissingManaged);
        assert_eq!(
            drift[0].classification,
            ReconcileClassification::MissingManaged
        );

        let orphaned = tree(
            vec![matching_node("orphaned", "Orphaned")],
            Some("orphaned"),
            false,
        );
        assert_eq!(
            compare_stored_live(&instance(), &[], &orphaned, None, None).0,
            ReconcileClassification::OrphanedMarked
        );

        let mut foreign_node = matching_node("foreign", "Foreign");
        foreign_node.description = "created outside WinBranch".to_owned();
        let foreign = tree(vec![foreign_node], Some("foreign"), false);
        assert_eq!(
            compare_stored_live(&instance(), &[], &foreign, None, None).0,
            ReconcileClassification::Foreign
        );

        let matched = tree(
            vec![matching_node("managed", "Managed")],
            Some("managed"),
            false,
        );
        assert_eq!(
            compare_stored_live(
                &instance(),
                &stored,
                &matched,
                Some(&verified_materialization("stale-fingerprint")),
                None,
            )
            .0,
            ReconcileClassification::DriftedExternal
        );

        let previous = SnapshotObservationRecord {
            observation_id: "observation".to_owned(),
            branch_instance_id: "instance".to_owned(),
            observed_at: Utc::now(),
            topology_fingerprint: None,
            metadata_fingerprint: None,
            working_fingerprint: Some("previous-working".to_owned()),
            current_snapshot_uuid: None,
            current_state_modified: None,
            power_state: None,
            session_state: None,
            attachment_chains: None,
            live_tree: None,
            backend_version: Some("test".to_owned()),
            classification: ReconcileClassification::Matched,
            error: None,
        };
        assert_eq!(
            compare_stored_live(&instance(), &stored, &matched, None, Some(&previous)).0,
            ReconcileClassification::DriftedExternal
        );

        let mut managed_drift = matched;
        managed_drift.nodes[0].name = "Renamed".to_owned();
        managed_drift.nodes.push(foreign.nodes[0].clone());
        assert_eq!(
            compare_stored_live(&instance(), &stored, &managed_drift, None, None).0,
            ReconcileClassification::ManagedDrift
        );
    }

    #[test]
    fn clone_attachment_contract_requires_exact_chain_and_mode_relationship() {
        let source = vec![disk_attachment(&["source-leaf", "source-root"])];
        let linked = vec![disk_attachment(&[
            "linked-leaf",
            "source-leaf",
            "source-root",
        ])];
        let full = vec![disk_attachment(&["full-root"])];

        verify_attachment_chains(&linked, &linked).unwrap();
        verify_clone_medium_relationship("LINKED", &source, &linked).unwrap();
        verify_clone_medium_relationship("FULL", &source, &full).unwrap();

        let mut changed = linked.clone();
        changed[0].medium_chain[0].id = "unexpected-leaf".to_owned();
        assert!(verify_attachment_chains(&linked, &changed).is_err());
        assert!(verify_clone_medium_relationship("LINKED", &source, &full).is_err());
        assert!(verify_clone_medium_relationship("FULL", &source, &linked).is_err());
    }

    #[test]
    fn guest_expected_state_requires_kb_debug_additions_agent_and_transport_match() {
        let captured = json!({
            "guest_debug_enabled":false,
            "guest_bcd_debug_enabled":false,
            "kb_state":{
                "requested_kb":"KB5073455",
                "status":"VERIFIED",
                "verification":{
                    "kb":"KB5073455",
                    "hotfix_found":true,
                    "package_match":false,
                    "build":"22631",
                    "ubr":6491
                }
            }
        });
        let health = json!({
            "agent_version":"0.1.0",
            "process_sid":"S-1-5-18",
            "binary_sha256":"a".repeat(64),
        });
        let kb = json!({
            "kb":"KB5073455",
            "hotfix_found":true,
            "package_match":false,
            "build":"22631",
            "ubr":6491
        });
        let transport = json!({"enabled":false,"token_configured":false});
        let evidence = verify_captured_guest_expected_state(
            Some(&captured),
            &ready_guest_additions(),
            &health,
            Some(&kb),
            false,
            &transport,
        )
        .unwrap();
        assert_eq!(evidence.get("matched"), Some(&Value::Bool(true)));

        assert!(
            verify_captured_guest_expected_state(
                Some(&captured),
                &ready_guest_additions(),
                &health,
                Some(&kb),
                true,
                &transport,
            )
            .unwrap_err()
            .to_string()
            .contains("guest debug")
        );
        assert!(
            verify_captured_guest_expected_state(
                Some(&captured),
                &ready_guest_additions(),
                &health,
                Some(&kb),
                false,
                &json!({"enabled":true}),
            )
            .unwrap_err()
            .to_string()
            .contains("TCP transport")
        );

        let legacy_captured = json!({
            "guest_debug_enabled":false,
            "kb_state":captured.get("kb_state").unwrap(),
        });
        assert!(
            verify_captured_guest_expected_state(
                Some(&legacy_captured),
                &ready_guest_additions(),
                &health,
                Some(&kb),
                true,
                &transport,
            )
            .is_ok()
        );
    }

    #[test]
    fn snapshot_evidence_secret_canary_is_rejected_but_hashes_are_allowed() {
        let safe = json!({
            "token_configured":false,
            "token_credential_id":"credential-reference-only",
            "client_certificate_sha256":"a".repeat(64),
            "server_private_key_sha256":"b".repeat(64),
        });
        ensure_snapshot_payload_secret_free(&safe).unwrap();
        for sensitive in [
            json!({"password":"WINBRANCH_SECRET_CANARY"}),
            json!({"nested":{"access-token":"WINBRANCH_SECRET_CANARY"}}),
            json!({"nested":[{"client_private_key":"WINBRANCH_SECRET_CANARY"}]}),
            json!({"data":"-----BEGIN PRIVATE KEY-----\nWINBRANCH_SECRET_CANARY"}),
        ] {
            let error = ensure_snapshot_payload_secret_free(&sensitive)
                .unwrap_err()
                .to_string();
            assert!(error.contains("SNAPSHOT_SECRET_REJECTED"));
            assert!(!error.contains("WINBRANCH_SECRET_CANARY"));
        }
    }

    #[test]
    fn confirmation_disk_binding_excludes_volatile_free_bytes() {
        let first = DiskObservation {
            volume_path: "C:\\fixture".to_owned(),
            capacity_bytes: 1_000,
            free_bytes: 500,
            required_free_after_bytes: 150,
            estimated_peak_bytes: 100,
            required_free_before_bytes: 250,
            policy_version: "policy".to_owned(),
        };
        let mut second = first.clone();
        second.free_bytes = 499;
        let first_binding = disk_plan_binding(&first);
        let second_binding = disk_plan_binding(&second);
        assert_eq!(first_binding, second_binding);
        assert!(first_binding.get("free_bytes").is_none());
        assert_eq!(
            content_hash(&first_binding).unwrap(),
            content_hash(&second_binding).unwrap()
        );
    }

    #[test]
    fn user_selected_backup_root_is_the_logical_failure_domain() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("backup-a");
        let second = directory.path().join("backup-b");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        assert_eq!(
            volume_failure_domain(&first).unwrap(),
            volume_failure_domain(&second).unwrap()
        );
        let first_domain = user_path_failure_domain(&first).unwrap();
        let second_domain = user_path_failure_domain(&second).unwrap();
        assert!(first_domain.starts_with("user-path:"));
        assert_ne!(first_domain, second_domain);
        assert_eq!(first_domain, user_path_failure_domain(&first).unwrap());
    }

    #[test]
    fn verified_delete_evidence_advances_effective_fingerprint_without_new_head() {
        let mut materialization = verified_materialization("before-delete");
        let materialization_id = materialization.materialization_id.clone();
        materialization.latest_verification_evidence = Some(json!({
            "kind":"MANAGED_NON_CURRENT_LEAF_DELETE",
            "fingerprints":{"working":"after-delete"},
            "head_id_unchanged":true,
        }));
        assert_eq!(
            effective_materialization_working_fingerprint(&materialization),
            "after-delete"
        );
        assert_eq!(materialization.materialization_id, materialization_id);
        assert_eq!(
            materialization.verification_state,
            VerificationState::Verified
        );
    }

    #[test]
    fn snapshot_tree_limit_is_explicit_and_never_silently_truncates() {
        ensure_snapshot_tree_limit(200, "live").unwrap();
        let error = ensure_snapshot_tree_limit(201, "live")
            .unwrap_err()
            .to_string();
        assert!(error.contains("SNAPSHOT_TREE_LIMIT_EXCEEDED"));
        assert!(error.contains("201"));
        assert!(error.contains("at most 200"));
        assert!(error.contains("will not silently truncate"));
    }

    #[test]
    fn clone_journal_covers_every_recoverable_commit_boundary() {
        let source = include_str!("snapshot.rs");
        let requested = source
            .find("\"branch_clone_vbox_requested\"")
            .expect("clone side-effect request checkpoint");
        let observed = source
            .find("\"branch_clone_vbox_observed\"")
            .expect("clone VirtualBox observation checkpoint");
        let bound = source
            .find("\"branch_clone_resources_bound\"")
            .expect("clone durable resource bind checkpoint");
        let edge = source
            .find("\"branch_clone_edge_committed\"")
            .expect("clone edge checkpoint");
        let pending = source
            .find("\"branch_clone_pending_committed\"")
            .expect("clone materialization checkpoint");
        assert!(requested < observed && observed < bound && bound < edge && edge < pending);
        let recovery = source
            .find("\"branch_clone_bound_recovery_committed\"")
            .expect("durably bound clone recovery checkpoint");
        let quarantine = source
            .find("\"QUARANTINED_MANUAL_ACTION\"")
            .expect("partial target quarantine disposition");
        assert!(recovery > pending);
        assert!(quarantine > recovery);
    }

    #[test]
    fn backup_hash_checkpoint_cannot_skip_a_requested_restore_drill() {
        assert!(!snapshot_recovery_commit_checkpoint(
            "snapshot_backup_hashes_verified"
        ));
        assert!(snapshot_recovery_commit_checkpoint(
            "snapshot_backup_verification_committed"
        ));
        let source = include_str!("snapshot.rs");
        let source = &source[source.find("pub fn snapshot_backup_verify").unwrap()..];
        let requested = source
            .find("\"snapshot_backup_restore_drill_requested\"")
            .unwrap();
        let observed = source
            .find("\"snapshot_backup_restore_drill_observed\"")
            .unwrap();
        let committed = source
            .find("\"snapshot_backup_verification_committed\"")
            .unwrap();
        assert!(requested < observed && observed < committed);
        assert!(source.contains("\"RECOVERED_BACKUP_RESTORE_DRILL\""));
        assert!(source.contains("\"side_effect_repeated\":false"));
        assert!(source.contains("/WinBranch/BackupDrills"));
        assert!(source.contains("delete_owned_machine"));
        assert!(source.contains("\"drill_target_absent\""));
    }

    #[test]
    fn snapshot_fault_matrix_has_requested_observed_and_committed_boundaries() {
        let source = include_str!("snapshot.rs");
        for checkpoints in [
            [
                "snapshot_create_vbox_requested",
                "snapshot_create_vbox_observed",
                "snapshot_create_db_committed",
            ],
            [
                "snapshot_checkout_restore_requested",
                "snapshot_checkout_restore_observed",
                "snapshot_checkout_pending_committed",
            ],
            [
                "snapshot_delete_vbox_requested",
                "snapshot_delete_vbox_observed",
                "snapshot_delete_tombstoned",
            ],
            [
                "branch_clone_vbox_requested",
                "branch_clone_vbox_observed",
                "branch_clone_pending_committed",
            ],
            [
                "snapshot_backup_full_clone_requested",
                "snapshot_backup_full_clone_observed",
                "snapshot_backup_manifest_committed",
            ],
            [
                "snapshot_backup_restore_drill_requested",
                "snapshot_backup_restore_drill_observed",
                "snapshot_backup_verification_committed",
            ],
        ] {
            let requested = source
                .find(checkpoints[0])
                .unwrap_or_else(|| panic!("missing requested checkpoint {}", checkpoints[0]));
            let observed = source
                .find(checkpoints[1])
                .unwrap_or_else(|| panic!("missing observed checkpoint {}", checkpoints[1]));
            let committed = source
                .find(checkpoints[2])
                .unwrap_or_else(|| panic!("missing commit checkpoint {}", checkpoints[2]));
            assert!(
                requested < observed && observed < committed,
                "journal checkpoints are out of order: {checkpoints:?}"
            );
            assert!(!snapshot_recovery_commit_checkpoint(checkpoints[0]));
            assert!(!snapshot_recovery_commit_checkpoint(checkpoints[1]));
            assert!(snapshot_recovery_commit_checkpoint(checkpoints[2]));
        }
        let verify_requested = source
            .find("snapshot_verify_guest_start_requested")
            .unwrap();
        let verify_committed = source.find("snapshot_materialization_verified").unwrap();
        assert!(verify_requested < verify_committed);
        assert!(snapshot_recovery_commit_checkpoint(
            "snapshot_materialization_verified"
        ));
        let preserve_requested = source.find("snapshot_checkout_preserve_requested").unwrap();
        let preserve_observed = source.find("snapshot_checkout_preserve_observed").unwrap();
        let preserve_committed = source.find("snapshot_checkout_preserve_committed").unwrap();
        assert!(preserve_requested < preserve_observed && preserve_observed < preserve_committed);
        assert!(!snapshot_recovery_commit_checkpoint(
            "snapshot_checkout_preserve_committed"
        ));
        let anchor_requested = source.find("branch_clone_anchor_requested").unwrap();
        let anchor_observed = source.find("branch_clone_anchor_observed").unwrap();
        let anchor_committed = source.find("branch_clone_anchor_committed").unwrap();
        assert!(anchor_requested < anchor_observed && anchor_observed < anchor_committed);
        assert!(source.contains("RESTARTED_FROM_COMMITTED_CLONE_ANCHOR"));
        assert!(source.contains("\"anchor_side_effect_repeated\":false"));
        let state_source = include_str!("../../state/src/snapshot.rs");
        assert!(state_source.contains("WINBRANCH_TEST_ABORT_AFTER_OPERATION_EVENT"));
        assert!(state_source.contains("std::process::abort()"));
    }

    #[test]
    fn external_host_debugger_process_state_is_not_a_snapshot_gate() {
        let source = include_str!("snapshot.rs");
        let start = source.find("fn ensure_snapshot_checkout_allowed").unwrap();
        let end = source[start..]
            .find("fn ensure_live_mutation_safe")
            .map(|offset| start + offset)
            .unwrap();
        let gate = &source[start..end];
        for forbidden in ["host_debugger", "windbg_pid", "legacy_"] {
            assert!(
                !gate.contains(forbidden),
                "external host process state must not block snapshot mutation: {forbidden}"
            );
        }
        assert!(!source.contains(concat!("set_native_branch_", "host_debugger")));
    }

    #[test]
    fn snapshot_payload_test_reuses_clean_revert_destroy_lifecycle() {
        let source = include_str!("snapshot.rs");
        let start = source.find("fn snapshot_test_workload").unwrap();
        let end = source[start..]
            .find("pub fn snapshot_test_recover")
            .map(|offset| start + offset)
            .unwrap();
        let implementation = &source[start..end];
        let return_point = implementation
            .find("\"test-return-point\"")
            .expect("clean return point");
        let branch_start = implementation
            .find("self.start_branch")
            .expect("disposable branch start");
        let payload = implementation
            .find("self.snapshot_payload_execute")
            .expect("payload workload");
        let branch_stop = implementation
            .find("self.stop_branch")
            .expect("disposable branch stop");
        let external_result = implementation
            .find("write_external_json_atomic")
            .expect("external result commit");
        let revert = implementation
            .find("restore_branch_snapshot")
            .expect("return-point revert");
        let destroy = implementation
            .find("self.destroy_branch")
            .expect("disposable branch destroy");
        assert!(
            return_point < branch_start
                && branch_start < payload
                && payload < branch_stop
                && branch_stop < external_result
                && external_result < revert
                && revert < destroy
        );
        assert!(implementation.contains("\"workload_hash\""));
        assert!(
            include_str!("native.rs")
                .contains("\"CLEAN_EPHEMERAL_SNAPSHOT_CLONE_SINGLE_WORKLOAD\"")
        );
    }

    #[test]
    fn snapshot_test_clean_verification_uses_pending_scoped_guest_helpers() {
        let source = include_str!("snapshot.rs");
        let start = source.find("fn verify_snapshot_test_target").unwrap();
        let end = source[start..]
            .find("fn snapshot_fingerprints")
            .map(|offset| start + offset)
            .unwrap();
        let implementation = &source[start..end];
        assert!(implementation.contains("start_pending_snapshot_test_branch_with_backend"));
        assert!(implementation.contains("pending_snapshot_test_branch_identity_with_backend"));
        assert!(!implementation.contains("self.start_branch_with_backend("));
        assert!(!implementation.contains("self.branch_identity_with_backend("));
    }
}
