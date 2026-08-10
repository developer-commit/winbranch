use crate::*;
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::path::Path;
use winbranch_domain::content_hash;
use winbranch_orchestrator::{NativeOrchestrator, PayloadExecutionProfile};
use winbranch_state::StateStore;

#[derive(Debug)]
pub struct TrackedOperationSpec {
    pub project_id: String,
    pub branch_id: Option<String>,
    pub operation: &'static str,
    pub request: Value,
    pub previous_lifecycle: Option<String>,
    pub resource_keys: Vec<String>,
    pub cancellable: bool,
}

pub fn tracked_operation_spec(
    command: &Command,
    project: &str,
    store: &StateStore,
    orchestrator: &NativeOrchestrator,
) -> Result<Option<TrackedOperationSpec>> {
    let spec = match command {
        Command::Project {
            command: ProjectCommand::Use { project_id },
        } => global_operation_spec(
            "project.cursor.use",
            json!({"project_id":project_id}),
            "workspace/current-project".to_owned(),
            false,
        ),
        Command::Credential {
            command:
                CredentialCommand::Set {
                    credential_id,
                    username,
                },
        } => global_operation_spec(
            "credential.set",
            json!({"credential_id": credential_id, "username": username}),
            format!("global/credential/{credential_id}"),
            false,
        ),
        Command::Iso {
            command: IsoCommand::Register { path },
        } => global_operation_spec(
            "iso.register",
            json!({"path": path}),
            "global/iso-registry".to_owned(),
            true,
        ),
        Command::Iso {
            command: IsoCommand::Scan,
        } => global_operation_spec(
            "iso.scan",
            json!({}),
            "global/iso-registry".to_owned(),
            true,
        ),
        Command::Base {
            command: BaseCommand::Create { spec },
        } => {
            let loaded = orchestrator.load_base_spec(spec)?;
            tracked_base_operation_spec(
                store,
                &loaded.spec.project,
                &loaded.spec.base_id,
                "base.create",
                json!({"spec": loaded.source_path}),
                true,
            )?
        }
        Command::Base {
            command: BaseCommand::Resume { base_id, spec },
        } => tracked_base_operation_spec(
            store,
            project,
            base_id,
            "base.resume",
            json!({"base_id": base_id, "spec": spec}),
            true,
        )?,
        Command::Base {
            command:
                BaseCommand::Destroy {
                    base_id,
                    confirm,
                    dry_run,
                    confirm_plan,
                },
        } => {
            if *dry_run {
                return Ok(None);
            }
            tracked_base_operation_spec(
                store,
                project,
                base_id,
                "base.destroy",
                json!({"base_id": base_id, "confirm": confirm, "confirm_plan":confirm_plan}),
                false,
            )?
        }
        Command::Use { branch_id } => TrackedOperationSpec {
            project_id: project.to_owned(),
            branch_id: Some(branch_id.clone()),
            operation: "project.cursor.use",
            request: json!({"branch_id": branch_id}),
            previous_lifecycle: None,
            resource_keys: vec![format!("project/{project}/cursor")],
            cancellable: false,
        },
        Command::Kb {
            command: KbCommand::Select { branch, guid },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "kb.select",
            json!({"branch": branch, "guid": guid}),
            false,
        )?,
        Command::Kb {
            command:
                KbCommand::Reject {
                    branch,
                    guid,
                    reason,
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "kb.reject",
            json!({"branch": branch, "guid": guid, "reason": reason}),
            false,
        )?,
        Command::Branch {
            command: BranchCommand::Create { base, kb, name },
        } => {
            let normalized_kb = kb.as_ref().map(|value| value.to_ascii_uppercase());
            let branch_id = name.clone().unwrap_or_else(|| {
                normalized_kb.as_deref().map_or_else(
                    || format!("{base}-control"),
                    |kb| format!("{base}-{}", kb.to_ascii_lowercase()),
                )
            });
            let mut spec = tracked_base_operation_spec(
                store,
                project,
                base,
                "branch.create",
                json!({"base_id": base, "branch_id": branch_id, "kb": normalized_kb}),
                true,
            )?;
            spec.branch_id = Some(branch_id.clone());
            spec.resource_keys
                .push(format!("project/{project}/branch/{branch_id}"));
            if let Some(existing) = store.native_branch(project, &branch_id)? {
                spec.previous_lifecycle = Some(existing.state.to_string());
                if let Some(vm_uuid) = existing.vm_uuid {
                    spec.resource_keys.push(format!("vm/{vm_uuid}"));
                }
            }
            spec
        }
        Command::Branch {
            command:
                BranchCommand::Abandon {
                    branch_id,
                    policy,
                    reason,
                    dry_run,
                    confirm_plan,
                },
        } => {
            if *dry_run {
                return Ok(None);
            }
            tracked_branch_operation_spec(
                store,
                project,
                Some(branch_id),
                if matches!(policy, BranchAbandonPolicyArg::Delete) {
                    "branch.destroy"
                } else {
                    "branch.abandon"
                },
                json!({
                    "branch_id":branch_id,
                    "policy":policy,
                    "reason":reason,
                    "confirm_plan":confirm_plan,
                }),
                false,
            )?
        }
        Command::Branch {
            command:
                BranchCommand::Clone {
                    source_branch,
                    source_snapshot,
                    source_working,
                    checkpoint,
                    name,
                    mode,
                    stop,
                    no_use,
                },
        } => {
            let mut spec = tracked_branch_operation_spec(
                store,
                project,
                Some(source_branch),
                "branch.clone.snapshot",
                json!({
                    "source_branch":source_branch,
                    "source_snapshot":source_snapshot,
                    "source_working":source_working,
                    "checkpoint":checkpoint,
                    "target_branch":name,
                    "mode":mode,
                    "stop":stop,
                    "no_use":no_use,
                }),
                true,
            )?;
            spec.resource_keys
                .push(format!("project/{project}/branch/{name}"));
            spec.resource_keys
                .push(format!("project/{project}/branch-target-path/{name}"));
            if !*no_use {
                spec.resource_keys.push(format!("project/{project}/cursor"));
            }
            spec
        }
        Command::Branch {
            command: BranchCommand::Resume { branch_id },
        } => tracked_branch_operation_spec(
            store,
            project,
            Some(branch_id),
            "branch.resume",
            json!({"branch": branch_id}),
            true,
        )?,
        Command::Branch {
            command:
                BranchCommand::Stop {
                    branch,
                    force,
                    dry_run,
                    confirm_plan,
                },
        } => {
            if *dry_run {
                return Ok(None);
            }
            tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "branch.stop",
                json!({"branch": branch, "force": force, "confirm_plan":confirm_plan}),
                true,
            )?
        }
        Command::Branch {
            command: BranchCommand::Start { branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "branch.start",
            json!({"branch": branch}),
            true,
        )?,
        Command::Branch {
            command: BranchCommand::Identity { branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "branch.identity.refresh",
            json!({"branch": branch}),
            true,
        )?,
        Command::Branch {
            command: BranchCommand::Screenshot { branch, output },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "branch.screenshot",
            json!({"branch": branch, "output": output}),
            true,
        )?,
        Command::Branch {
            command:
                BranchCommand::Powershell {
                    script,
                    branch,
                    timeout_seconds,
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "branch.powershell",
            json!({"branch": branch, "script": script, "timeout_seconds": timeout_seconds}),
            true,
        )?,
        Command::Branch {
            command: BranchCommand::Destroy { dry_run: true, .. },
        }
        | Command::Destroy { dry_run: true, .. } => return Ok(None),
        Command::Branch {
            command:
                BranchCommand::Destroy {
                    branch_id,
                    confirm,
                    dry_run: false,
                    confirm_plan,
                },
        }
        | Command::Destroy {
            branch_id,
            confirm,
            dry_run: false,
            confirm_plan,
        } => tracked_branch_operation_spec(
            store,
            project,
            Some(branch_id),
            "branch.destroy",
            json!({"branch": branch_id, "confirm": confirm, "confirm_plan": confirm_plan}),
            false,
        )?,
        Command::Branch {
            command: BranchCommand::History { .. },
        }
        | Command::Artifact {
            command:
                ArtifactCommand::List { .. }
                | ArtifactCommand::Verify { .. }
                | ArtifactCommand::Prune { dry_run: true, .. },
        } => return Ok(None),
        Command::Artifact {
            command:
                ArtifactCommand::Export {
                    artifact_id,
                    destination,
                },
        } => {
            let artifact = store.artifact(artifact_id)?.ok_or_else(|| {
                anyhow::anyhow!("ARTIFACT_NOT_FOUND: artifact {artifact_id:?} does not exist")
            })?;
            if artifact.project_id != project {
                bail!(
                    "ARTIFACT_PROJECT_MISMATCH: artifact {artifact_id} belongs to project {}",
                    artifact.project_id
                );
            }
            TrackedOperationSpec {
                project_id: project.to_owned(),
                branch_id: Some(artifact.branch_id.clone()),
                operation: "artifact.export",
                request: json!({"artifact_id":artifact_id,"destination":destination}),
                previous_lifecycle: None,
                resource_keys: vec![
                    format!("artifact/{artifact_id}"),
                    format!("artifact-export/{}", content_hash(&json!(destination))?),
                ],
                cancellable: true,
            }
        }
        Command::Artifact {
            command:
                ArtifactCommand::Prune {
                    branch,
                    dry_run: false,
                    confirm_plan,
                },
        } => {
            let branch_id = branch.clone().or(store.cursor(project)?).ok_or_else(|| {
                anyhow::anyhow!("project {project:?} has no current branch cursor")
            })?;
            TrackedOperationSpec {
                project_id: project.to_owned(),
                branch_id: Some(branch_id.clone()),
                operation: "artifact.prune",
                request: json!({"branch":branch_id,"confirm_plan":confirm_plan}),
                previous_lifecycle: None,
                resource_keys: vec![format!("project/{project}/artifact-history/{branch_id}")],
                cancellable: false,
            }
        }
        Command::Snapshot { command } => match command {
            SnapshotCommand::List { .. }
            | SnapshotCommand::Tree { .. }
            | SnapshotCommand::Current { .. }
            | SnapshotCommand::Show { .. }
            | SnapshotCommand::Checkout { dry_run: true, .. }
            | SnapshotCommand::Delete { dry_run: true, .. }
            | SnapshotCommand::Protections { .. }
            | SnapshotCommand::Unprotect { dry_run: true, .. }
            | SnapshotCommand::Backup {
                command:
                    SnapshotBackupCommand::Unbind { dry_run: true, .. }
                    | SnapshotBackupCommand::Delete { dry_run: true, .. },
            } => return Ok(None),
            SnapshotCommand::Create {
                name,
                branch,
                description,
                stop,
            } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.create",
                json!({"branch":branch,"name":name,"description":description,"stop":stop}),
                true,
            )?,
            SnapshotCommand::Checkout {
                reference,
                branch,
                stop,
                preserve_current_as,
                discard_working_state,
                dry_run: false,
                confirm_plan,
            } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.checkout",
                json!({
                    "branch":branch,
                    "reference":reference,
                    "stop":stop,
                    "preserve_current_as":preserve_current_as,
                    "discard_working_state":discard_working_state,
                    "dry_run":false,
                    "confirm_plan":confirm_plan,
                }),
                true,
            )?,
            SnapshotCommand::Verify {
                branch,
                start_and_return,
            } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.verify",
                json!({"branch":branch,"start_and_return":start_and_return}),
                true,
            )?,
            SnapshotCommand::Reconcile { branch } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.reconcile",
                json!({"branch":branch}),
                false,
            )?,
            SnapshotCommand::Delete {
                reference,
                branch,
                dry_run: false,
                confirm_plan,
            } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.delete",
                json!({"branch":branch,"reference":reference,"confirm_plan":confirm_plan}),
                false,
            )?,
            SnapshotCommand::Protect {
                reference,
                branch,
                require_backup,
            } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.protect",
                json!({"branch":branch,"reference":reference,"require_backup":require_backup}),
                false,
            )?,
            SnapshotCommand::Unprotect {
                reference,
                branch,
                dry_run: false,
                confirm_plan,
            } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.unprotect",
                json!({"branch":branch,"reference":reference,"confirm_plan":confirm_plan}),
                false,
            )?,
            SnapshotCommand::Test {
                reference,
                branch,
                profile,
                results,
            } => {
                let mut spec = tracked_branch_operation_spec(
                    store,
                    project,
                    branch.as_deref(),
                    "snapshot.test",
                    json!({
                        "branch":branch,
                        "reference":reference,
                        "profile":profile,
                        "results":results,
                    }),
                    true,
                )?;
                spec.resource_keys
                    .push(format!("project/{project}/snapshot-tests"));
                spec.resource_keys.push(format!(
                    "snapshot-test-results/{}",
                    content_hash(&json!(results))?
                ));
                spec
            }
            SnapshotCommand::PayloadTest {
                reference,
                source,
                name,
                entry,
                argv,
                timeout_seconds,
                execution_profile,
                results,
                branch,
            } => {
                let mut spec = tracked_branch_operation_spec(
                    store,
                    project,
                    branch.as_deref(),
                    "snapshot.payload-test",
                    json!({
                        "branch":branch,
                        "reference":reference,
                        "source":source,
                        "name":name,
                        "entry":entry,
                        "argv":argv,
                        "timeout_seconds":timeout_seconds,
                        "execution_profile":PayloadExecutionProfile::from(*execution_profile).as_str(),
                        "results":results,
                    }),
                    true,
                )?;
                spec.resource_keys
                    .push(format!("project/{project}/snapshot-tests"));
                spec.resource_keys.push(format!(
                    "snapshot-test-results/{}",
                    content_hash(&json!(results))?
                ));
                spec
            }
            SnapshotCommand::TestRecover { test_run_id } => {
                let run = store.snapshot_test_run(test_run_id)?.ok_or_else(|| {
                    anyhow::anyhow!("snapshot test run {test_run_id:?} does not exist")
                })?;
                let source = store
                    .branch_instance(&run.source_branch_instance_id)?
                    .ok_or_else(|| anyhow::anyhow!("snapshot test source instance is missing"))?;
                if source.project_id != project {
                    bail!(
                        "snapshot test run {test_run_id} belongs to project {}",
                        source.project_id
                    );
                }
                let mut resource_keys = vec![
                    format!("snapshot-test-run/{test_run_id}"),
                    format!(
                        "project/{project}/branch-instance/{}/snapshots",
                        source.branch_instance_id
                    ),
                ];
                if let Some(target) = run.ephemeral_branch_instance_id.as_deref() {
                    resource_keys.push(format!(
                        "project/{project}/branch-instance/{target}/snapshots"
                    ));
                }
                TrackedOperationSpec {
                    project_id: project.to_owned(),
                    branch_id: Some(source.branch_id),
                    operation: "snapshot.test.recover",
                    request: json!({"test_run_id":test_run_id}),
                    previous_lifecycle: None,
                    resource_keys,
                    cancellable: false,
                }
            }
            SnapshotCommand::Backup {
                command:
                    SnapshotBackupCommand::Create {
                        reference,
                        branch,
                        destination,
                    },
            } => {
                let mut spec = tracked_branch_operation_spec(
                    store,
                    project,
                    branch.as_deref(),
                    "snapshot.backup.create",
                    json!({
                        "branch":branch,
                        "reference":reference,
                        "destination":destination,
                    }),
                    true,
                )?;
                spec.resource_keys.push(format!(
                    "backup-destination/{}",
                    content_hash(&json!(destination))?
                ));
                spec
            }
            SnapshotCommand::Backup {
                command:
                    SnapshotBackupCommand::Verify {
                        backup_id,
                        restore_drill,
                    },
            } => {
                let backup = store.snapshot_backup(backup_id)?.ok_or_else(|| {
                    anyhow::anyhow!("snapshot backup {backup_id:?} does not exist")
                })?;
                let instance = store
                    .branch_instance(&backup.branch_instance_id)?
                    .ok_or_else(|| anyhow::anyhow!("backup source branch instance is missing"))?;
                if instance.project_id != project {
                    bail!(
                        "backup {backup_id} belongs to project {}",
                        instance.project_id
                    );
                }
                let mut resource_keys = vec![
                    format!("snapshot-backup/{backup_id}"),
                    format!(
                        "project/{project}/branch-instance/{}/snapshots",
                        instance.branch_instance_id
                    ),
                ];
                if let Some(machine_id) = backup
                    .manifest
                    .get("backup_machine_id")
                    .and_then(Value::as_str)
                {
                    resource_keys.push(format!("vm/{machine_id}"));
                }
                TrackedOperationSpec {
                    project_id: project.to_owned(),
                    branch_id: Some(instance.branch_id),
                    operation: "snapshot.backup.verify",
                    request: json!({"backup_id":backup_id,"restore_drill":restore_drill}),
                    previous_lifecycle: None,
                    resource_keys,
                    cancellable: *restore_drill,
                }
            }
            SnapshotCommand::Backup {
                command:
                    SnapshotBackupCommand::Unbind {
                        backup_id,
                        dry_run: false,
                        confirm_plan,
                    },
            } => {
                let backup = store.snapshot_backup(backup_id)?.ok_or_else(|| {
                    anyhow::anyhow!("snapshot backup {backup_id:?} does not exist")
                })?;
                let instance = store
                    .branch_instance(&backup.branch_instance_id)?
                    .ok_or_else(|| anyhow::anyhow!("backup source branch instance is missing"))?;
                if instance.project_id != project {
                    bail!(
                        "backup {backup_id} belongs to project {}",
                        instance.project_id
                    );
                }
                TrackedOperationSpec {
                    project_id: project.to_owned(),
                    branch_id: Some(instance.branch_id),
                    operation: "snapshot.backup.unbind",
                    request: json!({
                        "backup_id":backup_id,
                        "confirm_plan":confirm_plan,
                    }),
                    previous_lifecycle: None,
                    resource_keys: vec![
                        format!("snapshot-backup/{backup_id}"),
                        format!(
                            "project/{project}/branch-instance/{}/snapshots",
                            instance.branch_instance_id
                        ),
                    ],
                    cancellable: false,
                }
            }
            SnapshotCommand::Backup {
                command:
                    SnapshotBackupCommand::Delete {
                        backup_id,
                        dry_run: false,
                        confirm_plan,
                    },
            } => {
                let backup = store.snapshot_backup(backup_id)?.ok_or_else(|| {
                    anyhow::anyhow!("snapshot backup {backup_id:?} does not exist")
                })?;
                if backup.deleted_at.is_some() {
                    bail!("SNAPSHOT_BACKUP_DELETED: backup {backup_id} is already deleted");
                }
                let instance = store
                    .branch_instance(&backup.branch_instance_id)?
                    .ok_or_else(|| anyhow::anyhow!("backup source branch instance is missing"))?;
                if instance.project_id != project {
                    bail!(
                        "backup {backup_id} belongs to project {}",
                        instance.project_id
                    );
                }
                let mut resource_keys = vec![format!("snapshot-backup/{backup_id}")];
                if let Some(machine_id) = backup
                    .manifest
                    .get("backup_machine_id")
                    .and_then(Value::as_str)
                {
                    resource_keys.push(format!("vm/{machine_id}"));
                }
                if let Some(destination_root) = backup
                    .manifest
                    .get("destination_root")
                    .and_then(Value::as_str)
                {
                    resource_keys.push(format!(
                        "backup-destination/{}",
                        content_hash(&json!(destination_root))?
                    ));
                }
                TrackedOperationSpec {
                    project_id: project.to_owned(),
                    branch_id: Some(instance.branch_id),
                    operation: "snapshot.backup.delete",
                    request: json!({
                        "backup_id":backup_id,
                        "confirm_plan":confirm_plan,
                    }),
                    previous_lifecycle: None,
                    resource_keys,
                    cancellable: false,
                }
            }
        },
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command:
                        AgentTcpCommand::Enable {
                            branch,
                            host_port,
                            guest_port,
                        },
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "agent.tcp.enable",
            json!({"branch": branch, "host_port": host_port, "guest_port": guest_port}),
            true,
        )?,
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command: AgentTcpCommand::Disable { branch },
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "agent.tcp.disable",
            json!({"branch": branch}),
            true,
        )?,
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command: AgentTcpCommand::Cancel { request_id, branch },
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "agent.tcp.cancel",
            json!({"branch": branch, "request_id": request_id}),
            false,
        )?,
        Command::Driver {
            command: DriverCommand::Inventory { branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "driver.inventory",
            json!({"branch": branch}),
            true,
        )?,
        Command::Driver {
            command: DriverCommand::Collect { service, branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "driver.collect",
            json!({"branch": branch, "service": service}),
            true,
        )?,
        Command::File {
            command:
                FileCommand::Put {
                    source,
                    destination,
                    branch,
                    create_dirs,
                    overwrite,
                    dry_run,
                    confirm_plan,
                },
        } => {
            if *dry_run {
                return Ok(None);
            }
            tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "file.put",
                json!({"branch": branch, "source": source, "destination": destination, "create_dirs": create_dirs, "overwrite": overwrite, "confirm_plan":confirm_plan}),
                true,
            )?
        }
        Command::File {
            command:
                FileCommand::Get {
                    source,
                    destination,
                    branch,
                    create_dirs,
                    overwrite,
                    dry_run,
                    confirm_plan,
                },
        } => {
            if *dry_run {
                return Ok(None);
            }
            tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "file.get",
                json!({"branch": branch, "source": source, "destination": destination, "create_dirs": create_dirs, "overwrite": overwrite, "confirm_plan":confirm_plan}),
                true,
            )?
        }
        Command::Payload {
            command:
                PayloadCommand::Stage {
                    source,
                    name,
                    entry,
                    branch,
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "payload.stage",
            json!({"branch":branch,"source":source,"name":name,"entry":entry}),
            true,
        )?,
        Command::Payload {
            command:
                PayloadCommand::Run {
                    payload_id,
                    argv,
                    timeout_seconds,
                    execution_profile,
                    dry_run,
                    confirm_plan,
                    branch,
                },
        } => {
            if *dry_run || confirm_plan.is_none() {
                return Ok(None);
            }
            let mut spec = tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "payload.run",
                json!({
                    "branch":branch,
                    "payload_id":payload_id,
                    "argv":argv,
                    "timeout_seconds":timeout_seconds,
                    "execution_profile":PayloadExecutionProfile::from(*execution_profile).as_str(),
                    "confirm_plan":confirm_plan,
                }),
                true,
            )?;
            spec.resource_keys
                .push(format!("project/{project}/payload/{payload_id}"));
            spec
        }
        Command::Payload {
            command:
                PayloadCommand::RunRecover {
                    run_id,
                    dry_run,
                    confirm_plan,
                    branch,
                },
        } => {
            if *dry_run || confirm_plan.is_none() {
                return Ok(None);
            }
            let mut spec = tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "payload.run.recover",
                json!({
                    "branch":branch,
                    "run_id":run_id,
                    "confirm_plan":confirm_plan,
                }),
                false,
            )?;
            spec.resource_keys
                .push(format!("project/{project}/payload-run/{run_id}"));
            spec
        }
        Command::Payload {
            command:
                PayloadCommand::Delete {
                    payload_id,
                    dry_run,
                    confirm_plan,
                    branch,
                },
        } => {
            if *dry_run || confirm_plan.is_none() {
                return Ok(None);
            }
            let mut spec = tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "payload.delete",
                json!({
                    "branch":branch,
                    "payload_id":payload_id,
                    "confirm_plan":confirm_plan,
                }),
                true,
            )?;
            spec.resource_keys
                .push(format!("project/{project}/payload/{payload_id}"));
            spec
        }
        Command::Debug {
            command:
                DebugCommand::Guest {
                    command: DebugGuestCommand::Enable { branch },
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "debug.guest.enable",
            json!({"branch": branch}),
            true,
        )?,
        Command::Debug {
            command:
                DebugCommand::Guest {
                    command: DebugGuestCommand::Disable { branch },
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "debug.guest.disable",
            json!({"branch": branch}),
            true,
        )?,
        Command::Debug {
            command: DebugCommand::Enable { branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "debug.guest.enable",
            json!({"branch": branch}),
            true,
        )?,
        Command::Debug {
            command: DebugCommand::Disable { branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "debug.guest.disable",
            json!({"branch": branch}),
            true,
        )?,
        Command::Collect { branch } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "artifact.collect",
            json!({"branch": branch}),
            true,
        )?,
        Command::Operation {
            command:
                OperationCommand::Recover {
                    operation_id,
                    stale_after_seconds,
                },
        } => {
            let source = store
                .operation(operation_id)?
                .ok_or_else(|| anyhow::anyhow!("operation {operation_id:?} does not exist"))?;
            TrackedOperationSpec {
                project_id: source.project_id,
                branch_id: source.branch_id,
                operation: "operation.recover",
                request: json!({
                    "source_operation_id": operation_id,
                    "stale_after_seconds": stale_after_seconds,
                }),
                previous_lifecycle: None,
                resource_keys: vec![format!("operation/{operation_id}")],
                cancellable: false,
            }
        }
        Command::Operation {
            command: OperationCommand::Resume { operation_id },
        } => {
            let source = store
                .operation(operation_id)?
                .ok_or_else(|| anyhow::anyhow!("operation {operation_id:?} does not exist"))?;
            if let Some(branch_id) = source.branch_id.as_deref() {
                let mut spec = tracked_branch_operation_spec(
                    store,
                    &source.project_id,
                    Some(branch_id),
                    "operation.resume",
                    json!({"source_operation_id": operation_id}),
                    true,
                )?;
                if source.operation == "branch.clone.snapshot"
                    && let Some(target) =
                        source.request.get("target_branch").and_then(Value::as_str)
                {
                    spec.resource_keys
                        .push(format!("project/{}/branch/{target}", source.project_id));
                    spec.resource_keys.push(format!(
                        "project/{}/branch-target-path/{target}",
                        source.project_id
                    ));
                }
                if source.operation == "snapshot.backup.create"
                    && let Some(destination) =
                        source.request.get("destination").and_then(Value::as_str)
                {
                    spec.resource_keys.push(format!(
                        "backup-destination/{}",
                        content_hash(&json!(destination))?
                    ));
                }
                spec
            } else if let Some(base_id) = source.request.get("base_id").and_then(Value::as_str) {
                tracked_base_operation_spec(
                    store,
                    &source.project_id,
                    base_id,
                    "operation.resume",
                    json!({"source_operation_id": operation_id}),
                    true,
                )?
            } else if let Some(spec_path) = source.request.get("spec").and_then(Value::as_str) {
                let loaded = orchestrator.load_base_spec(Path::new(spec_path))?;
                tracked_base_operation_spec(
                    store,
                    &loaded.spec.project,
                    &loaded.spec.base_id,
                    "operation.resume",
                    json!({"source_operation_id": operation_id}),
                    true,
                )?
            } else {
                bail!(
                    "operation {operation_id:?} does not contain a resumable branch or base target"
                );
            }
        }
        Command::Doctor
        | Command::Project {
            command: ProjectCommand::List | ProjectCommand::Current,
        }
        | Command::Privilege { .. }
        | Command::Credential {
            command:
                CredentialCommand::Status { .. }
                | CredentialCommand::Reveal { .. }
                | CredentialCommand::Show { .. },
        }
        | Command::Iso {
            command: IsoCommand::List | IsoCommand::Inspect { .. },
        }
        | Command::Base {
            command: BaseCommand::Status { .. },
        }
        | Command::Operation { .. }
        | Command::Kb {
            command: KbCommand::Candidates { .. } | KbCommand::Status { .. },
        }
        | Command::Current
        | Command::Status { .. }
        | Command::Agent {
            command:
                AgentCommand::Tcp {
                    command:
                        AgentTcpCommand::Status { .. }
                        | AgentTcpCommand::Active { .. }
                        | AgentTcpCommand::Journal { .. },
                }
                | AgentCommand::Diagnostics { .. },
        }
        | Command::File {
            command: FileCommand::Root { .. },
        }
        | Command::Payload {
            command:
                PayloadCommand::List { .. }
                | PayloadCommand::Show { .. }
                | PayloadCommand::Runs { .. }
                | PayloadCommand::RunShow { .. },
        }
        | Command::Debug {
            command:
                DebugCommand::Prepare { .. }
                | DebugCommand::Guest {
                    command: DebugGuestCommand::Status { .. },
                }
                | DebugCommand::Host {
                    command:
                        DebugHostCommand::Start { .. }
                        | DebugHostCommand::Stop { .. }
                        | DebugHostCommand::Status { .. },
                }
                | DebugCommand::Status { .. }
                | DebugCommand::Connection { .. }
                | DebugCommand::Start { .. }
                | DebugCommand::Stop { .. },
        } => return Ok(None),
    };
    Ok(Some(spec))
}

fn global_operation_spec(
    operation: &'static str,
    request: Value,
    resource_key: String,
    cancellable: bool,
) -> TrackedOperationSpec {
    TrackedOperationSpec {
        project_id: "__global__".to_owned(),
        branch_id: None,
        operation,
        request,
        previous_lifecycle: None,
        resource_keys: vec![resource_key],
        cancellable,
    }
}

fn tracked_base_operation_spec(
    store: &StateStore,
    project: &str,
    base_id: &str,
    operation: &'static str,
    request: Value,
    cancellable: bool,
) -> Result<TrackedOperationSpec> {
    let existing = store.native_base(project, base_id)?;
    let mut resource_keys = vec![format!("project/{project}/base/{base_id}")];
    if let Some(vm_uuid) = existing
        .as_ref()
        .and_then(|record| record.vm_uuid.as_deref())
    {
        resource_keys.push(format!("vm/{vm_uuid}"));
    }
    Ok(TrackedOperationSpec {
        project_id: project.to_owned(),
        branch_id: None,
        operation,
        request,
        previous_lifecycle: existing.map(|record| record.state.to_string()),
        resource_keys,
        cancellable,
    })
}

fn tracked_branch_operation_spec(
    store: &StateStore,
    project: &str,
    requested_branch: Option<&str>,
    operation: &'static str,
    request: Value,
    cancellable: bool,
) -> Result<TrackedOperationSpec> {
    let branch_id = match requested_branch {
        Some(branch_id) => branch_id.to_owned(),
        None => store.cursor(project)?.ok_or_else(|| {
            anyhow::anyhow!(
                "project {project:?} has no current branch; pass --branch BRANCH_ID or select one with `use BRANCH_ID`"
            )
        })?,
    };
    let branch = store
        .native_branch(project, &branch_id)?
        .ok_or_else(|| anyhow::anyhow!("branch {project}/{branch_id} does not exist"))?;
    let mut resource_keys = vec![
        format!("project/{project}/base/{}", branch.base_id),
        format!("project/{project}/branch/{branch_id}"),
    ];
    if let Some(vm_uuid) = &branch.vm_uuid {
        resource_keys.push(format!("vm/{vm_uuid}"));
    }
    if let Some(instance) = store.active_branch_instance(project, &branch_id)? {
        resource_keys.push(format!(
            "project/{project}/branch-instance/{}/snapshots",
            instance.branch_instance_id
        ));
    }
    Ok(TrackedOperationSpec {
        project_id: project.to_owned(),
        branch_id: Some(branch_id),
        operation,
        request,
        previous_lifecycle: Some(branch.state.to_string()),
        resource_keys,
        cancellable,
    })
}
