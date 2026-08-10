use crate::*;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Value, json};
use std::{path::Path, process::Command as ProcessCommand};
use winbranch_domain::{content_hash, sha256_file};
use winbranch_orchestrator::{NativeOrchestrator, PayloadExecutionProfile};
use winbranch_state::StateStore;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PresentationHint {
    Generic,
    SnapshotList,
    SnapshotTree,
    SnapshotCurrent,
    SnapshotShow,
}

#[derive(Debug, Clone)]
pub struct DispatchOutput {
    pub payload: Value,
    pub presentation: PresentationHint,
    pub target_override: Option<TargetSelection>,
}

fn render<T: Serialize>(value: &T) -> Result<DispatchOutput> {
    Ok(DispatchOutput {
        payload: serde_json::to_value(value)?,
        presentation: PresentationHint::Generic,
        target_override: None,
    })
}

fn render_snapshot_view<T: Serialize>(
    value: &T,
    presentation: PresentationHint,
) -> Result<DispatchOutput> {
    Ok(DispatchOutput {
        payload: serde_json::to_value(value)?,
        presentation,
        target_override: None,
    })
}

fn render_snapshot_show(value: &Value) -> Result<DispatchOutput> {
    Ok(DispatchOutput {
        payload: value.clone(),
        presentation: PresentationHint::SnapshotShow,
        target_override: None,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn dispatch_command(
    orchestrator: &NativeOrchestrator,
    store: &StateStore,
    workspace: &Path,
    state_path: &Path,
    project: &str,
    resolved_target: &TargetSelection,
    host_context: &HostProcessContext,
    hypervisor_provider: HypervisorProviderRegistration,
    secret_disclosure: SecretDisclosureAuthorization,
    mut credential_password: Option<String>,
    command: Command,
) -> Result<DispatchOutput> {
    let project_use_target = match &command {
        Command::Project {
            command: ProjectCommand::Use { project_id },
        } => Some(project_id.clone()),
        _ => None,
    };
    let mut output = match command {
        Command::Privilege { .. } => unreachable!("privilege status returns before DB setup"),
        Command::Doctor => render(&doctor_report(
            store,
            workspace,
            state_path,
            host_context,
            hypervisor_provider,
        )),
        Command::Project { command } => match command {
            ProjectCommand::List => render(&project_list_report(store)?),
            ProjectCommand::Current => render(&project_current_report(store)?),
            ProjectCommand::Use { project_id } => {
                store.set_current_project(&project_id)?;
                render(&project_current_report(store)?)
            }
        },
        Command::Credential { command } => match command {
            CredentialCommand::Set {
                credential_id,
                username,
            } => {
                let password = credential_password.take().ok_or_else(|| {
                    anyhow::anyhow!("CREDENTIAL_INPUT_REQUIRED: credential set requires an adapter-supplied password")
                })?;
                let report =
                    orchestrator.set_credential(&credential_id, username.as_deref(), &password)?;
                drop(password);
                render(&report)
            }
            CredentialCommand::Status { credential_id } => {
                render(&orchestrator.credential_status(&credential_id)?)
            }
            CredentialCommand::Reveal {
                credential_id,
                allow_redirect: _,
            }
            | CredentialCommand::Show {
                credential_id,
                allow_redirect: _,
            } => {
                if !secret_disclosure.is_authorized() {
                    bail!(
                        "SECRET_REDIRECT_BLOCKED: stdout is not an interactive terminal; rerun interactively or pass --allow-redirect only after protecting the destination"
                    );
                }
                render(&orchestrator.show_credential(&credential_id)?)
            }
        },
        Command::Iso { command } => match command {
            IsoCommand::Register { path } => render(&orchestrator.register_iso(&path)?),
            IsoCommand::Scan => render(&orchestrator.scan_isos()?),
            IsoCommand::List => render(&json!({
                "schema_version":1,
                "kind":"iso_catalog",
                "resources":orchestrator.iso_resources()?,
            })),
            IsoCommand::Inspect { iso_id } => render(&orchestrator.iso_resource(&iso_id)?),
        },
        Command::Base { command } => match command {
            BaseCommand::Create { spec } => render(&orchestrator.create_and_seal_base(&spec)?),
            BaseCommand::Resume { base_id, spec } => {
                render(&orchestrator.resume_base_by_id(project, &base_id, spec.as_deref())?)
            }
            BaseCommand::Status { base_id } => render(
                &store
                    .native_base(project, &base_id)?
                    .ok_or_else(|| anyhow::anyhow!("base {project}/{base_id} does not exist"))?,
            ),
            BaseCommand::Destroy {
                base_id,
                confirm,
                dry_run,
                confirm_plan,
            } => {
                if dry_run {
                    render(&orchestrator.base_destroy_plan(project, &base_id)?)
                } else if let Some(plan_hash) = confirm_plan.as_deref() {
                    render(&orchestrator.destroy_base_with_plan(project, &base_id, plan_hash)?)
                } else {
                    render(&orchestrator.destroy_base(project, &base_id, confirm)?)
                }
            }
        },
        Command::Operation { command } => match command {
            OperationCommand::List { branch } => {
                render(&operation_list_report(store, project, branch.as_deref())?)
            }
            OperationCommand::Show { operation_id } => {
                render(&operation_show_report(store, &operation_id)?)
            }
            OperationCommand::Watch {
                operation_id,
                interval_ms,
                timeout_seconds,
            } => render(&watch_operation(
                store,
                &operation_id,
                std::time::Duration::from_millis(interval_ms),
                timeout_seconds.map(std::time::Duration::from_secs),
            )?),
            OperationCommand::Cancel { operation_id } => {
                render(&cancel_operation(store, &operation_id, host_context)?)
            }
            OperationCommand::Recover {
                operation_id,
                stale_after_seconds,
            } => render(&recover_operation(
                store,
                &operation_id,
                host_context,
                std::time::Duration::from_secs(stale_after_seconds),
            )?),
            OperationCommand::Resume { operation_id } => render(&resume_operation(
                orchestrator,
                store,
                &operation_id,
                host_context,
            )?),
        },
        Command::Kb { command } => match command {
            KbCommand::Candidates { branch } | KbCommand::Status { branch } => {
                render(&orchestrator.kb_candidates(project, branch.as_deref())?)
            }
            KbCommand::Select { branch, guid } => {
                render(&orchestrator.kb_select(project, branch.as_deref(), &guid)?)
            }
            KbCommand::Reject {
                branch,
                guid,
                reason,
            } => render(&orchestrator.kb_reject(project, branch.as_deref(), &guid, &reason)?),
        },
        Command::Use { branch_id } => render(&orchestrator.set_cursor(project, &branch_id)?),
        Command::Current => render(&orchestrator.current(project)?),
        Command::Status { branch } => render(&orchestrator.status(project, branch.as_deref())?),
        Command::Branch {
            command: BranchCommand::Create { base, kb, name },
        } => render(&orchestrator.create_branch(project, &base, kb.as_deref(), name.as_deref())?),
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
            if stop {
                orchestrator.stop_branch(project, Some(&source_branch), false)?;
            }
            render(&orchestrator.branch_clone_from_snapshot(
                project,
                &source_branch,
                source_snapshot.as_deref(),
                source_working,
                checkpoint.as_deref(),
                &name,
                mode.into(),
                !no_use,
            )?)
        }
        Command::Branch {
            command: BranchCommand::Resume { branch_id },
        } => render(&orchestrator.resume_branch(project, &branch_id)?),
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
            if matches!(policy, BranchAbandonPolicyArg::Delete) {
                if dry_run {
                    render(&orchestrator.branch_destroy_plan(project, &branch_id)?)
                } else {
                    let plan_hash = confirm_plan.as_deref().ok_or_else(|| {
                            anyhow::anyhow!(
                                "USAGE_ERROR: branch abandon --policy delete requires --dry-run or --confirm-plan HASH"
                            )
                        })?;
                    render(&orchestrator.destroy_branch_with_plan(project, &branch_id, plan_hash)?)
                }
            } else if dry_run {
                render(&orchestrator.branch_abandon_plan(
                    project,
                    &branch_id,
                    policy.as_str(),
                    &reason,
                )?)
            } else {
                let plan_hash = confirm_plan.as_deref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "USAGE_ERROR: branch abandon requires --dry-run or --confirm-plan HASH"
                    )
                })?;
                render(&orchestrator.branch_abandon(
                    project,
                    &branch_id,
                    policy.as_str(),
                    &reason,
                    plan_hash,
                )?)
            }
        }
        Command::Branch {
            command:
                BranchCommand::Stop {
                    branch,
                    force,
                    dry_run,
                    confirm_plan,
                },
        } => {
            if force && dry_run {
                render(&orchestrator.branch_force_stop_plan(project, branch.as_deref())?)
            } else if force {
                let plan_hash = confirm_plan.as_deref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "USAGE_ERROR: branch stop --force requires --dry-run or --confirm-plan HASH"
                    )
                })?;
                render(&orchestrator.stop_branch_with_plan(
                    project,
                    branch.as_deref(),
                    plan_hash,
                )?)
            } else {
                render(&orchestrator.stop_branch(project, branch.as_deref(), false)?)
            }
        }
        Command::Branch {
            command: BranchCommand::Start { branch },
        } => render(&orchestrator.start_branch(project, branch.as_deref())?),
        Command::Branch {
            command: BranchCommand::Identity { branch },
        } => render(&orchestrator.branch_identity(project, branch.as_deref())?),
        Command::Branch {
            command: BranchCommand::Screenshot { branch, output },
        } => render(&orchestrator.screenshot_branch(
            project,
            branch.as_deref(),
            output.as_deref(),
        )?),
        Command::Branch {
            command:
                BranchCommand::Powershell {
                    script,
                    branch,
                    timeout_seconds,
                },
        } => render(&orchestrator.branch_powershell(
            project,
            branch.as_deref(),
            &script,
            std::time::Duration::from_secs(timeout_seconds),
        )?),
        Command::Branch {
            command:
                BranchCommand::Destroy {
                    branch_id,
                    confirm,
                    dry_run,
                    confirm_plan,
                },
        } => execute_branch_destroy(
            orchestrator,
            project,
            &branch_id,
            confirm,
            dry_run,
            confirm_plan.as_deref(),
        ),
        Command::Branch {
            command: BranchCommand::History { branch_id },
        } => render(&orchestrator.branch_history(project, &branch_id)?),
        Command::Artifact { command } => match command {
            ArtifactCommand::List { branch } => {
                render(&orchestrator.artifact_list(project, branch.as_deref())?)
            }
            ArtifactCommand::Verify { artifact_id } => {
                render(&orchestrator.artifact_verify(project, &artifact_id)?)
            }
            ArtifactCommand::Export {
                artifact_id,
                destination,
            } => render(&orchestrator.artifact_export(project, &artifact_id, &destination)?),
            ArtifactCommand::Prune {
                branch,
                dry_run,
                confirm_plan,
            } => {
                if dry_run {
                    render(&orchestrator.artifact_prune_plan(project, branch.as_deref())?)
                } else {
                    let confirm_plan = confirm_plan.as_deref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "USAGE_ERROR: artifact prune requires --dry-run or --confirm-plan HASH"
                        )
                    })?;
                    render(&orchestrator.artifact_prune(
                        project,
                        branch.as_deref(),
                        confirm_plan,
                    )?)
                }
            }
        },
        Command::Snapshot { command } => match command {
            SnapshotCommand::List { branch, live } => render_snapshot_view(
                &orchestrator.snapshot_view(project, branch.as_deref(), live)?,
                PresentationHint::SnapshotList,
            ),
            SnapshotCommand::Tree { branch, live } => render_snapshot_view(
                &orchestrator.snapshot_view(project, branch.as_deref(), live)?,
                PresentationHint::SnapshotTree,
            ),
            SnapshotCommand::Current { branch, live } => render_snapshot_view(
                &orchestrator.snapshot_view(project, branch.as_deref(), live)?,
                PresentationHint::SnapshotCurrent,
            ),
            SnapshotCommand::Show {
                reference,
                branch,
                live,
            } => {
                let view = orchestrator.snapshot_view(project, branch.as_deref(), live)?;
                let snapshot = store.resolve_snapshot_ref(&view.branch_instance_id, &reference)?;
                let blockers = store.snapshot_delete_blockers(&snapshot.snapshot_uuid)?;
                render_snapshot_show(&json!({
                    "snapshot": snapshot,
                    "blockers": blockers,
                    "context": view,
                }))
            }
            SnapshotCommand::Create {
                name,
                branch,
                description,
                stop,
            } => {
                if stop {
                    orchestrator.stop_branch(project, branch.as_deref(), false)?;
                }
                render(&orchestrator.snapshot_create(
                    project,
                    branch.as_deref(),
                    &name,
                    description.as_deref(),
                )?)
            }
            SnapshotCommand::Checkout {
                reference,
                branch,
                stop,
                preserve_current_as,
                discard_working_state,
                dry_run,
                confirm_plan,
            } => {
                if dry_run {
                    render(&orchestrator.snapshot_checkout_plan(
                        project,
                        branch.as_deref(),
                        &reference,
                        preserve_current_as.as_deref(),
                        discard_working_state,
                    )?)
                } else {
                    if stop {
                        orchestrator.stop_branch(project, branch.as_deref(), false)?;
                    }
                    render(&orchestrator.snapshot_checkout(
                        project,
                        branch.as_deref(),
                        &reference,
                        preserve_current_as.as_deref(),
                        discard_working_state,
                        confirm_plan.as_deref(),
                    )?)
                }
            }
            SnapshotCommand::Verify {
                branch,
                start_and_return,
            } => render(&orchestrator.snapshot_verify(
                project,
                branch.as_deref(),
                start_and_return,
            )?),
            SnapshotCommand::Reconcile { branch } => {
                render(&orchestrator.snapshot_reconcile(project, branch.as_deref())?)
            }
            SnapshotCommand::Delete {
                reference,
                branch,
                dry_run,
                confirm_plan,
            } => {
                if dry_run {
                    if confirm_plan.is_some() {
                        bail!("snapshot delete --dry-run cannot be combined with --confirm-plan");
                    }
                    render(&orchestrator.snapshot_delete_plan(
                        project,
                        branch.as_deref(),
                        &reference,
                    )?)
                } else {
                    let confirm_plan = confirm_plan.as_deref().ok_or_else(|| {
                        anyhow::anyhow!("snapshot delete requires --dry-run or --confirm-plan HASH")
                    })?;
                    render(&orchestrator.snapshot_delete(
                        project,
                        branch.as_deref(),
                        &reference,
                        confirm_plan,
                    )?)
                }
            }
            SnapshotCommand::Protect {
                reference,
                branch,
                require_backup,
            } => render(&orchestrator.snapshot_protect(
                project,
                branch.as_deref(),
                &reference,
                require_backup.as_deref(),
            )?),
            SnapshotCommand::Protections { reference, branch } => render(
                &orchestrator.snapshot_protections(project, branch.as_deref(), &reference)?,
            ),
            SnapshotCommand::Unprotect {
                reference,
                branch,
                dry_run,
                confirm_plan,
            } => {
                if dry_run {
                    render(&orchestrator.snapshot_unprotect_plan(
                        project,
                        branch.as_deref(),
                        &reference,
                    )?)
                } else {
                    let confirm_plan = confirm_plan.as_deref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "snapshot unprotect requires --dry-run or --confirm-plan HASH"
                        )
                    })?;
                    render(&orchestrator.snapshot_unprotect(
                        project,
                        branch.as_deref(),
                        &reference,
                        confirm_plan,
                    )?)
                }
            }
            SnapshotCommand::Test {
                reference,
                branch,
                profile,
                results,
            } => render(&orchestrator.snapshot_test(
                project,
                branch.as_deref(),
                &reference,
                &profile,
                &results,
            )?),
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
            } => render(&orchestrator.snapshot_payload_test(
                project,
                branch.as_deref(),
                &reference,
                &source,
                &name,
                entry.as_deref(),
                &argv,
                timeout_seconds,
                execution_profile.into(),
                &results,
            )?),
            SnapshotCommand::TestRecover { test_run_id } => {
                render(&orchestrator.snapshot_test_recover(project, &test_run_id)?)
            }
            SnapshotCommand::Backup { command } => match command {
                SnapshotBackupCommand::Create {
                    reference,
                    branch,
                    destination,
                } => render(&orchestrator.snapshot_backup_create(
                    project,
                    branch.as_deref(),
                    &reference,
                    &destination,
                )?),
                SnapshotBackupCommand::Verify {
                    backup_id,
                    restore_drill,
                } => render(&orchestrator.snapshot_backup_verify(
                    project,
                    &backup_id,
                    restore_drill,
                )?),
                SnapshotBackupCommand::Unbind {
                    backup_id,
                    dry_run,
                    confirm_plan,
                } => {
                    if dry_run {
                        render(&orchestrator.snapshot_backup_unbind_plan(project, &backup_id)?)
                    } else if let Some(confirm_plan) = confirm_plan {
                        render(&orchestrator.snapshot_backup_unbind(
                            project,
                            &backup_id,
                            &confirm_plan,
                        )?)
                    } else {
                        bail!("snapshot backup unbind requires --dry-run or --confirm-plan HASH")
                    }
                }
                SnapshotBackupCommand::Delete {
                    backup_id,
                    dry_run,
                    confirm_plan,
                } => {
                    if dry_run {
                        render(&orchestrator.snapshot_backup_delete_plan(project, &backup_id)?)
                    } else if let Some(confirm_plan) = confirm_plan {
                        render(&orchestrator.snapshot_backup_delete(
                            project,
                            &backup_id,
                            &confirm_plan,
                        )?)
                    } else {
                        bail!("snapshot backup delete requires --dry-run or --confirm-plan HASH")
                    }
                }
            },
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
        } => render(&orchestrator.agent_tcp_enable(
            project,
            branch.as_deref(),
            host_port,
            guest_port,
        )?),
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command: AgentTcpCommand::Status { branch },
                },
        } => render(&orchestrator.agent_tcp_status(project, branch.as_deref())?),
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command: AgentTcpCommand::Disable { branch },
                },
        } => render(&orchestrator.agent_tcp_disable(project, branch.as_deref())?),
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command: AgentTcpCommand::Active { branch },
                },
        } => render(&orchestrator.agent_tcp_active(project, branch.as_deref())?),
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command: AgentTcpCommand::Cancel { request_id, branch },
                },
        } => render(&orchestrator.agent_tcp_cancel(project, branch.as_deref(), &request_id)?),
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command: AgentTcpCommand::Journal { request_id, branch },
                },
        } => render(&orchestrator.agent_tcp_journal(project, branch.as_deref(), &request_id)?),
        Command::Agent {
            command: AgentCommand::Diagnostics { branch },
        } => render(&orchestrator.agent_diagnostics(project, branch.as_deref())?),
        Command::Driver {
            command: DriverCommand::Inventory { branch },
        } => render(&orchestrator.driver_inventory(project, branch.as_deref())?),
        Command::Driver {
            command: DriverCommand::Collect { service, branch },
        } => render(&orchestrator.driver_collect(project, branch.as_deref(), &service)?),
        Command::File {
            command: FileCommand::Root { branch },
        } => render(&orchestrator.branch_file_root(project, branch.as_deref())?),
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
            if !overwrite {
                let result = orchestrator.branch_file_put(
                    project,
                    branch.as_deref(),
                    &source,
                    &destination,
                    create_dirs,
                    overwrite,
                )?;
                render(&result)
            } else {
                let plan = file_overwrite_plan(
                    orchestrator,
                    "put",
                    project,
                    branch.as_deref(),
                    workspace,
                    &source,
                    &destination,
                    create_dirs,
                    resolved_target.branch_id.as_deref(),
                )?;
                if dry_run {
                    render(&plan)
                } else {
                    verify_confirmation_plan(
                        &plan,
                        confirm_plan.as_deref(),
                        "file put --overwrite",
                    )?;
                    let result = orchestrator.branch_file_put(
                        project,
                        branch.as_deref(),
                        &source,
                        &destination,
                        create_dirs,
                        true,
                    )?;
                    render(&json!({"schema_version":1,"plan":plan,"result":result}))
                }
            }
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
            if !overwrite {
                let result = orchestrator.branch_file_get(
                    project,
                    branch.as_deref(),
                    &source,
                    &destination,
                    create_dirs,
                    overwrite,
                )?;
                render(&result)
            } else {
                let plan = file_overwrite_plan(
                    orchestrator,
                    "get",
                    project,
                    branch.as_deref(),
                    workspace,
                    &destination,
                    &source,
                    create_dirs,
                    resolved_target.branch_id.as_deref(),
                )?;
                if dry_run {
                    render(&plan)
                } else {
                    verify_confirmation_plan(
                        &plan,
                        confirm_plan.as_deref(),
                        "file get --overwrite",
                    )?;
                    let result = orchestrator.branch_file_get(
                        project,
                        branch.as_deref(),
                        &source,
                        &destination,
                        create_dirs,
                        true,
                    )?;
                    render(&json!({"schema_version":1,"plan":plan,"result":result}))
                }
            }
        }
        Command::Payload {
            command:
                PayloadCommand::Stage {
                    source,
                    name,
                    entry,
                    branch,
                },
        } => render(&orchestrator.payload_stage(
            project,
            branch.as_deref(),
            &source,
            &name,
            entry.as_deref(),
        )?),
        Command::Payload {
            command: PayloadCommand::List { branch },
        } => render(&orchestrator.payload_list(project, branch.as_deref())?),
        Command::Payload {
            command: PayloadCommand::Show { payload_id, branch },
        } => render(&orchestrator.payload_show(project, branch.as_deref(), &payload_id)?),
        Command::Payload {
            command: PayloadCommand::Runs { payload_id, branch },
        } => render(&orchestrator.payload_runs(project, branch.as_deref(), &payload_id)?),
        Command::Payload {
            command: PayloadCommand::RunShow { run_id, branch },
        } => render(&orchestrator.payload_run_show(project, branch.as_deref(), &run_id)?),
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
            let profile = PayloadExecutionProfile::from(execution_profile);
            if dry_run {
                render(&orchestrator.payload_run_plan(
                    project,
                    branch.as_deref(),
                    &payload_id,
                    &argv,
                    timeout_seconds,
                    profile,
                )?)
            } else {
                let confirm_plan = confirm_plan.as_deref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "USAGE_ERROR: payload run requires --dry-run or --confirm-plan HASH"
                    )
                })?;
                render(&orchestrator.payload_run_with_plan(
                    project,
                    branch.as_deref(),
                    &payload_id,
                    &argv,
                    timeout_seconds,
                    profile,
                    confirm_plan,
                )?)
            }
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
            if dry_run {
                render(&orchestrator.payload_run_recovery_plan(
                    project,
                    branch.as_deref(),
                    &run_id,
                )?)
            } else {
                let confirm_plan = confirm_plan.as_deref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "USAGE_ERROR: payload run-recover requires --dry-run or --confirm-plan HASH"
                    )
                })?;
                render(&orchestrator.payload_run_recover_with_plan(
                    project,
                    branch.as_deref(),
                    &run_id,
                    confirm_plan,
                )?)
            }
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
            if dry_run {
                render(&orchestrator.payload_delete_plan(
                    project,
                    branch.as_deref(),
                    &payload_id,
                )?)
            } else {
                let confirm_plan = confirm_plan.as_deref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "USAGE_ERROR: payload delete requires --dry-run or --confirm-plan HASH"
                    )
                })?;
                render(&orchestrator.payload_delete_with_plan(
                    project,
                    branch.as_deref(),
                    &payload_id,
                    confirm_plan,
                )?)
            }
        }
        Command::Debug {
            command: DebugCommand::Prepare { branch },
        } => render(&orchestrator.debug_prepare(project, branch.as_deref())?),
        Command::Debug {
            command:
                DebugCommand::Guest {
                    command: DebugGuestCommand::Enable { branch },
                },
        } => render(&orchestrator.debug_set_enabled(project, branch.as_deref(), true)?),
        Command::Debug {
            command:
                DebugCommand::Guest {
                    command: DebugGuestCommand::Disable { branch },
                },
        } => render(&orchestrator.debug_set_enabled(project, branch.as_deref(), false)?),
        Command::Debug {
            command:
                DebugCommand::Guest {
                    command: DebugGuestCommand::Status { branch },
                },
        } => render(&orchestrator.debug_status(project, branch.as_deref())?),
        Command::Debug {
            command:
                DebugCommand::Host {
                    command:
                        DebugHostCommand::Start { branch }
                        | DebugHostCommand::Stop { branch }
                        | DebugHostCommand::Status { branch },
                },
        } => reject_host_debugger_process_control(project, branch.as_deref()),
        Command::Debug {
            command: DebugCommand::Enable { branch },
        } => render(&orchestrator.debug_set_enabled(project, branch.as_deref(), true)?),
        Command::Debug {
            command: DebugCommand::Disable { branch },
        } => render(&orchestrator.debug_set_enabled(project, branch.as_deref(), false)?),
        Command::Debug {
            command: DebugCommand::Status { branch },
        } => render(&orchestrator.debug_status(project, branch.as_deref())?),
        Command::Debug {
            command:
                DebugCommand::Connection {
                    branch,
                    show_credential,
                    allow_redirect: _,
                },
        } => {
            if show_credential && !secret_disclosure.is_authorized() {
                bail!(
                    "SECRET_REDIRECT_BLOCKED: stdout is not an interactive terminal; rerun interactively or pass --allow-redirect only after protecting the destination"
                );
            }
            render(&orchestrator.debug_connection(project, branch.as_deref(), show_credential)?)
        }
        Command::Debug {
            command: DebugCommand::Start { branch } | DebugCommand::Stop { branch },
        } => reject_host_debugger_process_control(project, branch.as_deref()),
        Command::Collect { branch } => render(&orchestrator.collect(project, branch.as_deref())?),
        Command::Destroy {
            branch_id,
            confirm,
            dry_run,
            confirm_plan,
        } => execute_branch_destroy(
            orchestrator,
            project,
            &branch_id,
            confirm,
            dry_run,
            confirm_plan.as_deref(),
        ),
    }?;
    if let Some(project_id) = project_use_target {
        output.target_override = Some(TargetSelection {
            project_id: Some(project_id.clone()),
            project_source: "argument",
            branch_id: store.cursor(&project_id)?,
            branch_source: Some("project-cursor"),
        });
    }
    Ok(output)
}

fn execute_branch_destroy(
    orchestrator: &NativeOrchestrator,
    project: &str,
    branch_id: &str,
    confirm: bool,
    dry_run: bool,
    confirm_plan: Option<&str>,
) -> Result<DispatchOutput> {
    if dry_run {
        return render(&orchestrator.branch_destroy_plan(project, branch_id)?);
    }
    if let Some(plan_hash) = confirm_plan {
        return render(&orchestrator.destroy_branch_with_plan(project, branch_id, plan_hash)?);
    }
    if confirm {
        return render(&orchestrator.destroy_branch(project, branch_id, true)?);
    }
    bail!("branch destroy requires --dry-run, --confirm-plan HASH, or --confirm")
}

fn project_list_report(store: &StateStore) -> Result<Value> {
    let current = store.current_project()?;
    let mut projects = Vec::new();
    for project_id in store.project_ids()? {
        projects.push(json!({
            "project_id":project_id,
            "selected":current.as_deref() == Some(project_id.as_str()),
            "branch_cursor":store.cursor(&project_id)?,
            "base_count":store.native_bases(&project_id)?.len(),
            "branch_count":store.native_branches(&project_id)?.len(),
        }));
    }
    Ok(json!({
        "schema_version":1,
        "kind":"project_catalog",
        "current_project":current,
        "projects":projects,
        "selection_policy":{
            "interactive":"--project, then workspace project cursor, then unique project",
            "explicit":"--project is always required",
        },
    }))
}

fn project_current_report(store: &StateStore) -> Result<Value> {
    let current = store.current_project()?;
    let branch_cursor = current
        .as_deref()
        .map(|project| store.cursor(project))
        .transpose()?
        .flatten();
    Ok(json!({
        "schema_version":1,
        "kind":"project_cursor",
        "current_project":current,
        "branch_cursor":branch_cursor,
        "next_actions":if current.is_some() {
            json!([])
        } else {
            json!(["winbranch project list", "winbranch project use <PROJECT_ID>"])
        },
    }))
}

pub fn reject_host_debugger_process_control(
    project: &str,
    branch: Option<&str>,
) -> Result<DispatchOutput> {
    let connection = branch.map_or_else(
        || format!("winbranch debug connection --project {project}"),
        |branch| format!("winbranch debug connection --branch {branch} --project {project}"),
    );
    bail!(
        "HOST_DEBUGGER_EXTERNAL: WinBranch configures the guest BCD and VirtualBox named-pipe transport, but it does not launch, inspect, or stop host KD/WinDbg processes; run `{connection}` and start the printed command yourself"
    )
}

fn doctor_report(
    store: &StateStore,
    workspace: &Path,
    state_path: &Path,
    host: &HostProcessContext,
    provider: HypervisorProviderRegistration,
) -> Value {
    let projects = store.project_ids().unwrap_or_default();
    let active_locks = projects
        .iter()
        .filter_map(|project| store.active_resource_locks(project).ok())
        .flatten()
        .count();
    let (hypervisor, guest_tools_media) = match provider.connect() {
        Ok(backend) => {
            let guest_tools_media = backend.guest_tools_media().ok().flatten();
            let hypervisor = match backend.list_machines() {
                Ok(machines) => json!({
                    "status":"PASS",
                    "provider":provider.provider_id(),
                    "host":backend.host_environment(),
                    "registered_machines":machines.len(),
                }),
                Err(error) => {
                    json!({"status":"FAIL","provider":provider.provider_id(),"code":"HYPERVISOR_API_UNAVAILABLE","message":format!("{error:#}")})
                }
            };
            (hypervisor, guest_tools_media)
        }
        Err(error) => (
            json!({"status":"FAIL","provider":provider.provider_id(),"code":"HYPERVISOR_CONNECT_FAILED","message":format!("{error:#}")}),
            None,
        ),
    };
    let virtualbox_compat = if provider.provider_id() == "virtualbox" {
        let mut value = hypervisor.clone();
        if value.get("code").and_then(Value::as_str) == Some("HYPERVISOR_API_UNAVAILABLE") {
            value["code"] = json!("VIRTUALBOX_API_UNAVAILABLE");
        } else if value.get("code").and_then(Value::as_str) == Some("HYPERVISOR_CONNECT_FAILED") {
            value["code"] = json!("VIRTUALBOX_CONNECT_FAILED");
        }
        Some(value)
    } else {
        None
    };
    let guest_additions_iso_compat =
        (provider.provider_id() == "virtualbox").then(|| guest_tools_media.clone());
    let debugger = ProcessCommand::new("where.exe")
        .arg("kd.exe")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned()
        })
        .filter(|path| !path.is_empty());
    let status = if hypervisor.get("status").and_then(Value::as_str) == Some("PASS")
        && state_path.is_file()
    {
        "READY"
    } else {
        "NEEDS_USER_ACTION"
    };
    json!({
        "schema_version":1,
        "kind":"winbranch_doctor",
        "status":status,
        "fix_applied":false,
        "workspace":{"path":workspace,"exists":workspace.is_dir(),"writable_root":"user-selected workspace"},
        "state":{"path":state_path,"exists":state_path.is_file(),"project_count":projects.len(),"current_project":store.current_project().ok().flatten()},
        "privilege":{"username":host.username,"user_sid":host.user_sid,"integrity":host.integrity_level,"elevated":host.elevated},
        "hypervisor":hypervisor,
        "guest_tools_media":{"status":if guest_tools_media.is_some(){"PASS"}else{"WARN"},"path":guest_tools_media},
        "virtualbox":virtualbox_compat,
        "guest_additions_iso":{"status":if guest_additions_iso_compat.as_ref().is_some_and(Option::is_some){"PASS"}else{"WARN"},"path":guest_additions_iso_compat.flatten()},
        "debugger":{"status":if debugger.is_some(){"PASS"}else{"WARN"},"path":debugger,"management":"EXTERNAL_USER_MANAGED","elevation_required_for_connection":true},
        "capacity_policy":{"default_memory_reserve_mib":4096,"snapshot_growth_reserve_gib":8,"minimum_free_after_gib":20},
        "operations":{"active_resource_locks":active_locks},
        "next_actions":if status == "READY" { json!([]) } else { json!(["resolve FAIL checks; doctor never changes host or state resources"]) },
    })
}

#[allow(clippy::too_many_arguments)]
fn file_overwrite_plan(
    orchestrator: &NativeOrchestrator,
    direction: &str,
    project: &str,
    requested_branch: Option<&str>,
    workspace: &Path,
    host_path: &Path,
    guest_path: &str,
    create_directories: bool,
    resolved_branch: Option<&str>,
) -> Result<Value> {
    let branch_id = requested_branch
        .or(resolved_branch)
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("branch selection is required for file overwrite plan"))?;
    let host_path = if host_path.is_absolute() {
        host_path.to_path_buf()
    } else {
        workspace.join(host_path)
    };
    let host_evidence = filesystem_path_evidence(&host_path)?;
    if host_evidence.get("symlink").and_then(Value::as_bool) == Some(true) {
        bail!(
            "overwrite evidence rejects symbolic links: {}",
            host_path.display()
        );
    }
    if direction == "put" && host_evidence.get("exists").and_then(Value::as_bool) != Some(true) {
        bail!("file put source does not exist: {}", host_path.display());
    }
    let guest_paths = if direction == "put" {
        guest_destination_evidence_paths(guest_path, &host_evidence)?
    } else {
        vec![guest_path.to_owned()]
    };
    let guest_evidence =
        orchestrator.branch_file_guest_evidence(project, Some(&branch_id), &guest_paths)?;
    let binding = json!({
        "policy_version":"file-overwrite-v1",
        "direction":direction,
        "project":project,
        "branch_id":branch_id,
        "host_path":host_path,
        "guest_path":guest_path,
        "create_directories":create_directories,
        "host_evidence":host_evidence,
        "guest_evidence":guest_evidence,
    });
    let plan_hash = content_hash(&binding)?;
    Ok(json!({
        "schema_version":1,
        "kind":"file_overwrite_plan",
        "binding":binding,
        "plan_hash":plan_hash,
        "side_effects":["replace only existing regular files represented by the bound destination evidence", "preserve the bounded exchange root and reject reparse points"],
        "warnings":["the plan is stale if any bound host or guest file content, path kind, VM state, or materialization changes"],
        "next_actions":[format!("rerun the same file {direction} command with --overwrite --confirm-plan {plan_hash}")],
    }))
}

pub fn filesystem_path_evidence(path: &Path) -> Result<Value> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            let modified = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|duration| duration.as_nanos().to_string());
            Ok(json!({
                "exists":true,
                "kind":if metadata.is_file(){"file"}else if metadata.is_dir(){"directory"}else{"other"},
                "size_bytes":metadata.len(),
                "modified_unix_nanos":modified,
                "symlink":metadata.file_type().is_symlink(),
                "sha256":if metadata.is_file(){Some(sha256_file(path)?)}else{None},
                "files":if metadata.is_dir(){Some(filesystem_tree_evidence(path)?)}else{None},
            }))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(json!({"exists":false})),
        Err(error) => Err(error.into()),
    }
}

fn filesystem_tree_evidence(root: &Path) -> Result<Vec<Value>> {
    let mut pending = vec![root.to_path_buf()];
    let mut entries = Vec::new();
    while let Some(directory) = pending.pop() {
        let mut children = std::fs::read_dir(&directory)?.collect::<Result<Vec<_>, _>>()?;
        children.sort_by_key(|entry| entry.file_name());
        for child in children.into_iter().rev() {
            let path = child.path();
            let metadata = std::fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() {
                bail!(
                    "overwrite evidence rejects symbolic links: {}",
                    path.display()
                );
            }
            let relative = path
                .strip_prefix(root)
                .context("host overwrite evidence escaped its selected root")?
                .to_string_lossy()
                .replace('\\', "/");
            if metadata.is_dir() {
                entries.push(json!({"relative_path":relative,"kind":"directory"}));
                pending.push(path);
            } else if metadata.is_file() {
                entries.push(json!({
                    "relative_path":relative,
                    "kind":"file",
                    "size_bytes":metadata.len(),
                    "sha256":sha256_file(&path)?,
                }));
            } else {
                bail!(
                    "overwrite evidence rejects non-file entries: {}",
                    path.display()
                );
            }
            if entries.len() > 10_000 {
                bail!("overwrite evidence exceeds the 10000 entry safety limit");
            }
        }
    }
    entries.sort_by(|left, right| {
        string_at(left.get("relative_path"), "").cmp(string_at(right.get("relative_path"), ""))
    });
    Ok(entries)
}

pub fn guest_destination_evidence_paths(
    guest_root: &str,
    host_evidence: &Value,
) -> Result<Vec<String>> {
    if host_evidence.get("kind").and_then(Value::as_str) != Some("directory") {
        return Ok(vec![guest_root.to_owned()]);
    }
    let mut paths = host_evidence
        .get("files")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| entry.get("kind").and_then(Value::as_str) == Some("file"))
        .map(|entry| {
            let relative = entry
                .get("relative_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("host evidence file omitted relative_path"))?;
            Ok(format!(
                "{}/{}",
                guest_root.trim_end_matches(['/', '\\']),
                relative
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    if paths.is_empty() {
        paths.push(guest_root.to_owned());
    }
    Ok(paths)
}

fn verify_confirmation_plan(plan: &Value, supplied: Option<&str>, operation: &str) -> Result<()> {
    let expected = plan
        .get("plan_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("generated overwrite plan omitted plan_hash"))?;
    let supplied = supplied.ok_or_else(|| {
        anyhow::anyhow!("USAGE_ERROR: {operation} requires --dry-run or --confirm-plan HASH")
    })?;
    if supplied != expected {
        bail!("PLAN_STALE: expected --confirm-plan {expected}");
    }
    Ok(())
}

fn string_at<'a>(value: Option<&'a Value>, fallback: &'a str) -> &'a str {
    value.and_then(Value::as_str).unwrap_or(fallback)
}
