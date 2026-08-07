use super::*;

impl NativeOrchestrator {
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
    pub(super) fn create_branch_inner(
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
                let target_settings_file = backend.machine_settings_path(&directory, branch_id)?;
                let created = backend.create_linked_clone(&LinkedCloneSpec {
                    source_machine_id: vm_uuid.to_owned(),
                    snapshot_id: snapshot_uuid.to_owned(),
                    expected_root_medium_id: root_medium_uuid.to_owned(),
                    expected_ownership_key: "WinBranch/Ownership".to_owned(),
                    expected_ownership_value: base.ownership_marker.clone(),
                    target_name: branch_id.to_owned(),
                    target_settings_file,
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
                let service_timestamp_before = additions.guest_service_timestamp_ms;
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
                                let service_timestamp_before = additions.guest_service_timestamp_ms;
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
        mut additions: GuestToolsInfo,
        expected_agent_hash: &str,
        guest_timeout_seconds: u64,
    ) -> Result<(Value, GuestToolsInfo, Option<AgentResponse>)> {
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
            let previous_timestamp = additions.guest_service_timestamp_ms;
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
}
