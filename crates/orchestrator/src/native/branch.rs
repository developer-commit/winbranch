use super::*;

impl NativeOrchestrator {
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
}
