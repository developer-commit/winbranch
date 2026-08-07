use super::*;

impl NativeOrchestrator {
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

    pub(super) fn recover_terminal_payload_response(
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

    pub(super) fn execute_payload_process(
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

    pub(super) fn active_operation_request_hash(&self) -> Result<String> {
        let operation_id = self.active_operation_id()?;
        let operation = self
            .store
            .operation(&operation_id)?
            .ok_or_else(|| anyhow!("active operation {operation_id} is missing"))?;
        Ok(content_hash(&operation.request)?)
    }

    pub(super) fn persist_payload_output_artifacts(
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
    pub(super) fn prepare_exchange_item(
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

    pub(super) fn inspect_exchange_item(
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
    pub(super) fn commit_exchange_upload(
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

    pub(super) fn abort_exchange_upload(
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
}
