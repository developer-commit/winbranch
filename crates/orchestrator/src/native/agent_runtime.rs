use super::*;

impl NativeOrchestrator {
    pub(super) fn stage_current_agent(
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

    pub(super) fn ensure_branch_start_capacity(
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

    pub(super) fn ensure_current_agent_service(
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

    pub(super) fn agent_call_with_fallback(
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

    pub(super) fn agent_call_once(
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

    pub(super) fn agent_service_call(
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

    pub(super) fn existing_agent_response(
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

    pub(super) fn agent_service_call_with_request_id(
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

    pub(super) fn agent_service_call_file(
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

    pub(super) fn agent_service_call_file_with_request_id(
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
}
