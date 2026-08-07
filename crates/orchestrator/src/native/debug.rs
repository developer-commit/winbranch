use super::*;

impl NativeOrchestrator {
    pub fn driver_inventory(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<DriverInventoryReport> {
        self.operation_checkpoint("driver_inventory_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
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
            base.spec_source_path.as_deref(),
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
        let artifact_scope = self.artifact_write_scope(project, &branch_id)?;
        let artifact_root = &artifact_scope.root;
        let inventory_path = artifact_root.join("drivers").join("inventory.json");
        let artifact_write_id = format!("driver-inventory-{}", uuid::Uuid::new_v4().simple());
        write_json_artifact_atomic(
            &inventory_path,
            &json!({
                "generated_at": Utc::now(),
                "source_branch_uuid": vm_uuid,
                "recipe_hash": branch.recipe_hash,
                "kb_state": branch.kb_state,
                "drivers": response.data,
            }),
            &artifact_write_id,
        )?;
        let sha256 = sha256_file(&inventory_path)?;
        let size_bytes = fs::metadata(&inventory_path)?.len();
        self.record_scoped_artifact(
            project,
            &branch_id,
            &branch,
            &artifact_scope,
            "drivers/inventory.json",
            &sha256,
            size_bytes,
        )?;
        self.write_artifact_manifest(project, &branch_id, &branch, &artifact_scope)?;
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
        self.operation_checkpoint("driver_collect_preflight")?;
        validate_identifier("driver service", service_name)?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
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
            base.spec_source_path.as_deref(),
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
        let artifact_scope = self.artifact_write_scope(project, &branch_id)?;
        let artifact_root = &artifact_scope.root;
        let driver_root = artifact_root.join("drivers").join(service_name);
        fs::create_dir_all(&driver_root)?;
        let artifact_path = driver_root.join(file_name);
        let (sha256, size_bytes) = copy_verified_guest_artifact_atomic(
            backend.as_ref(),
            &authentication,
            guest_file,
            &artifact_path,
            expected_sha256,
            &request_id,
            Duration::from_secs(300),
        )?;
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
            let (actual, package_size_bytes) = copy_verified_guest_artifact_atomic(
                backend.as_ref(),
                &authentication,
                guest_path,
                &host_path,
                expected,
                &request_id,
                Duration::from_secs(300),
            )?;
            let manifest_relative = format!(
                "drivers/{service_name}/package/{}",
                path_to_forward_slashes(&safe_relative)
            );
            self.record_scoped_artifact(
                project,
                &branch_id,
                &branch,
                &artifact_scope,
                &manifest_relative,
                &actual,
                package_size_bytes,
            )?;
            package_files.push(host_path);
        }
        drop(password);
        let metadata_path = driver_root.join("metadata.json");
        write_json_artifact_atomic(
            &metadata_path,
            &json!({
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
            }),
            &request_id,
        )?;
        let relative_binary = format!("drivers/{service_name}/{file_name}");
        self.record_scoped_artifact(
            project,
            &branch_id,
            &branch,
            &artifact_scope,
            &relative_binary,
            &sha256,
            size_bytes,
        )?;
        let metadata_sha256 = sha256_file(&metadata_path)?;
        let relative_metadata = format!("drivers/{service_name}/metadata.json");
        self.record_scoped_artifact(
            project,
            &branch_id,
            &branch,
            &artifact_scope,
            &relative_metadata,
            &metadata_sha256,
            fs::metadata(&metadata_path)?.len(),
        )?;
        let manifest_path =
            self.write_artifact_manifest(project, &branch_id, &branch, &artifact_scope)?;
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
        self.operation_checkpoint("artifact_collect_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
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
            base.spec_source_path.as_deref(),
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
        let artifact_scope = self.artifact_write_scope(project, &branch_id)?;
        let artifact_root = &artifact_scope.root;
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
            let (actual, size_bytes) = copy_verified_guest_artifact_atomic(
                backend.as_ref(),
                &authentication,
                guest_path,
                &host_path,
                expected,
                &request_id,
                Duration::from_secs(300),
            )?;
            self.record_scoped_artifact(
                project,
                &branch_id,
                &branch,
                &artifact_scope,
                &manifest_relative,
                &actual,
                size_bytes,
            )?;
            files.push(host_path);
        }
        drop(password);
        let inventory_path = artifact_root.join("drivers").join("inventory.json");
        write_json_artifact_atomic(
            &inventory_path,
            &json!({
                "generated_at": Utc::now(),
                "source_branch_uuid": vm_uuid,
                "recipe_hash": branch.recipe_hash,
                "kb_state": branch.kb_state,
                "drivers": inventory.data,
            }),
            &request_id,
        )?;
        let inventory_sha256 = sha256_file(&inventory_path)?;
        self.record_scoped_artifact(
            project,
            &branch_id,
            &branch,
            &artifact_scope,
            "drivers/inventory.json",
            &inventory_sha256,
            fs::metadata(&inventory_path)?.len(),
        )?;
        files.push(inventory_path);
        let manifest_path =
            self.write_artifact_manifest(project, &branch_id, &branch, &artifact_scope)?;
        Ok(ArtifactCollectReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            collected_files: files.len(),
            files,
            manifest_path,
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
        let memory_policy = self.memory_policy_for_branch(project, &branch)?;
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
            host_debugger_management: "EXTERNAL_USER_MANAGED",
            memory_policy,
        })
    }

    pub fn debug_prepare(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<DebugPrepareReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let materialization = self
            .store
            .active_branch_instance(project, &branch_id)?
            .map(|instance| {
                self.store
                    .current_materialization(&instance.branch_instance_id)
            })
            .transpose()?
            .flatten();
        let materialization_state = materialization
            .as_ref()
            .map(|record| record.verification_state.to_string());
        let mut next_actions = Vec::new();
        if materialization_state.as_deref() != Some("VERIFIED") {
            next_actions.push(format!(
                "winbranch snapshot verify --branch {branch_id} --start-and-return --project {project}"
            ));
        } else if !branch.guest_debug_enabled {
            next_actions.push(format!(
                "winbranch debug guest enable --branch {branch_id} --project {project}"
            ));
        } else {
            next_actions.push(format!(
                "winbranch debug connection --branch {branch_id} --project {project}"
            ));
        }
        Ok(DebugPrepareReport {
            schema_version: 1,
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            lifecycle: branch.state.to_string(),
            materialization_id: materialization
                .as_ref()
                .map(|record| record.materialization_id.clone()),
            materialization_state,
            guest_debug_enabled: branch.guest_debug_enabled,
            host_debugger_management: "EXTERNAL_USER_MANAGED",
            named_pipe: branch.debug_pipe,
            privilege_handoff: json!({
                "guest":"normal non-Administrator PowerShell; owns VirtualBox and Guest Control",
                "connection":"print-only; never reveals credentials by default and never starts a debugger",
                "external_host_debugger":"user launches and controls KD/WinDbg in the host context required by that debugger",
            }),
            next_actions,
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
        let ready_to_connect = branch.guest_debug_enabled && branch.debug_pipe.is_some();
        let pipe = branch
            .debug_pipe
            .clone()
            .unwrap_or_else(|| debug_pipe_name(&branch_id));
        let transport = format!("com:pipe,port={pipe},baud=115200,resets=0,reconnect");
        let manual_host_command = format!("windbg.exe -k \"{transport}\"");
        let manual_kd_command = format!("kd.exe -k \"{transport}\"");
        let next_actions = if ready_to_connect {
            vec![
                "launch one printed command yourself in the required host context".to_owned(),
                "verify the connection and target break-in inside KD or WinDbg".to_owned(),
            ]
        } else {
            vec![
                format!("winbranch debug guest enable --branch {branch_id} --project {project}"),
                format!("winbranch debug connection --branch {branch_id} --project {project}"),
            ]
        };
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
            guest_debug_enabled: branch.guest_debug_enabled,
            ready_to_connect,
            readiness_basis: "STORED_GUEST_AND_UART_CONFIGURATION_ONLY",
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
            manual_kd_command,
            host_elevation_required: true,
            host_debugger_management: "EXTERNAL_USER_MANAGED",
            connection_verification: "USER_VERIFIES_IN_KD_OR_WINDBG",
            next_actions,
            warning: if !ready_to_connect {
                "Guest debugging is not configured. The printed commands are an exact preview but must not be run until `debug guest enable` succeeds. WinBranch never launches, inspects, or stops the host debugger."
            } else if show_credential {
                "The VM administrator password is intentionally revealed. Do not redirect this output to logs or CI artifacts. WinBranch never launches, inspects, or stops the host debugger."
            } else {
                "No TCP debugger port or debugger password exists for serial named-pipe mode. WinBranch prints connection commands but never launches, inspects, or stops the host debugger."
            },
        })
    }

    pub fn debug_set_enabled(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        enabled: bool,
    ) -> Result<DebugControlReport> {
        self.operation_checkpoint("debug_guest_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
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
        let pipe_name = debug_pipe_name(&branch_id);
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
                    || !serial_port.uses_host_pipe()
                    || !serial_port.server
                    || serial_port.path != pipe_name))
        {
            bail!("DRIFTED: VirtualBox serial port does not match the requested debug policy");
        }
        self.enforce_host_memory_policy(
            u64::from(base_spec.vm.memory_mb),
            base_spec.resources.min_host_free_after_start_mb,
        )?;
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
            host_debugger_management: "EXTERNAL_USER_MANAGED",
            memory_policy: self.resolved_host_memory_policy(
                u64::from(base_spec.vm.memory_mb),
                base_spec.resources.min_host_free_after_start_mb,
            ),
        })
    }
}
