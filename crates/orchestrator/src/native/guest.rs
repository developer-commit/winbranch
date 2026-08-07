use super::*;

impl NativeOrchestrator {
    pub fn screenshot_branch(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        requested_output: Option<&Path>,
    ) -> Result<BranchScreenshotReport> {
        self.operation_checkpoint("branch_screenshot_preflight")?;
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
        let backend = (self.backend_factory)()?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        if machine_state.machine.name != branch.clone_name {
            bail!("DRIFTED: stored branch VM name differs from VirtualBox");
        }
        if !machine_state.running {
            bail!("branch screenshot requires a Running VM");
        }
        let artifact_scope = self.artifact_write_scope(project, &branch_id)?;
        let captured_at = Utc::now();
        let requested_output = requested_output.map(|path| {
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                self.workspace.join(path)
            }
        });
        let file_name = requested_output
            .as_ref()
            .and_then(|path| path.file_name())
            .and_then(|value| value.to_str())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("{}-primary.png", captured_at.format("%Y%m%dT%H%M%S%.3fZ")));
        let artifact_output = artifact_scope.root.join("screenshots").join(&file_name);
        let response_output = requested_output.as_ref().unwrap_or(&artifact_output);
        if !response_output
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|value| value.eq_ignore_ascii_case("png"))
        {
            bail!("branch screenshot output must use a .png extension");
        }
        if response_output.exists() {
            bail!(
                "refusing to overwrite existing screenshot {}",
                response_output.display()
            );
        }
        let capture = backend.capture_primary_screen_png(&vm_uuid)?;
        let write_new = |path: &Path| -> Result<()> {
            let parent = path
                .parent()
                .ok_or_else(|| anyhow!("screenshot output has no parent directory"))?;
            fs::create_dir_all(parent)?;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .with_context(|| format!("failed to create screenshot {}", path.display()))?;
            file.write_all(&capture.png)?;
            file.flush()?;
            Ok(())
        };
        write_new(&artifact_output)?;
        if response_output != &artifact_output {
            write_new(response_output)?;
        }
        let size_bytes = fs::metadata(&artifact_output)?.len();
        let sha256 = sha256_file(&artifact_output)?;
        self.record_scoped_artifact(
            project,
            &branch_id,
            &branch,
            &artifact_scope,
            &format!("screenshots/{file_name}"),
            &sha256,
            size_bytes,
        )?;
        self.write_artifact_manifest(project, &branch_id, &branch, &artifact_scope)?;
        let path = fs::canonicalize(response_output)?;
        Ok(BranchScreenshotReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            captured_at,
            path,
            width: capture.width,
            height: capture.height,
            size_bytes,
            sha256,
            machine_state,
        })
    }

    /// Executes a user-supplied PowerShell script in a branch through the
    /// LocalSystem WinBranch agent.  The agent performs the authoritative AST
    /// allowlist check; this host side only stages a content-addressed file and
    /// never constructs a shell command from its contents.
    pub fn branch_powershell(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        script: &Path,
        timeout: Duration,
    ) -> Result<BranchPowershellReport> {
        self.operation_checkpoint("branch_powershell_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        if !matches!(
            branch.state,
            NativeBranchState::Ready
                | NativeBranchState::Failed
                | NativeBranchState::NeedsUserAction
        ) {
            bail!(
                "branch PowerShell is allowed only for READY, FAILED, or NEEDS_USER_ACTION branches; {} is {}",
                branch_id,
                branch.state
            );
        }
        if timeout.is_zero() || timeout > Duration::from_secs(3600) {
            bail!("branch PowerShell timeout must be between 1 and 3600 seconds");
        }
        let script_path = if script.is_absolute() {
            script.to_path_buf()
        } else {
            self.workspace.join(script)
        };
        let script_path = fs::canonicalize(&script_path).with_context(|| {
            format!(
                "failed to canonicalize branch PowerShell script {}",
                script_path.display()
            )
        })?;
        if !script_path.is_file()
            || !script_path
                .extension()
                .and_then(|value| value.to_str())
                .is_some_and(|value| value.eq_ignore_ascii_case("ps1"))
        {
            bail!("branch PowerShell input must be a regular .ps1 file");
        }
        let script_size = fs::metadata(&script_path)?.len();
        if script_size == 0 || script_size > 1024 * 1024 {
            bail!("branch PowerShell script size must be between 1 byte and 1 MiB");
        }
        let script_sha256 = sha256_file(&script_path)?;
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
        let backend = (self.backend_factory)()?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        if !machine_state.running {
            bail!("branch PowerShell requires a running branch guest VM");
        }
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
        let privilege = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "privilege.verify",
            Value::Null,
            Duration::from_secs(60),
        )?;
        validate_elevated_guest_control(&privilege.data)?;
        const GUEST_SCRIPT_ROOT: &str = r"C:\ProgramData\WinBranch\scripts";
        run_guest_process_checked(
            backend.as_ref(),
            &authentication,
            r"C:\Windows\System32\cmd.exe",
            &[
                "/d",
                "/c",
                "if",
                "not",
                "exist",
                GUEST_SCRIPT_ROOT,
                "mkdir",
                GUEST_SCRIPT_ROOT,
            ],
            Duration::from_secs(30),
            &[0],
        )?;
        let guest_script = format!(r"{}\{}.ps1", GUEST_SCRIPT_ROOT, script_sha256);
        copy_to_guest(
            backend.as_ref(),
            &authentication,
            &host_path_for_vbox(&script_path),
            &guest_script,
            timeout.min(Duration::from_secs(300)),
        )?;
        let response = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "powershell.branch.execute",
            json!({
                "script_path": guest_script,
                "sha256": script_sha256,
                "timeout_seconds": timeout.as_secs(),
            }),
            timeout,
        )?;
        drop(password);
        let stdout = response
            .data
            .get("stdout")
            .and_then(Value::as_str)
            .unwrap_or(&response.stdout)
            .to_owned();
        Ok(BranchPowershellReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            script_path,
            script_sha256,
            changed: response.changed,
            exit_code: response.exit_code,
            stdout,
            stderr: response.stderr,
            execution_identity: response.data,
        })
    }

    pub fn branch_file_root(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<BranchFileRootReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        Ok(BranchFileRootReport {
            project: project.to_owned(),
            branch_id: branch_id.clone(),
            vm_uuid,
            guest_exchange_root: exchange_guest_root(project, &branch_id)?,
            directory_creation_policy: "--create-dirs may create directories only below this branch exchange root",
            prohibited_scope: "absolute guest paths, parent traversal, reparse points, and every path outside the exchange root are always rejected",
        })
    }

    /// Collects read-only, content-bound evidence for guest exchange paths.
    /// The VM must already be running; this method never starts it, upgrades the
    /// agent, creates a directory, or persists state.
    pub fn branch_file_guest_evidence(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        relative_paths: &[String],
    ) -> Result<Value> {
        if relative_paths.is_empty() || relative_paths.len() > MAX_EXCHANGE_FILES {
            bail!("guest overwrite evidence requires 1..={MAX_EXCHANGE_FILES} relative paths");
        }
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let relative_paths = relative_paths
            .iter()
            .map(|path| normalize_exchange_relative(path))
            .collect::<Result<Vec<_>>>()?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        ensure_file_exchange_branch_state(branch.state)?;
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
        let backend = (self.backend_factory)()?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        if !machine_state.running || machine_state.saved {
            bail!(
                "FILE_OVERWRITE_PLAN_REQUIRES_RUNNING: branch {project}/{branch_id} must already be Running and non-Saved so the dry-run can bind guest file hashes without changing VM power; run `winbranch branch start --branch {branch_id} --project {project}` and repeat --dry-run"
            );
        }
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
        let mut evidence = self
            .agent_service_call(
                backend.as_ref(),
                &authentication,
                "file.exchange.evidence",
                json!({
                    "project":project,
                    "branch":branch_id,
                    "relative_paths":relative_paths,
                }),
                Duration::from_secs(300),
            )?
            .data;
        drop(password);
        let paths = evidence
            .get("paths")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("agent file evidence response omitted paths"))?;
        if paths.len() != relative_paths.len() {
            bail!("agent file evidence response count drifted from the request");
        }
        let expected_root = exchange_guest_root(project, &branch_id)?;
        for (entry, requested) in paths.iter().zip(&relative_paths) {
            let actual_root = entry
                .get("exchange_root")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("agent file evidence omitted exchange_root"))?;
            let actual_path = entry
                .get("guest_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("agent file evidence omitted guest_path"))?;
            let echoed = entry
                .get("requested_relative_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("agent file evidence omitted requested_relative_path"))?;
            let expected_path = exchange_guest_path(project, &branch_id, requested)?;
            if !actual_root.eq_ignore_ascii_case(&expected_root)
                || !actual_path.eq_ignore_ascii_case(&expected_path)
                || normalize_exchange_relative(echoed)? != *requested
            {
                bail!("agent file evidence escaped or drifted from the requested exchange path");
            }
        }
        let evidence_object = evidence
            .as_object_mut()
            .ok_or_else(|| anyhow!("agent file evidence response is not an object"))?;
        evidence_object.insert("project".to_owned(), json!(project));
        evidence_object.insert("branch_id".to_owned(), json!(branch_id));
        evidence_object.insert("vm_uuid".to_owned(), json!(vm_uuid));
        evidence_object.insert("machine_state".to_owned(), json!(machine_state));
        evidence_object.insert("read_semantics".to_owned(), json!("live-probe-no-persist"));
        Ok(evidence)
    }

    pub fn branch_file_put(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        host_source: &Path,
        guest_relative_path: &str,
        create_directories: bool,
        overwrite: bool,
    ) -> Result<BranchFileTransferReport> {
        self.operation_checkpoint("file_put_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let guest_relative_path = normalize_exchange_relative(guest_relative_path)?;
        let plan = build_host_source_plan(&self.workspace, host_source)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        ensure_file_exchange_branch_state(branch.state)?;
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

        if plan.kind == "directory" {
            self.prepare_exchange_item(
                backend.as_ref(),
                &authentication,
                project,
                &branch_id,
                &guest_relative_path,
                "directory",
                create_directories,
                false,
            )?;
            for directory in plan.directories.iter().filter(|value| !value.is_empty()) {
                let guest_directory = join_exchange_relative(&guest_relative_path, directory)?;
                self.prepare_exchange_item(
                    backend.as_ref(),
                    &authentication,
                    project,
                    &branch_id,
                    &guest_directory,
                    "directory",
                    create_directories,
                    false,
                )?;
            }
        }

        let mut transferred = Vec::with_capacity(plan.files.len());
        for file in &plan.files {
            let destination = if plan.kind == "file" {
                guest_relative_path.clone()
            } else {
                join_exchange_relative(&guest_relative_path, &file.relative_path)?
            };
            let temporary = exchange_upload_temporary(&destination);
            let prepared = self.prepare_exchange_item(
                backend.as_ref(),
                &authentication,
                project,
                &branch_id,
                &temporary,
                "file",
                create_directories,
                false,
            )?;
            let expected_guest_path = exchange_guest_path(project, &branch_id, &temporary)?;
            let actual_guest_path = prepared
                .get("guest_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("agent exchange prepare response omitted guest_path"))?;
            if !actual_guest_path.eq_ignore_ascii_case(&expected_guest_path) {
                bail!(
                    "agent exchange path drift: expected {expected_guest_path:?}, got {actual_guest_path:?}"
                );
            }
            let copy_result = copy_to_guest(
                backend.as_ref(),
                &authentication,
                &host_path_for_vbox(&file.host_path),
                &expected_guest_path,
                Duration::from_secs(300),
            );
            if let Err(error) = copy_result {
                let _ = self.abort_exchange_upload(
                    backend.as_ref(),
                    &authentication,
                    project,
                    &branch_id,
                    &temporary,
                );
                return Err(error);
            }
            let staged_inspection = self.inspect_exchange_item(
                backend.as_ref(),
                &authentication,
                project,
                &branch_id,
                &temporary,
            )?;
            let [staged] = staged_inspection.files.as_slice() else {
                bail!("uploaded exchange file did not inspect as exactly one regular file");
            };
            validate_exchange_inspection(project, &branch_id, &temporary, &staged_inspection)?;
            if staged_inspection.kind != "file"
                || staged.size_bytes != file.size_bytes
                || !staged.sha256.eq_ignore_ascii_case(&file.sha256)
            {
                let _ = self.abort_exchange_upload(
                    backend.as_ref(),
                    &authentication,
                    project,
                    &branch_id,
                    &temporary,
                );
                bail!(
                    "uploaded file verification failed for {destination:?}: host {} bytes/{}, guest {} bytes/{}",
                    file.size_bytes,
                    file.sha256,
                    staged.size_bytes,
                    staged.sha256
                );
            }
            if let Err(error) = self.commit_exchange_upload(
                backend.as_ref(),
                &authentication,
                project,
                &branch_id,
                &temporary,
                &destination,
                &file.sha256,
                file.size_bytes,
                overwrite,
            ) {
                let _ = self.abort_exchange_upload(
                    backend.as_ref(),
                    &authentication,
                    project,
                    &branch_id,
                    &temporary,
                );
                return Err(error);
            }
            let inspection = self.inspect_exchange_item(
                backend.as_ref(),
                &authentication,
                project,
                &branch_id,
                &destination,
            )?;
            let [verified] = inspection.files.as_slice() else {
                bail!("committed exchange file did not inspect as exactly one regular file");
            };
            validate_exchange_inspection(project, &branch_id, &destination, &inspection)?;
            if verified.size_bytes != file.size_bytes
                || !verified.sha256.eq_ignore_ascii_case(&file.sha256)
            {
                bail!("committed exchange file failed final verification");
            }
            transferred.push(BranchFileTransferEntry {
                guest_relative_path: destination,
                host_path: file.host_path.clone(),
                size_bytes: file.size_bytes,
                sha256: file.sha256.clone(),
            });
        }
        let final_inspection = self.inspect_exchange_item(
            backend.as_ref(),
            &authentication,
            project,
            &branch_id,
            &guest_relative_path,
        )?;
        validate_exchange_inspection(project, &branch_id, &guest_relative_path, &final_inspection)?;
        drop(password);
        Ok(BranchFileTransferReport {
            project: project.to_owned(),
            branch_id: branch_id.clone(),
            vm_uuid,
            direction: "host_to_guest",
            kind: plan.kind.to_owned(),
            guest_exchange_root: exchange_guest_root(project, &branch_id)?,
            guest_relative_path,
            host_path: plan.root,
            created_directories: create_directories,
            overwrite,
            file_count: transferred.len(),
            total_size_bytes: transferred.iter().map(|entry| entry.size_bytes).sum(),
            files: transferred,
        })
    }

    pub fn branch_file_get(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        guest_relative_path: &str,
        host_destination: &Path,
        create_directories: bool,
        overwrite: bool,
    ) -> Result<BranchFileTransferReport> {
        self.operation_checkpoint("file_get_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let guest_relative_path = normalize_exchange_relative(guest_relative_path)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        ensure_file_exchange_branch_state(branch.state)?;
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
        let inspection = self.inspect_exchange_item(
            backend.as_ref(),
            &authentication,
            project,
            &branch_id,
            &guest_relative_path,
        )?;
        validate_exchange_inspection(project, &branch_id, &guest_relative_path, &inspection)?;
        if inspection.files.len() + inspection.directories.len() > MAX_EXCHANGE_FILES
            || inspection.total_size_bytes > MAX_EXCHANGE_BYTES
        {
            bail!("guest exchange manifest exceeds host safety limits");
        }
        let destination = resolve_host_destination(&self.workspace, host_destination);
        let mut transferred = Vec::with_capacity(inspection.files.len());
        if inspection.kind == "file" {
            prepare_host_file_destination(&destination, create_directories, overwrite)?;
            let file = inspection
                .files
                .first()
                .ok_or_else(|| anyhow!("guest file manifest is empty"))?;
            let guest_source = exchange_guest_path(project, &branch_id, &guest_relative_path)?;
            copy_guest_file_verified(
                backend.as_ref(),
                &authentication,
                &guest_source,
                &destination,
                file,
            )?;
            transferred.push(BranchFileTransferEntry {
                guest_relative_path: guest_relative_path.clone(),
                host_path: destination.clone(),
                size_bytes: file.size_bytes,
                sha256: file.sha256.clone(),
            });
        } else if inspection.kind == "directory" {
            prepare_host_directory_destination(&destination, create_directories)?;
            for directory in &inspection.directories {
                let relative = safe_exchange_manifest_relative(directory, true)?;
                let host_directory = destination.join(relative);
                prepare_host_directory_destination(&host_directory, create_directories)?;
            }
            for file in &inspection.files {
                let relative = safe_exchange_manifest_relative(&file.relative_path, false)?;
                let host_file = destination.join(&relative);
                prepare_host_file_destination(&host_file, create_directories, overwrite)?;
                let guest_file_relative =
                    join_exchange_relative(&guest_relative_path, &file.relative_path)?;
                let guest_source = exchange_guest_path(project, &branch_id, &guest_file_relative)?;
                copy_guest_file_verified(
                    backend.as_ref(),
                    &authentication,
                    &guest_source,
                    &host_file,
                    file,
                )?;
                transferred.push(BranchFileTransferEntry {
                    guest_relative_path: guest_file_relative,
                    host_path: host_file,
                    size_bytes: file.size_bytes,
                    sha256: file.sha256.clone(),
                });
            }
        } else {
            bail!("agent returned an unsupported exchange item kind");
        }
        drop(password);
        let host_path = if destination.exists() {
            fs::canonicalize(&destination)?
        } else {
            destination
        };
        Ok(BranchFileTransferReport {
            project: project.to_owned(),
            branch_id: branch_id.clone(),
            vm_uuid,
            direction: "guest_to_host",
            kind: inspection.kind,
            guest_exchange_root: exchange_guest_root(project, &branch_id)?,
            guest_relative_path,
            host_path,
            created_directories: create_directories,
            overwrite,
            file_count: transferred.len(),
            total_size_bytes: transferred.iter().map(|entry| entry.size_bytes).sum(),
            files: transferred,
        })
    }
}
