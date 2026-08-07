use super::*;

impl NativeOrchestrator {
    pub fn create_base(&self, source: &Path) -> Result<BaseProvisionReport> {
        self.operation_checkpoint("base_create_preflight")?;
        let loaded = self.load_base_spec(source)?;
        let spec = &loaded.spec;
        let iso = self.resolve_iso(&loaded)?;
        validate_iso_selection(spec, &iso)?;
        let spec_json = serde_json::to_value(spec)?;
        self.store
            .save_project(&spec.project, &loaded.hash, &spec_json)?;
        let ownership_marker = format!(
            "winbranch/{}/{}/{}",
            spec.project, spec.base_id, loaded.hash
        );
        let existing = self.store.ensure_native_base(NewNativeBase {
            project_id: &spec.project,
            base_id: &spec.base_id,
            spec_hash: &loaded.hash,
            spec: &spec_json,
            spec_source_path: &loaded.source_path.to_string_lossy(),
            vm_name: &spec.vm.name,
            snapshot_name: &spec.snapshot_name,
            iso_id: &iso.iso_id,
            iso_sha256: &iso.sha256,
            ownership_marker: &ownership_marker,
        })?;
        if existing.spec_hash != loaded.hash || existing.iso_sha256 != iso.sha256 {
            self.store.update_native_base_state(
                &spec.project,
                &spec.base_id,
                BaseState::Drifted,
                existing.last_verified_step.as_deref(),
                Some("base spec or ISO hash differs from the registered immutable resource"),
                false,
            )?;
            bail!(
                "DRIFTED: registered base spec or ISO hash changed; implicit recreation is forbidden"
            );
        }

        let credential =
            self.ensure_credential(&spec.windows.credential_id, &spec.windows.username)?;
        let password = self.credential_password(&spec.windows.credential_id)?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::IsoVerified,
            Some("iso_metadata_sqlite_verified"),
            None,
            false,
        )?;

        let backend = (self.backend_factory)()?;
        let machine = match existing.vm_uuid.as_deref() {
            Some(vm_uuid) => {
                let listed = backend.list_machines()?;
                let current = listed
                    .iter()
                    .find(|machine| machine.id == vm_uuid)
                    .ok_or_else(|| {
                        anyhow!("DRIFTED: stored base VM UUID {vm_uuid} is not registered")
                    })?;
                if current.name != spec.vm.name {
                    bail!("DRIFTED: stored base VM name differs from VirtualBox");
                }
                BaseMachineResources {
                    machine: current.clone(),
                    settings_file: backend.machine_settings_path(
                        &self
                            .workspace
                            .join("state")
                            .join("vms")
                            .join(&spec.project)
                            .join(&spec.base_id),
                        &spec.base_id,
                    )?,
                    medium_id: existing.medium_uuid.clone().unwrap_or_default(),
                    medium_path: existing.medium_path.clone().unwrap_or_default(),
                    mac_address: String::new(),
                    disk_create: ProgressReport {
                        completed: true,
                        canceled: false,
                        result_code: 0,
                        error_info: Some("reused existing registered medium".to_owned()),
                    },
                }
            }
            None => {
                self.operation_checkpoint("base_vm_create_start")?;
                self.store.update_native_base_state(
                    &spec.project,
                    &spec.base_id,
                    BaseState::CreatingVm,
                    Some("creating_registered_vm"),
                    None,
                    true,
                )?;
                let vm_dir = self
                    .workspace
                    .join("state")
                    .join("vms")
                    .join(&spec.project)
                    .join(&spec.base_id);
                fs::create_dir_all(&vm_dir)?;
                let settings_file = backend.machine_settings_path(&vm_dir, &spec.base_id)?;
                let disk_path = vm_dir.join(format!("{}.vdi", spec.base_id));
                let disk_size_bytes = i64::try_from(spec.vm.disk_gb)
                    .ok()
                    .and_then(|size| size.checked_mul(1024 * 1024 * 1024))
                    .ok_or_else(|| anyhow!("disk size overflows i64"))?;
                let created = backend.create_base_machine(&BaseMachineSpec {
                    name: spec.vm.name.clone(),
                    settings_file,
                    group: spec.vm.group.clone(),
                    os_type_id: iso
                        .os_type_id
                        .clone()
                        .ok_or_else(|| anyhow!("ISO OS type is missing"))?,
                    cpu_count: spec.vm.cpu,
                    memory_mb: spec.vm.memory_mb,
                    disk_path: disk_path.to_string_lossy().into_owned(),
                    disk_size_bytes,
                    ownership_key: "WinBranch/Ownership".to_owned(),
                    ownership_value: ownership_marker.clone(),
                })?;
                self.store.set_native_base_resources(
                    &spec.project,
                    &spec.base_id,
                    &created.machine.id,
                    &created.medium_id,
                    &created.medium_path,
                    None,
                    false,
                )?;
                self.operation_checkpoint("base_vm_created")?;
                created
            }
        };

        let current_record = self
            .store
            .native_base(&spec.project, &spec.base_id)?
            .ok_or_else(|| anyhow!("base state disappeared"))?;
        let image_index = selected_image_index(spec, &iso)?;
        let detection = if matches!(
            current_record.state,
            BaseState::Planned | BaseState::IsoVerified | BaseState::CreatingVm
        ) {
            self.operation_checkpoint("base_unattended_config_start")?;
            let additions_iso = backend.guest_tools_media()?.ok_or_else(|| {
                anyhow!("VirtualBox Guest Additions ISO is unavailable from the hypervisor backend")
            })?;
            let hostname = spec
                .windows
                .hostname
                .clone()
                .unwrap_or_else(|| spec.base_id.chars().take(15).collect());
            let unattended_hostname = if hostname.contains('.') {
                hostname
            } else {
                format!("{hostname}.winbranch.invalid")
            };
            let language = spec
                .windows
                .language
                .as_deref()
                .or(iso.languages.as_deref())
                .unwrap_or("en-US");
            let unattended_locale = normalize_unattended_locale(
                spec.windows
                    .locale
                    .as_deref()
                    .or(iso.languages.as_deref())
                    .unwrap_or("en-US"),
            )?;
            let keyboard_layout = normalize_keyboard_layout(
                spec.windows.keyboard_layout.as_deref().unwrap_or("en-US"),
            )?;
            let post_install_command = unattended_agent_bootstrap_command();
            let detected = backend.configure_unattended(UnattendedInstallRequest {
                machine_id: &machine.machine.id,
                iso_path: &iso.canonical_path,
                additions_iso_path: &additions_iso.to_string_lossy(),
                user: &spec.windows.username,
                password: &password,
                full_user_name: "WinBranch Administrator",
                hostname: &unattended_hostname,
                locale: &unattended_locale,
                language,
                country: spec.windows.country.as_deref().unwrap_or("US"),
                keyboard_layout: &keyboard_layout,
                time_zone: spec
                    .windows
                    .time_zone
                    .as_deref()
                    .unwrap_or("Korea Standard Time"),
                post_install_command: &post_install_command,
                image_index,
                expected_os_type_id: iso
                    .os_type_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("ISO OS type is missing"))?,
            })?;
            self.store.update_native_base_state(
                &spec.project,
                &spec.base_id,
                BaseState::Installing,
                Some("unattended_media_configured"),
                None,
                true,
            )?;
            self.operation_checkpoint("base_install_start")?;
            self.enforce_host_memory_policy(
                u64::from(spec.vm.memory_mb),
                spec.resources.min_host_free_after_start_mb,
            )?;
            backend.start_machine(&machine.machine.id)?;
            serde_json::to_value(detected)?
        } else {
            json!({"reused": true, "last_verified_step": current_record.last_verified_step})
        };
        drop(password);
        let machine_state = backend.machine_state(&machine.machine.id)?;
        Ok(BaseProvisionReport {
            project: spec.project.clone(),
            base_id: spec.base_id.clone(),
            state: BaseState::Installing,
            iso,
            machine,
            machine_state,
            credential,
            unattended_detection: detection,
            memory_policy: self.resolved_host_memory_policy(
                u64::from(spec.vm.memory_mb),
                spec.resources.min_host_free_after_start_mb,
            ),
        })
    }

    /// Product-level base creation: configure/start unattended installation,
    /// then wait, verify, shut down, and seal the cold snapshot in one command.
    pub fn create_and_seal_base(&self, source: &Path) -> Result<BaseCreateReport> {
        self.operation_checkpoint("base_create_and_seal_started")?;
        let provision = self.create_base(source)?;
        self.operation_checkpoint("base_install_started")?;
        let sealed = self.resume_base(source)?;
        Ok(BaseCreateReport { provision, sealed })
    }

    pub fn resume_base(&self, source: &Path) -> Result<BaseResumeReport> {
        self.operation_checkpoint("base_resume_preflight")?;
        let loaded = self.load_base_spec(source)?;
        self.store.set_native_base_spec_source_path(
            &loaded.spec.project,
            &loaded.spec.base_id,
            &loaded.source_path.to_string_lossy(),
        )?;
        let result = self.resume_base_inner(&loaded);
        if let Err(error) = &result {
            let _ = self.store.update_native_base_state(
                &loaded.spec.project,
                &loaded.spec.base_id,
                BaseState::Failed,
                Some("base_resume_failed"),
                Some(&format!("{error:#}")),
                true,
            );
        }
        result
    }

    pub fn resume_base_by_id(
        &self,
        project: &str,
        base_id: &str,
        source_override: Option<&Path>,
    ) -> Result<BaseResumeReport> {
        self.operation_checkpoint("base_resume_lookup")?;
        validate_identifier("project", project)?;
        validate_identifier("base", base_id)?;
        let record = self
            .store
            .native_base(project, base_id)?
            .ok_or_else(|| anyhow!("base {project}/{base_id} does not exist"))?;
        let source = match source_override {
            Some(source) => {
                let loaded = self.load_base_spec(source)?;
                if loaded.spec.project != project || loaded.spec.base_id != base_id {
                    bail!(
                        "base resume source identifies {}/{}, expected {project}/{base_id}",
                        loaded.spec.project,
                        loaded.spec.base_id
                    );
                }
                loaded.source_path
            }
            None => match record.spec_source_path.as_deref() {
                Some(source) if Path::new(source).is_file() => PathBuf::from(source),
                _ => self.find_matching_base_spec(project, base_id, &record.spec_hash)?,
            },
        };
        self.resume_base(&source)
    }

    fn resume_base_inner(&self, loaded: &LoadedBaseSpec) -> Result<BaseResumeReport> {
        let spec = &loaded.spec;
        let record = self
            .store
            .native_base(&spec.project, &spec.base_id)?
            .ok_or_else(|| {
                anyhow!(
                    "base {} does not exist; run base create first",
                    spec.base_id
                )
            })?;
        if record.spec_hash != loaded.hash {
            bail!("DRIFTED: base spec hash differs from the immutable registered spec");
        }
        let iso = self.resolve_iso(loaded)?;
        if iso.sha256 != record.iso_sha256 {
            bail!("DRIFTED: ISO hash differs from the registered base resource");
        }
        let vm_uuid = record
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("base VM UUID has not been recorded"))?;
        let medium_uuid = record
            .medium_uuid
            .clone()
            .ok_or_else(|| anyhow!("base medium UUID has not been recorded"))?;
        let backend = (self.backend_factory)()?;
        let initial_state = backend.machine_state(&vm_uuid)?;
        // The branch guest is the kernel-debug target, not the debugger host.
        // Classic windbg.exe/kd.exe are external user-managed host tools; no
        // debugger package is installed in the base guest.
        if record.sealed || record.state == BaseState::Sealed {
            if !initial_state.powered_off || initial_state.saved {
                bail!("BASE_DIRTY: sealed base is not in cold PoweredOff state");
            }
            return Ok(BaseResumeReport {
                project: spec.project.clone(),
                base_id: spec.base_id.clone(),
                state: BaseState::Sealed,
                vm_uuid,
                medium_uuid,
                snapshot_uuid: record.snapshot_uuid,
                machine_state: initial_state,
                guest_additions: None,
                agent_binary_sha256: None,
                agent_health: json!({"reused": true, "agent_version": record.agent_version}),
                os_identity: record.os_identity.unwrap_or(Value::Null),
                finalization: None,
                snapshot: None,
                memory_policy: self.resolved_host_memory_policy(
                    u64::from(spec.vm.memory_mb),
                    spec.resources.min_host_free_after_start_mb,
                ),
            });
        }

        // A prior run may have completed all guest-side verification and the
        // normal shutdown, then failed while creating the cold snapshot.  Do
        // not boot that verified base again merely to repeat guest work.  The
        // persisted identity/additions/agent tuple is the sealing checkpoint;
        // finalization and snapshot creation below remain independently
        // idempotent and re-verify the live PoweredOff machine.
        let guest_checkpoint_complete = record.os_identity.is_some()
            && record
                .guest_additions_version
                .as_deref()
                .is_some_and(|version| !version.is_empty())
            && record
                .agent_version
                .as_deref()
                .is_some_and(|version| !version.is_empty());
        if initial_state.powered_off
            && !initial_state.saved
            && record.snapshot_uuid.is_none()
            && guest_checkpoint_complete
        {
            let agent_binary_sha256 = resolve_agent_binary(loaded)
                .and_then(|path| {
                    sha256_file(&path)
                        .with_context(|| format!("failed to hash guest agent {}", path.display()))
                })
                .ok();
            let finalization = finalize_base_machine_after_shutdown(
                backend.as_ref(),
                &vm_uuid,
                Duration::from_secs(30),
            )?;
            self.store.update_native_base_state(
                &spec.project,
                &spec.base_id,
                BaseState::Snapshotting,
                Some("powered_off_guest_checkpoint_reverified"),
                None,
                true,
            )?;
            self.operation_checkpoint("base_snapshot_start")?;
            let snapshot = backend.take_offline_snapshot(&vm_uuid, &spec.snapshot_name)?;
            self.store.set_native_base_resources(
                &spec.project,
                &spec.base_id,
                &vm_uuid,
                &medium_uuid,
                record
                    .medium_path
                    .as_deref()
                    .ok_or_else(|| anyhow!("base medium path has not been recorded"))?,
                Some(&snapshot.snapshot_id),
                true,
            )?;
            self.store.update_native_base_state(
                &spec.project,
                &spec.base_id,
                BaseState::Sealed,
                Some("cold_snapshot_verified"),
                None,
                false,
            )?;
            self.operation_checkpoint("base_sealed")?;
            let machine_state = backend.machine_state(&vm_uuid)?;
            return Ok(BaseResumeReport {
                project: spec.project.clone(),
                base_id: spec.base_id.clone(),
                state: BaseState::Sealed,
                vm_uuid,
                medium_uuid,
                snapshot_uuid: Some(snapshot.snapshot_id.clone()),
                machine_state,
                guest_additions: None,
                agent_binary_sha256,
                agent_health: json!({
                    "reused": true,
                    "agent_version": record.agent_version,
                    "checkpoint": "powered_off_guest_verified"
                }),
                os_identity: record.os_identity.unwrap_or(Value::Null),
                finalization: Some(finalization),
                snapshot: Some(snapshot),
                memory_policy: self.resolved_host_memory_policy(
                    u64::from(spec.vm.memory_mb),
                    spec.resources.min_host_free_after_start_mb,
                ),
            });
        }

        let current_state = backend.machine_state(&vm_uuid)?;
        if current_state.powered_off {
            self.enforce_host_memory_policy(
                u64::from(spec.vm.memory_mb),
                spec.resources.min_host_free_after_start_mb,
            )?;
            backend.start_machine(&vm_uuid)?;
        }

        let mut additions = wait_for_guest_additions(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(spec.timeouts.guest_control_seconds),
        )?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::GuestControlReady,
            Some("guest_additions_system_ready"),
            None,
            true,
        )?;
        self.operation_checkpoint("base_guest_control_ready")?;

        let credential =
            self.ensure_credential(&spec.windows.credential_id, &spec.windows.username)?;
        let password = self.credential_password(&spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&spec.windows.username),
            password: &password,
        };
        // Guest Additions can report Userland (run level 3) while Windows is
        // still finishing OOBE/service registration.  In that interval
        // IGuestSession::WaitFor(Start) legitimately returns
        // VBOX_E_NOT_SUPPORTED / "guest execution service is not ready yet".
        // The probe itself already retries every two seconds, so honour the
        // recipe's full readiness budget instead of truncating it to five
        // minutes and turning a slow first boot into a permanent failure.
        let probe_timeout = spec.timeouts.guest_control_seconds;
        let initial_probe_timeout = probe_timeout.min(120);
        if let Err(initial_probe_error) = wait_for_guest_control_probe(
            backend.as_ref(),
            &authentication,
            Duration::from_secs(initial_probe_timeout),
        ) {
            self.store.update_native_base_state(
                &spec.project,
                &spec.base_id,
                BaseState::Preparing,
                Some("guest_additions_activation_reboot_requested"),
                Some(&format!("{initial_probe_error:#}")),
                true,
            )?;
            let shutdown_requested = backend
                .request_guest_shutdown(&vm_uuid)
                .is_ok_and(|report| report.power_off_requested);
            if !shutdown_requested {
                let acpi = backend.request_acpi_shutdown(&vm_uuid)?;
                if !acpi.guest_entered_acpi_mode || !acpi.handled {
                    return Err(initial_probe_error).context(
                        "Guest Control was unavailable after Guest Additions installation, and the normal ACPI reboot fallback was not handled; force reset is forbidden",
                    );
                }
            }
            wait_for_powered_off(backend.as_ref(), &vm_uuid, Duration::from_secs(300))?;
            self.enforce_host_memory_policy(
                u64::from(spec.vm.memory_mb),
                spec.resources.min_host_free_after_start_mb,
            )?;
            backend.start_machine(&vm_uuid)?;
            additions = wait_for_guest_additions(
                backend.as_ref(),
                &vm_uuid,
                Duration::from_secs(probe_timeout),
            )?;
            wait_for_guest_control_probe(
                backend.as_ref(),
                &authentication,
                Duration::from_secs(probe_timeout),
            )
            .with_context(|| {
                format!(
                    "Guest Control remained unavailable after the normal Guest Additions activation reboot; initial probe: {initial_probe_error:#}"
                )
            })?;
            self.store.update_native_base_state(
                &spec.project,
                &spec.base_id,
                BaseState::GuestControlReady,
                Some("guest_additions_activation_reboot_completed"),
                None,
                true,
            )?;
        }
        let agent_binary = resolve_agent_binary(loaded)?;
        let agent_binary_sha256 = sha256_file(&agent_binary)
            .with_context(|| format!("failed to hash guest agent {}", agent_binary.display()))?;

        const GUEST_ROOT: &str = r"C:\ProgramData\WinBranch";
        const GUEST_BIN: &str = r"C:\ProgramData\WinBranch\bin\winbranch-agent.exe";
        for guest_directory in [
            GUEST_ROOT,
            r"C:\ProgramData\WinBranch\bin",
            r"C:\ProgramData\WinBranch\bootstrap",
            r"C:\ProgramData\WinBranch\inbox",
            r"C:\ProgramData\WinBranch\outbox",
        ] {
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
                    guest_directory,
                    "mkdir",
                    guest_directory,
                ],
                Duration::from_secs(30),
                &[0],
            )?;
        }
        let agent_health = match self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "health",
            Value::Null,
            Duration::from_secs(10),
        ) {
            Ok(response) => {
                let hash_response = self.agent_service_call(
                    backend.as_ref(),
                    &authentication,
                    "artifact.hash",
                    json!({"path": GUEST_BIN}),
                    Duration::from_secs(30),
                )?;
                let guest_hash = hash_response
                    .data
                    .get("sha256")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("guest agent hash response omitted sha256"))?;
                if !guest_hash.eq_ignore_ascii_case(&agent_binary_sha256) {
                    let (one_shot_agent, staged_hash) = self.stage_current_agent(
                        backend.as_ref(),
                        &authentication,
                        spec,
                        Some(loaded.source_path.to_string_lossy().as_ref()),
                        Duration::from_secs(spec.timeouts.guest_control_seconds.min(300)),
                    )?;
                    if !staged_hash.eq_ignore_ascii_case(&agent_binary_sha256) {
                        bail!("staged agent hash differs from the resolved base agent binary");
                    }
                    self.ensure_current_agent_service(
                        backend.as_ref(),
                        &authentication,
                        &vm_uuid,
                        &spec.guest_agent.service_name,
                        &one_shot_agent,
                        &staged_hash,
                    )?
                } else {
                    response
                }
            }
            Err(initial_health_error) => {
                copy_to_guest(
                    backend.as_ref(),
                    &authentication,
                    &host_path_for_vbox(&agent_binary),
                    GUEST_BIN,
                    Duration::from_secs(300),
                )?;
                let hash_response = self.agent_call_once(
                    backend.as_ref(),
                    &authentication,
                    GUEST_BIN,
                    "artifact.hash",
                    json!({"path": GUEST_BIN}),
                    Duration::from_secs(120),
                )?;
                let guest_hash = hash_response
                    .data
                    .get("sha256")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("guest agent hash response omitted sha256"))?;
                if !guest_hash.eq_ignore_ascii_case(&agent_binary_sha256) {
                    bail!(
                        "guest agent hash mismatch: host {}, guest {}",
                        agent_binary_sha256,
                        guest_hash
                    );
                }
                let service_install = install_agent_service(
                    backend.as_ref(),
                    &authentication,
                    &spec.guest_agent.service_name,
                    GUEST_BIN,
                );
                if let Err(service_error) = service_install {
                    let detail = format!("{service_error:#}");
                    if !detail.contains("exit=5") && !detail.contains("Access is denied") {
                        return Err(service_error).with_context(|| {
                            format!(
                                "agent was not already healthy ({initial_health_error:#}) and service installation failed"
                            )
                        });
                    }
                    // Windows Setup registered the fixed LocalSystem task
                    // before the first reboot. The filtered administrator is
                    // intentionally unable to create or elevate that task; it
                    // only copies the hash-verified agent into the watched
                    // path. Wait for the SYSTEM task to install the service
                    // and remove itself.
                    wait_for_agent_service_running(
                        backend.as_ref(),
                        &authentication,
                        &spec.guest_agent.service_name,
                        Duration::from_secs(240),
                    )
                    .with_context(|| {
                        format!(
                            "unattended LocalSystem bootstrap task did not install the service after the configured user received a filtered token: {service_error:#}"
                        )
                    })?;
                    self.store.update_native_base_state(
                        &spec.project,
                        &spec.base_id,
                        BaseState::GuestControlReady,
                        Some("unattended_local_system_agent_bootstrap_completed"),
                        None,
                        true,
                    )?;
                    thread::sleep(Duration::from_secs(5));
                } else {
                    thread::sleep(Duration::from_secs(2));
                }
                self.agent_service_call(
                    backend.as_ref(),
                    &authentication,
                    "health",
                    Value::Null,
                    Duration::from_secs(spec.timeouts.guest_control_seconds.min(300)),
                )?
            }
        };
        let elevated_guest_control = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "privilege.verify",
            Value::Null,
            Duration::from_secs(60),
        )?;
        validate_elevated_guest_control(&elevated_guest_control.data).with_context(|| {
            "base creation requires whoami /groups and net session to succeed from the LocalSystem guest agent"
        })?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::Preparing,
            Some("elevated_guest_control_verified"),
            None,
            true,
        )?;
        let update_policy = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "update.policy.freeze",
            Value::Null,
            Duration::from_secs(120),
        )?;
        verify_update_policy_frozen(&update_policy.data, "base")?;
        let recovery_policy = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "boot.recovery.suppress",
            Value::Null,
            Duration::from_secs(120),
        )?;
        verify_interactive_recovery_suppressed(&recovery_policy.data, "base")?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::Preparing,
            Some("interactive_boot_recovery_suppressed"),
            None,
            true,
        )?;
        let identity = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "identity",
            Value::Null,
            Duration::from_secs(180),
        )?;
        let _debug_enabled = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "debug.enable",
            Value::Null,
            Duration::from_secs(120),
        )?;
        let debug_status = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "debug.status",
            Value::Null,
            Duration::from_secs(120),
        )?;
        if !debug_status.stdout.lines().any(|line| {
            let line = line.trim();
            line.starts_with("debug") && line.ends_with("Yes")
        }) {
            bail!(
                "base guest BCD kernel debugging was not enabled: {:?}",
                debug_status.stdout
            );
        }
        let agent_version = agent_health
            .data
            .get("agent_version")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("agent health response omitted agent_version"))?;
        self.store.set_native_base_guest_metadata(
            &spec.project,
            &spec.base_id,
            &identity.data,
            &additions.version,
            agent_version,
        )?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::AgentReady,
            Some("agent_health_identity_hash_verified"),
            None,
            true,
        )?;
        self.operation_checkpoint("base_agent_ready")?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::Preparing,
            Some("base_kernel_debug_enabled_verified"),
            None,
            true,
        )?;

        let _shutdown = self.agent_service_call(
            backend.as_ref(),
            &authentication,
            "shutdown",
            Value::Null,
            Duration::from_secs(120),
        )?;
        drop(password);
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::ShuttingDown,
            Some("normal_shutdown_requested"),
            None,
            true,
        )?;
        self.operation_checkpoint("base_shutdown_start")?;
        let powered_off = wait_for_powered_off(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(spec.timeouts.guest_control_seconds),
        )?;
        if powered_off.saved {
            bail!("base reached Saved state instead of cold PoweredOff state");
        }
        let finalization = finalize_base_machine_after_shutdown(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(30),
        )?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::Snapshotting,
            Some("installation_media_detached_hdd_boot_restored"),
            None,
            true,
        )?;
        self.operation_checkpoint("base_snapshot_start")?;
        let snapshot = backend.take_offline_snapshot(&vm_uuid, &spec.snapshot_name)?;
        self.store.set_native_base_resources(
            &spec.project,
            &spec.base_id,
            &vm_uuid,
            &medium_uuid,
            record
                .medium_path
                .as_deref()
                .ok_or_else(|| anyhow!("base medium path has not been recorded"))?,
            Some(&snapshot.snapshot_id),
            true,
        )?;
        self.store.update_native_base_state(
            &spec.project,
            &spec.base_id,
            BaseState::Sealed,
            Some("cold_snapshot_verified"),
            None,
            false,
        )?;
        self.operation_checkpoint("base_sealed")?;
        let machine_state = backend.machine_state(&vm_uuid)?;
        Ok(BaseResumeReport {
            project: spec.project.clone(),
            base_id: spec.base_id.clone(),
            state: BaseState::Sealed,
            vm_uuid,
            medium_uuid,
            snapshot_uuid: Some(snapshot.snapshot_id.clone()),
            machine_state,
            guest_additions: Some(additions),
            agent_binary_sha256: Some(agent_binary_sha256),
            agent_health: agent_health.data,
            os_identity: identity.data,
            finalization: Some(finalization),
            snapshot: Some(snapshot),
            memory_policy: self.resolved_host_memory_policy(
                u64::from(spec.vm.memory_mb),
                spec.resources.min_host_free_after_start_mb,
            ),
        })
    }
}
