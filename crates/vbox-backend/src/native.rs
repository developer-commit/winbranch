use crate::{AbiGateReport, BackendKind, RuntimeVersion};
use anyhow::Result;
use std::{
    env, fs,
    path::{Path, PathBuf},
};
use winbranch_hypervisor::{
    AcpiPowerButtonReport, BaseFinalizeReport, BaseMachineResources, BaseMachineSpec,
    BranchCloneMode, BranchCloneResult, BranchSnapshotNode, BranchSnapshotResult,
    CloneBranchSnapshotSpec, DeleteBranchSnapshotSpec, DetectedImage, GuestFileCopyFromRequest,
    GuestFileCopyToRequest, GuestProcessReport, GuestProcessRequest, GuestShutdownReport,
    GuestToolsInfo, HostEnvironment, HypervisorBackend, HypervisorError, HypervisorErrorKind,
    IsoDetection, LinkedCloneResult, LinkedCloneSpec, MachineResetReport, MachineStateInfo,
    MachineSummary, NatRedirectRule, OwnedMachineDeleteSpec, ProgressReport,
    RestoreBranchSnapshotSpec, ScreenCapture, SerialPortState, SnapshotDeleteResult,
    SnapshotRestoreResult, SnapshotResult, SnapshotTreeReport, StorageAttachment, StorageMedium,
    TakeBranchSnapshotSpec, UnattendedInstallRequest,
};

const VBOX_SESSION_UNLOCKED: i32 = 1;
const VBOX_DEVICE_HARD_DISK: i32 = 3;
const VBOX_SERIAL_HOST_PIPE: i32 = 1;

trait NativeResultExt<T> {
    fn hypervisor_context(self, context: &'static str) -> Result<T>;
}

impl<T> NativeResultExt<T> for winbranch_vbox::Result<T> {
    fn hypervisor_context(self, context: &'static str) -> Result<T> {
        self.map_err(classify_vbox_error)
            .map_err(anyhow::Error::new)
            .map_err(|error| error.context(context))
    }
}

fn classify_vbox_error(error: winbranch_vbox::VboxError) -> HypervisorError {
    let operation = error.operation.clone();
    let detail = error.to_string();
    let folded = detail.to_ascii_lowercase();
    let kind = if error.hresult as u32 == 0x80BB0007 {
        HypervisorErrorKind::Busy
    } else if folded.contains("the vm session was closed before any attempt to power it on")
        || folded.contains("vbox_e_invalid_vm_state")
            && folded.contains("session")
            && folded.contains("closed")
    {
        HypervisorErrorKind::SessionClosed
    } else if folded.contains("verr_unresolved_error")
        || folded.contains("waiting for guest process failed")
        || folded.contains("guest session did not reach started")
        || folded.contains("guest execution service is not ready")
    {
        HypervisorErrorKind::GuestTransportNotReady
    } else if folded.contains("vbox_e_invalid_vm_state") {
        HypervisorErrorKind::InvalidState
    } else if folded.contains("verr_no_memory")
        || folded.contains("e_outofmemory")
        || folded.contains("out of memory")
    {
        HypervisorErrorKind::ResourceExhausted
    } else if folded.contains("vbox_e_object_not_found")
        || folded.contains("object not found")
        || folded.contains("does not exist")
    {
        HypervisorErrorKind::NotFound
    } else if folded.contains("vbox_e_not_supported")
        || folded.contains("e_notimpl")
        || folded.contains("not supported")
    {
        HypervisorErrorKind::Unsupported
    } else {
        HypervisorErrorKind::Permanent
    };
    HypervisorError::new(
        kind,
        operation,
        "virtualbox",
        format!("HRESULT 0x{:08X}", error.hresult as u32),
        detail,
    )
}

/// Adapter for WinBranch's project-owned minimal VirtualBox 7.2 facade.
pub struct NativeVBoxBackend {
    inner: winbranch_vbox::VirtualBox,
}

impl NativeVBoxBackend {
    pub fn connect() -> Result<Self> {
        Ok(Self {
            inner: winbranch_vbox::VirtualBox::connect()
                .hypervisor_context("native VirtualBox 7.2 facade initialization failed")?,
        })
    }

    pub fn implementation(&self) -> BackendKind {
        BackendKind::Native
    }

    pub fn runtime_version(&self) -> RuntimeVersion {
        map_runtime(self.inner.runtime_version())
    }

    pub fn cleanup_abi_gate_machine(&self, machine_id: &str) -> Result<ProgressReport> {
        self.inner
            .cleanup_abi_gate_machine(machine_id)
            .map(map_progress)
            .hypervisor_context("native ABI gate recovery cleanup failed")
    }

    pub fn run_abi_gate(self, directory: &Path) -> Result<AbiGateReport> {
        self.inner
            .run_abi_gate(directory)
            .map(map_abi_gate)
            .hypervisor_context("native VirtualBox 7.2 ABI gate failed")
    }
}

impl HypervisorBackend for NativeVBoxBackend {
    fn host_environment(&self) -> HostEnvironment {
        let version = self.runtime_version();
        HostEnvironment {
            architecture: std::env::consts::ARCH.to_owned(),
            hypervisor_kind: "virtualbox".to_owned(),
            hypervisor_version: format!("{}.{}.{}", version.major, version.minor, version.patch),
            hypervisor_api_version: version.api_raw,
        }
    }

    fn machine_settings_path(&self, directory: &Path, machine_name: &str) -> Result<String> {
        Ok(normalize_virtualbox_path(
            &directory.join(format!("{machine_name}.vbox")),
        ))
    }

    fn guest_tools_media(&self) -> Result<Option<PathBuf>> {
        Ok([
            env::var_os("VBOX_INSTALL_PATH")
                .map(PathBuf::from)
                .map(|path| path.join("VBoxGuestAdditions.iso")),
            Some(PathBuf::from(
                r"C:\Program Files\Oracle\VirtualBox\VBoxGuestAdditions.iso",
            )),
        ]
        .into_iter()
        .flatten()
        .find(|path| path.is_file()))
    }

    fn machine_log_excerpt(&self, machine_directory: &Path) -> Result<Option<String>> {
        Ok(read_machine_log_excerpt(machine_directory))
    }

    fn detect_iso(&self, path: &Path) -> Result<IsoDetection> {
        self.inner
            .inspect_iso(&path.to_string_lossy())
            .map(map_detection)
            .hypervisor_context("native ISO detection failed")
    }

    fn list_machines(&self) -> Result<Vec<MachineSummary>> {
        self.inner
            .list_machines()
            .map(|machines| machines.into_iter().map(map_machine).collect())
            .hypervisor_context("native machine enumeration failed")
    }

    fn create_base_machine(&self, spec: &BaseMachineSpec) -> Result<BaseMachineResources> {
        self.inner
            .create_base_machine(&winbranch_vbox::BaseMachineSpec {
                name: spec.name.clone(),
                settings_file: spec.settings_file.clone(),
                group: spec.group.clone(),
                os_type_id: spec.os_type_id.clone(),
                cpu_count: spec.cpu_count,
                memory_mb: spec.memory_mb,
                disk_path: spec.disk_path.clone(),
                disk_size_bytes: spec.disk_size_bytes,
                ownership_key: spec.ownership_key.clone(),
                ownership_value: spec.ownership_value.clone(),
            })
            .map(map_base_resources)
            .hypervisor_context("native base VM creation failed")
    }

    fn configure_unattended(&self, spec: UnattendedInstallRequest<'_>) -> Result<IsoDetection> {
        self.inner
            .configure_unattended(winbranch_vbox::UnattendedInstall {
                machine_id: spec.machine_id,
                iso_path: spec.iso_path,
                additions_iso_path: spec.additions_iso_path,
                user: spec.user,
                password: spec.password,
                full_user_name: spec.full_user_name,
                hostname: spec.hostname,
                locale: spec.locale,
                language: spec.language,
                country: spec.country,
                keyboard_layout: spec.keyboard_layout,
                time_zone: spec.time_zone,
                post_install_command: spec.post_install_command,
                image_index: spec.image_index,
                expected_os_type_id: spec.expected_os_type_id,
            })
            .map(map_detection)
            .hypervisor_context("native unattended configuration failed")
    }

    fn start_machine(&self, machine_id: &str) -> Result<ProgressReport> {
        self.inner
            .start_machine(machine_id)
            .map(map_progress)
            .hypervisor_context("native VM start failed")
    }

    fn machine_state(&self, machine_id: &str) -> Result<MachineStateInfo> {
        self.inner
            .machine_state(machine_id)
            .map(map_machine_state)
            .hypervisor_context("native VM state query failed")
    }

    fn capture_primary_screen_png(&self, machine_id: &str) -> Result<ScreenCapture> {
        self.inner
            .capture_primary_screen_png(machine_id)
            .map(|capture| ScreenCapture {
                width: capture.width,
                height: capture.height,
                png: capture.png,
            })
            .hypervisor_context("native primary screen capture failed")
    }

    fn guest_tools_info(&self, machine_id: &str) -> Result<GuestToolsInfo> {
        self.inner
            .guest_additions_info(machine_id)
            .map(map_guest_additions)
            .hypervisor_context("native Guest Additions query failed")
    }

    fn request_acpi_shutdown(&self, machine_id: &str) -> Result<AcpiPowerButtonReport> {
        self.inner
            .request_acpi_shutdown(machine_id)
            .map(|value| AcpiPowerButtonReport {
                machine: map_machine(value.machine),
                guest_entered_acpi_mode: value.guest_entered_acpi_mode,
                handled: value.handled,
            })
            .hypervisor_context("native ACPI shutdown request failed")
    }

    fn request_guest_shutdown(&self, machine_id: &str) -> Result<GuestShutdownReport> {
        self.inner
            .request_guest_shutdown(machine_id)
            .map(|value| GuestShutdownReport {
                machine: map_machine(value.machine),
                power_off_requested: value.power_off_requested,
            })
            .hypervisor_context("native Guest Additions shutdown request failed")
    }

    fn force_reset_machine(&self, machine_id: &str) -> Result<MachineResetReport> {
        self.inner
            .force_reset_machine(machine_id)
            .map(|value| MachineResetReport {
                machine: map_machine(value.machine),
                reset_requested: value.reset_requested,
            })
            .hypervisor_context("native explicit VM hard reset failed")
    }

    fn guest_process(&self, request: GuestProcessRequest<'_>) -> Result<GuestProcessReport> {
        self.inner
            .guest_process(winbranch_vbox::GuestProcessRequest {
                machine_id: request.machine_id,
                user: request.user,
                password: request.password,
                domain: request.domain,
                session_name: request.session_name,
                executable: request.executable,
                working_directory: request.working_directory,
                arguments: request.arguments,
                environment_changes: request.environment_changes,
                cancel_requested: request.cancel_requested,
                timeout: request.timeout,
            })
            .map(map_guest_process)
            .hypervisor_context("native guest process execution failed")
    }

    fn guest_copy_to(&self, request: GuestFileCopyToRequest<'_>) -> Result<ProgressReport> {
        self.inner
            .guest_copy_to(winbranch_vbox::GuestFileCopyRequest {
                machine_id: request.machine_id,
                user: request.user,
                password: request.password,
                domain: request.domain,
                session_name: request.session_name,
                source: &normalize_virtualbox_path(request.source),
                destination: request.destination,
                timeout: request.timeout,
            })
            .map(map_progress)
            .hypervisor_context("native host-to-guest file copy failed")
    }

    fn guest_copy_from(&self, request: GuestFileCopyFromRequest<'_>) -> Result<ProgressReport> {
        self.inner
            .guest_copy_from(winbranch_vbox::GuestFileCopyRequest {
                machine_id: request.machine_id,
                user: request.user,
                password: request.password,
                domain: request.domain,
                session_name: request.session_name,
                source: request.source,
                destination: &normalize_virtualbox_path(request.destination),
                timeout: request.timeout,
            })
            .map(map_progress)
            .hypervisor_context("native guest-to-host file copy failed")
    }

    fn take_offline_snapshot(&self, machine_id: &str, name: &str) -> Result<SnapshotResult> {
        self.inner
            .take_offline_snapshot(machine_id, name)
            .map(map_snapshot)
            .hypervisor_context("native cold snapshot failed")
    }

    fn branch_snapshot_tree(&self, machine_id: &str) -> Result<SnapshotTreeReport> {
        self.inner
            .branch_snapshot_tree(machine_id)
            .map(map_snapshot_tree)
            .hypervisor_context("native branch snapshot tree query failed")
    }

    fn take_branch_snapshot(&self, spec: &TakeBranchSnapshotSpec) -> Result<BranchSnapshotResult> {
        self.inner
            .take_branch_snapshot(&winbranch_vbox::TakeBranchSnapshotSpec {
                machine_id: spec.machine_id.clone(),
                name: spec.name.clone(),
                description_marker: spec.description_marker.clone(),
            })
            .map(|value| BranchSnapshotResult {
                snapshot_id: value.snapshot_id,
                progress: map_progress(value.progress),
                before: map_snapshot_tree(value.before),
                after: map_snapshot_tree(value.after),
            })
            .hypervisor_context("native branch snapshot creation failed")
    }

    fn restore_branch_snapshot(
        &self,
        spec: &RestoreBranchSnapshotSpec,
    ) -> Result<SnapshotRestoreResult> {
        self.inner
            .restore_branch_snapshot(&winbranch_vbox::RestoreBranchSnapshotSpec {
                machine_id: spec.machine_id.clone(),
                snapshot_id: spec.snapshot_id.clone(),
            })
            .map(|value| SnapshotRestoreResult {
                snapshot_id: value.snapshot_id,
                progress: map_progress(value.progress),
                before: map_snapshot_tree(value.before),
                after: map_snapshot_tree(value.after),
            })
            .hypervisor_context("native branch snapshot restore failed")
    }

    fn delete_branch_snapshot(
        &self,
        spec: &DeleteBranchSnapshotSpec,
    ) -> Result<SnapshotDeleteResult> {
        self.inner
            .delete_branch_snapshot(&winbranch_vbox::DeleteBranchSnapshotSpec {
                machine_id: spec.machine_id.clone(),
                snapshot_id: spec.snapshot_id.clone(),
                expected_current_leaf_description: spec.expected_current_leaf_description.clone(),
            })
            .map(|value| SnapshotDeleteResult {
                snapshot_id: value.snapshot_id,
                progress: map_progress(value.progress),
                before: map_snapshot_tree(value.before),
                after: map_snapshot_tree(value.after),
            })
            .hypervisor_context("native branch snapshot deletion failed")
    }

    fn clone_branch_from_snapshot(
        &self,
        spec: &CloneBranchSnapshotSpec,
    ) -> Result<BranchCloneResult> {
        self.inner
            .clone_branch_from_snapshot(&winbranch_vbox::CloneBranchSnapshotSpec {
                source_machine_id: spec.source_machine_id.clone(),
                snapshot_id: spec.snapshot_id.clone(),
                expected_source_ownership_key: spec.expected_source_ownership_key.clone(),
                expected_source_ownership_value: spec.expected_source_ownership_value.clone(),
                target_name: spec.target_name.clone(),
                target_settings_file: spec.target_settings_file.clone(),
                target_group: spec.target_group.clone(),
                target_ownership_key: spec.target_ownership_key.clone(),
                target_ownership_value: spec.target_ownership_value.clone(),
                mode: match spec.mode {
                    BranchCloneMode::Linked => winbranch_vbox::BranchCloneMode::Linked,
                    BranchCloneMode::Full => winbranch_vbox::BranchCloneMode::Full,
                },
                max_chain_depth: spec.max_chain_depth,
            })
            .map(map_branch_clone)
            .hypervisor_context("native branch snapshot clone failed")
    }

    fn create_linked_clone(&self, spec: &LinkedCloneSpec) -> Result<LinkedCloneResult> {
        self.inner
            .create_linked_clone(&winbranch_vbox::LinkedCloneSpec {
                source_machine_id: spec.source_machine_id.clone(),
                snapshot_id: spec.snapshot_id.clone(),
                expected_root_medium_id: spec.expected_root_medium_id.clone(),
                expected_ownership_key: spec.expected_ownership_key.clone(),
                expected_ownership_value: spec.expected_ownership_value.clone(),
                target_name: spec.target_name.clone(),
                target_settings_file: spec.target_settings_file.clone(),
                target_group: spec.target_group.clone(),
                target_ownership_key: spec.target_ownership_key.clone(),
                target_ownership_value: spec.target_ownership_value.clone(),
            })
            .map(map_linked_clone)
            .hypervisor_context("native snapshot linked clone failed")
    }

    fn serial_port_state(&self, machine_id: &str) -> Result<SerialPortState> {
        self.inner
            .serial_port_state(machine_id)
            .map(map_serial_port)
            .hypervisor_context("native serial port query failed")
    }

    fn configure_serial_pipe(
        &self,
        machine_id: &str,
        enabled: bool,
        path: &str,
    ) -> Result<SerialPortState> {
        self.inner
            .configure_serial_pipe(machine_id, enabled, path)
            .map(map_serial_port)
            .hypervisor_context("native serial pipe configuration failed")
    }

    fn nat_redirects(&self, machine_id: &str) -> Result<Vec<NatRedirectRule>> {
        self.inner
            .nat_redirects(machine_id)
            .map(|rules| rules.into_iter().map(map_nat_redirect).collect())
            .hypervisor_context("native NAT redirect query failed")
    }

    fn configure_nat_redirect(
        &self,
        machine_id: &str,
        rule: &NatRedirectRule,
        enabled: bool,
    ) -> Result<Vec<NatRedirectRule>> {
        self.inner
            .configure_nat_redirect(
                machine_id,
                &winbranch_vbox::NatRedirectRule {
                    name: rule.name.clone(),
                    protocol: rule.protocol.clone(),
                    host_ip: rule.host_ip.clone(),
                    host_port: rule.host_port,
                    guest_ip: rule.guest_ip.clone(),
                    guest_port: rule.guest_port,
                },
                enabled,
            )
            .map(|rules| rules.into_iter().map(map_nat_redirect).collect())
            .hypervisor_context("native NAT redirect configuration failed")
    }

    fn finalize_base_machine(&self, machine_id: &str) -> Result<BaseFinalizeReport> {
        self.inner
            .finalize_base_machine(machine_id)
            .map(map_base_finalize)
            .hypervisor_context("native base media/boot finalization failed")
    }

    fn delete_owned_machine(&self, spec: &OwnedMachineDeleteSpec) -> Result<ProgressReport> {
        self.inner
            .delete_owned_machine(&winbranch_vbox::OwnedMachineDeleteSpec {
                machine_id: spec.machine_id.clone(),
                expected_name: spec.expected_name.clone(),
                allowed_groups: spec.allowed_groups.clone(),
                ownership_key: spec.ownership_key.clone(),
                expected_ownership_value: spec.expected_ownership_value.clone(),
            })
            .map(map_progress)
            .hypervisor_context("native owned VM deletion failed")
    }

    fn force_power_off_owned_machine(
        &self,
        spec: &OwnedMachineDeleteSpec,
    ) -> Result<ProgressReport> {
        self.inner
            .force_power_off_owned_machine(&winbranch_vbox::OwnedMachineDeleteSpec {
                machine_id: spec.machine_id.clone(),
                expected_name: spec.expected_name.clone(),
                allowed_groups: spec.allowed_groups.clone(),
                ownership_key: spec.ownership_key.clone(),
                expected_ownership_value: spec.expected_ownership_value.clone(),
            })
            .map(map_progress)
            .hypervisor_context("native failed owned VM power-off failed")
    }
}

fn normalize_virtualbox_path(path: &Path) -> String {
    let path = path.to_string_lossy();
    if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(drive) = path.strip_prefix(r"\\?\") {
        drive.to_owned()
    } else {
        path.into_owned()
    }
}

fn read_machine_log_excerpt(machine_directory: &Path) -> Option<String> {
    let log = fs::read_to_string(machine_directory.join("Logs").join("VBox.log")).ok()?;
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

fn map_runtime(value: &winbranch_vbox::RuntimeVersion) -> RuntimeVersion {
    RuntimeVersion {
        raw: value.raw,
        api_raw: value.api_raw,
        major: value.major,
        minor: value.minor,
        patch: value.patch,
        api_major: value.api_major,
        api_minor: value.api_minor,
    }
}

fn map_detection(value: winbranch_vbox::IsoDetection) -> IsoDetection {
    IsoDetection {
        os_type_id: value.os_type_id,
        version: value.version,
        flavor: value.flavor,
        languages: value.languages,
        hints: value.hints,
        unattended_supported: value.unattended_supported,
        images: value
            .images
            .into_iter()
            .map(|image| DetectedImage {
                index: image.index,
                name: image.name,
            })
            .collect(),
    }
}

fn map_machine(value: winbranch_vbox::MachineSummary) -> MachineSummary {
    MachineSummary {
        id: value.id,
        name: value.name,
    }
}

fn map_progress(value: winbranch_vbox::ProgressReport) -> ProgressReport {
    ProgressReport {
        completed: value.completed,
        canceled: value.canceled,
        result_code: value.result_code,
        error_info: value.error_info,
    }
}

fn map_abi_gate(value: winbranch_vbox::AbiGateReport) -> AbiGateReport {
    AbiGateReport {
        runtime: map_runtime(&value.runtime),
        machines_before: value.machines_before.into_iter().map(map_machine).collect(),
        test_machine: map_machine(value.test_machine),
        saved_cpu: value.saved_cpu,
        saved_memory_mb: value.saved_memory_mb,
        storage_create: map_progress(value.storage_create),
        storage_delete: map_progress(value.storage_delete),
        machine_delete: map_progress(value.machine_delete),
        machines_after: value.machines_after.into_iter().map(map_machine).collect(),
        client_shutdown: value.client_shutdown,
    }
}

fn map_base_resources(value: winbranch_vbox::BaseMachineResources) -> BaseMachineResources {
    BaseMachineResources {
        machine: map_machine(value.machine),
        settings_file: value.settings_file,
        medium_id: value.medium_id,
        medium_path: value.medium_path,
        mac_address: value.mac_address,
        disk_create: map_progress(value.disk_create),
    }
}

fn map_machine_state(value: winbranch_vbox::MachineStateInfo) -> MachineStateInfo {
    MachineStateInfo {
        machine: map_machine(value.machine),
        state_code: value.state_code,
        powered_off: value.powered_off,
        saved: value.saved,
        aborted: value.aborted,
        running: value.running,
    }
}

fn map_guest_additions(value: winbranch_vbox::GuestAdditionsInfo) -> GuestToolsInfo {
    GuestToolsInfo {
        machine: map_machine(value.machine),
        version: value.version,
        run_level: value.run_level,
        system_active: value.system_active,
        guest_service_status: value.vbox_service_status,
        guest_service_timestamp_ms: value.vbox_service_timestamp_ms,
        guest_control_active: value.guest_control_active,
    }
}

fn map_guest_process(value: winbranch_vbox::GuestProcessReport) -> GuestProcessReport {
    GuestProcessReport {
        pid: value.pid,
        status_code: value.status_code,
        terminated_normally: value.terminated_normally,
        exit_code: value.exit_code,
        stdout: value.stdout,
        stderr: value.stderr,
        stdout_bytes: value.stdout_bytes,
        stderr_bytes: value.stderr_bytes,
        stdout_truncated: value.stdout_truncated,
        stderr_truncated: value.stderr_truncated,
    }
}

fn map_snapshot(value: winbranch_vbox::SnapshotResult) -> SnapshotResult {
    SnapshotResult {
        machine: map_machine(value.machine),
        snapshot_name: value.snapshot_name,
        snapshot_id: value.snapshot_id,
        snapshot_count: value.snapshot_count,
        progress: map_progress(value.progress),
    }
}

fn map_snapshot_tree(value: winbranch_vbox::SnapshotTreeReport) -> SnapshotTreeReport {
    let session_unlocked = value.session_state_code == VBOX_SESSION_UNLOCKED;
    SnapshotTreeReport {
        machine: map_machine(value.machine),
        machine_state: map_machine_state(value.machine_state),
        session_state_code: value.session_state_code,
        session_unlocked,
        current_snapshot_id: value.current_snapshot_id,
        current_state_modified: value.current_state_modified,
        nodes: value
            .nodes
            .into_iter()
            .map(|node| BranchSnapshotNode {
                snapshot_id: node.snapshot_id,
                name: node.name,
                description: node.description,
                timestamp_ms: node.timestamp_ms,
                online: node.online,
                parent_snapshot_id: node.parent_snapshot_id,
                child_snapshot_ids: node.child_snapshot_ids,
                attachments: node
                    .attachments
                    .into_iter()
                    .map(map_storage_attachment)
                    .collect(),
            })
            .collect(),
        working_attachments: value
            .working_attachments
            .into_iter()
            .map(map_storage_attachment)
            .collect(),
    }
}

fn map_storage_attachment(value: winbranch_vbox::StorageAttachment) -> StorageAttachment {
    let hard_disk = value.device_type == VBOX_DEVICE_HARD_DISK;
    StorageAttachment {
        controller: value.controller,
        port: value.port,
        device: value.device,
        device_type: value.device_type,
        hard_disk,
        medium_chain: value
            .medium_chain
            .into_iter()
            .map(|medium| StorageMedium {
                id: medium.id,
                location: medium.location,
                format: medium.format,
                medium_type: medium.medium_type,
                device_type: medium.device_type,
                logical_size: medium.logical_size,
            })
            .collect(),
    }
}

fn map_linked_clone(value: winbranch_vbox::LinkedCloneResult) -> LinkedCloneResult {
    LinkedCloneResult {
        machine: map_machine(value.machine),
        source_machine_id: value.source_machine_id,
        snapshot_id: value.snapshot_id,
        source_mac_address: value.source_mac_address,
        clone_mac_address: value.clone_mac_address,
        medium_chain_ids: value.medium_chain_ids,
        differencing_medium_id: value.differencing_medium_id,
        parent_medium_id: value.parent_medium_id,
        root_medium_id: value.root_medium_id,
        progress: map_progress(value.progress),
    }
}

fn map_branch_clone(value: winbranch_vbox::BranchCloneResult) -> BranchCloneResult {
    BranchCloneResult {
        machine: map_machine(value.machine),
        source_machine_id: value.source_machine_id,
        source_snapshot_id: value.source_snapshot_id,
        mode: match value.mode {
            winbranch_vbox::BranchCloneMode::Linked => BranchCloneMode::Linked,
            winbranch_vbox::BranchCloneMode::Full => BranchCloneMode::Full,
        },
        source_mac_address: value.source_mac_address,
        target_mac_address: value.target_mac_address,
        source_attachments: value
            .source_attachments
            .into_iter()
            .map(map_storage_attachment)
            .collect(),
        target_attachments: value
            .target_attachments
            .into_iter()
            .map(map_storage_attachment)
            .collect(),
        progress: map_progress(value.progress),
        source_before: map_snapshot_tree(value.source_before),
        source_after: map_snapshot_tree(value.source_after),
        target_after: map_snapshot_tree(value.target_after),
    }
}

fn map_serial_port(value: winbranch_vbox::SerialPortState) -> SerialPortState {
    let host_pipe = value.host_mode == VBOX_SERIAL_HOST_PIPE;
    SerialPortState {
        machine: map_machine(value.machine),
        slot: value.slot,
        enabled: value.enabled,
        io_address: value.io_address,
        irq: value.irq,
        host_mode: value.host_mode,
        host_pipe,
        server: value.server,
        path: value.path,
    }
}

fn map_nat_redirect(value: winbranch_vbox::NatRedirectRule) -> NatRedirectRule {
    NatRedirectRule {
        name: value.name,
        protocol: value.protocol,
        host_ip: value.host_ip,
        host_port: value.host_port,
        guest_ip: value.guest_ip,
        guest_port: value.guest_port,
    }
}

fn map_base_finalize(value: winbranch_vbox::BaseFinalizeReport) -> BaseFinalizeReport {
    BaseFinalizeReport {
        machine: map_machine(value.machine),
        dvd_drives_unmounted: value.dvd_drives_unmounted,
        hdd_first_boot: value.hdd_first_boot,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_machine() -> winbranch_vbox::MachineSummary {
        winbranch_vbox::MachineSummary {
            id: "vm-id".to_owned(),
            name: "vm-name".to_owned(),
        }
    }

    fn vbox_error(operation: &str, hresult: u32, message: &str) -> winbranch_vbox::VboxError {
        winbranch_vbox::VboxError {
            operation: operation.to_owned(),
            hresult: hresult as i32,
            message: message.to_owned(),
        }
    }

    #[test]
    fn classifies_virtualbox_errors_at_the_adapter_boundary() {
        let cases = [
            (
                vbox_error("IMachine::LockMachine", 0x80BB0007, "object is busy"),
                HypervisorErrorKind::Busy,
            ),
            (
                vbox_error(
                    "IMachine::LaunchVMProcess",
                    0x80BB0002,
                    "VBOX_E_INVALID_VM_STATE: session closed",
                ),
                HypervisorErrorKind::SessionClosed,
            ),
            (
                vbox_error(
                    "IGuestSession::WaitFor",
                    0x80004005,
                    "VERR_UNRESOLVED_ERROR",
                ),
                HypervisorErrorKind::GuestTransportNotReady,
            ),
            (
                vbox_error("IProgress::WaitForCompletion", 0x8007000E, "out of memory"),
                HypervisorErrorKind::ResourceExhausted,
            ),
            (
                vbox_error("IVirtualBox::FindMachine", 0x80BB0001, "object not found"),
                HypervisorErrorKind::NotFound,
            ),
            (
                vbox_error("IGuest::Unsupported", 0x80004001, "VBOX_E_NOT_SUPPORTED"),
                HypervisorErrorKind::Unsupported,
            ),
            (
                vbox_error("IVirtualBox::Unknown", 0x80004005, "unexpected failure"),
                HypervisorErrorKind::Permanent,
            ),
        ];

        for (error, expected) in cases {
            assert_eq!(classify_vbox_error(error).kind, expected);
        }
    }

    #[test]
    fn maps_provider_numeric_states_to_semantic_contract_fields() {
        let serial = map_serial_port(winbranch_vbox::SerialPortState {
            machine: raw_machine(),
            slot: 0,
            enabled: true,
            io_address: 0x3f8,
            irq: 4,
            host_mode: VBOX_SERIAL_HOST_PIPE,
            server: true,
            path: r"\\.\pipe\winbranch".to_owned(),
        });
        assert!(serial.uses_host_pipe());

        let disk = map_storage_attachment(winbranch_vbox::StorageAttachment {
            controller: "SATA".to_owned(),
            port: 0,
            device: 0,
            device_type: VBOX_DEVICE_HARD_DISK,
            medium_chain: Vec::new(),
        });
        assert!(disk.is_hard_disk());

        let snapshot = map_snapshot_tree(winbranch_vbox::SnapshotTreeReport {
            machine: raw_machine(),
            machine_state: winbranch_vbox::MachineStateInfo {
                machine: raw_machine(),
                state_code: 1,
                powered_off: true,
                saved: false,
                aborted: false,
                running: false,
            },
            session_state_code: VBOX_SESSION_UNLOCKED,
            current_snapshot_id: None,
            current_state_modified: false,
            nodes: Vec::new(),
            working_attachments: Vec::new(),
        });
        assert!(snapshot.session_is_unlocked());
    }

    #[test]
    fn settings_paths_remove_windows_verbatim_prefix_only_at_adapter_boundary() {
        assert_eq!(
            normalize_virtualbox_path(Path::new(r"\\?\C:\backup\vm.vbox")),
            r"C:\backup\vm.vbox"
        );
        assert_eq!(
            normalize_virtualbox_path(Path::new(r"\\?\UNC\server\share\vm.vbox")),
            r"\\server\share\vm.vbox"
        );
        assert_eq!(
            normalize_virtualbox_path(Path::new(r"C:\backup\vm.vbox")),
            r"C:\backup\vm.vbox"
        );
    }

    #[test]
    fn machine_log_excerpt_is_bounded_and_selective() {
        let directory = tempfile::tempdir().unwrap();
        let logs = directory.path().join("Logs");
        fs::create_dir(&logs).unwrap();
        fs::write(
            logs.join("VBox.log"),
            "ordinary line\nVERR_NEM_VM_CREATE_FAILED\nanother line\nFatal error detail\n",
        )
        .unwrap();
        let excerpt = read_machine_log_excerpt(directory.path()).unwrap();
        assert!(excerpt.contains("VERR_NEM_VM_CREATE_FAILED"));
        assert!(excerpt.contains("Fatal error detail"));
        assert!(!excerpt.contains("ordinary line"));
    }
}
