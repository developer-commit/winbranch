use crate::{
    AbiGateReport, AcpiPowerButtonReport, BackendKind, BaseFinalizeReport, BaseMachineResources,
    BaseMachineSpec, DetectedImage, GuestAdditionsInfo, GuestFileCopyRequest, GuestProcessReport,
    GuestProcessRequest, GuestShutdownReport, HostOnlyAttachmentReport, HostOnlyNetworkSpec,
    HostOnlyNetworkState, IsoDetection, LinkedCloneResult, LinkedCloneSpec, MachineResetReport,
    MachineStateInfo, MachineSummary, NatRedirectRule, NetworkAdapterState, OwnedMachineDeleteSpec,
    ProgressReport, RuntimeVersion, ScreenCapture, SerialPortState, SnapshotResult,
    UnattendedInstallRequest, VBoxBackend,
};
use anyhow::{Context, Result};
use std::path::Path;

/// Adapter for WinBranch's project-owned minimal VirtualBox 7.2 facade.
pub struct NativeVBoxBackend {
    inner: winbranch_vbox::VirtualBox,
}

impl NativeVBoxBackend {
    pub fn connect() -> Result<Self> {
        Ok(Self {
            inner: winbranch_vbox::VirtualBox::connect()
                .context("native VirtualBox 7.2 facade initialization failed")?,
        })
    }
}

impl VBoxBackend for NativeVBoxBackend {
    fn implementation(&self) -> BackendKind {
        BackendKind::Native
    }

    fn runtime_version(&self) -> RuntimeVersion {
        map_runtime(self.inner.runtime_version())
    }

    fn detect_iso(&self, path: &Path) -> Result<IsoDetection> {
        self.inner
            .inspect_iso(&path.to_string_lossy())
            .map(map_detection)
            .context("native ISO detection failed")
    }

    fn list_machines(&self) -> Result<Vec<MachineSummary>> {
        self.inner
            .list_machines()
            .map(|machines| machines.into_iter().map(map_machine).collect())
            .context("native machine enumeration failed")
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
            .context("native base VM creation failed")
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
            .context("native unattended configuration failed")
    }

    fn start_machine(&self, machine_id: &str) -> Result<ProgressReport> {
        self.inner
            .start_machine(machine_id)
            .map(map_progress)
            .context("native VM start failed")
    }

    fn machine_state(&self, machine_id: &str) -> Result<MachineStateInfo> {
        self.inner
            .machine_state(machine_id)
            .map(map_machine_state)
            .context("native VM state query failed")
    }

    fn capture_primary_screen_png(&self, machine_id: &str) -> Result<ScreenCapture> {
        self.inner
            .capture_primary_screen_png(machine_id)
            .map(|capture| ScreenCapture {
                width: capture.width,
                height: capture.height,
                png: capture.png,
            })
            .context("native primary screen capture failed")
    }

    fn guest_additions_info(&self, machine_id: &str) -> Result<GuestAdditionsInfo> {
        self.inner
            .guest_additions_info(machine_id)
            .map(map_guest_additions)
            .context("native Guest Additions query failed")
    }

    fn request_acpi_shutdown(&self, machine_id: &str) -> Result<AcpiPowerButtonReport> {
        self.inner
            .request_acpi_shutdown(machine_id)
            .map(|value| AcpiPowerButtonReport {
                machine: map_machine(value.machine),
                guest_entered_acpi_mode: value.guest_entered_acpi_mode,
                handled: value.handled,
            })
            .context("native ACPI shutdown request failed")
    }

    fn request_guest_shutdown(&self, machine_id: &str) -> Result<GuestShutdownReport> {
        self.inner
            .request_guest_shutdown(machine_id)
            .map(|value| GuestShutdownReport {
                machine: map_machine(value.machine),
                power_off_requested: value.power_off_requested,
            })
            .context("native Guest Additions shutdown request failed")
    }

    fn force_reset_machine(&self, machine_id: &str) -> Result<MachineResetReport> {
        self.inner
            .force_reset_machine(machine_id)
            .map(|value| MachineResetReport {
                machine: map_machine(value.machine),
                reset_requested: value.reset_requested,
            })
            .context("native explicit VM hard reset failed")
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
                arguments: request.arguments,
                environment_changes: request.environment_changes,
                timeout: request.timeout,
            })
            .map(map_guest_process)
            .context("native guest process execution failed")
    }

    fn guest_copy_to(&self, request: GuestFileCopyRequest<'_>) -> Result<ProgressReport> {
        self.inner
            .guest_copy_to(map_guest_copy_request(request))
            .map(map_progress)
            .context("native host-to-guest file copy failed")
    }

    fn guest_copy_from(&self, request: GuestFileCopyRequest<'_>) -> Result<ProgressReport> {
        self.inner
            .guest_copy_from(map_guest_copy_request(request))
            .map(map_progress)
            .context("native guest-to-host file copy failed")
    }

    fn take_offline_snapshot(&self, machine_id: &str, name: &str) -> Result<SnapshotResult> {
        self.inner
            .take_offline_snapshot(machine_id, name)
            .map(map_snapshot)
            .context("native cold snapshot failed")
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
            .context("native snapshot linked clone failed")
    }

    fn serial_port_state(&self, machine_id: &str) -> Result<SerialPortState> {
        self.inner
            .serial_port_state(machine_id)
            .map(map_serial_port)
            .context("native serial port query failed")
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
            .context("native serial pipe configuration failed")
    }

    fn nat_redirects(&self, machine_id: &str) -> Result<Vec<NatRedirectRule>> {
        self.inner
            .nat_redirects(machine_id)
            .map(|rules| rules.into_iter().map(map_nat_redirect).collect())
            .context("native NAT redirect query failed")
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
            .context("native NAT redirect configuration failed")
    }

    fn network_adapter_state(&self, machine_id: &str, slot: u32) -> Result<NetworkAdapterState> {
        self.inner
            .network_adapter_state(machine_id, slot)
            .map(map_network_adapter)
            .context("native network adapter query failed")
    }

    fn host_only_networks(&self) -> Result<Vec<HostOnlyNetworkState>> {
        self.inner
            .host_only_networks()
            .map(|networks| networks.into_iter().map(map_host_only_network).collect())
            .context("native host-only network enumeration failed")
    }

    fn remove_host_only_network(&self, interface_id: &str) -> Result<ProgressReport> {
        self.inner
            .remove_host_only_network(interface_id)
            .map(map_progress)
            .context("native host-only network removal failed")
    }

    fn ensure_host_only_network(
        &self,
        network: &HostOnlyNetworkSpec,
    ) -> Result<HostOnlyNetworkState> {
        self.inner
            .ensure_host_only_network(&winbranch_vbox::HostOnlyNetworkSpec {
                name: network.name.clone(),
                expected_interface_id: network.expected_interface_id.clone(),
                host_ip: network.host_ip.clone(),
                dhcp_server_ip: network.dhcp_server_ip.clone(),
                network_mask: network.network_mask.clone(),
                lower_ip: network.lower_ip.clone(),
                upper_ip: network.upper_ip.clone(),
            })
            .map(map_host_only_network)
            .context("native host-only network creation failed")
    }

    fn configure_host_only_adapter(
        &self,
        machine_id: &str,
        slot: u32,
        network: &HostOnlyNetworkSpec,
    ) -> Result<HostOnlyAttachmentReport> {
        self.inner
            .configure_host_only_adapter(
                machine_id,
                slot,
                &winbranch_vbox::HostOnlyNetworkSpec {
                    name: network.name.clone(),
                    expected_interface_id: network.expected_interface_id.clone(),
                    host_ip: network.host_ip.clone(),
                    dhcp_server_ip: network.dhcp_server_ip.clone(),
                    network_mask: network.network_mask.clone(),
                    lower_ip: network.lower_ip.clone(),
                    upper_ip: network.upper_ip.clone(),
                },
            )
            .map(map_host_only_attachment)
            .context("native host-only NIC2 configuration failed")
    }

    fn finalize_base_machine(&self, machine_id: &str) -> Result<BaseFinalizeReport> {
        self.inner
            .finalize_base_machine(machine_id)
            .map(map_base_finalize)
            .context("native base media/boot finalization failed")
    }

    fn cleanup_abi_gate_machine(&self, machine_id: &str) -> Result<ProgressReport> {
        self.inner
            .cleanup_abi_gate_machine(machine_id)
            .map(map_progress)
            .context("native ABI gate recovery cleanup failed")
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
            .context("native owned VM deletion failed")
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
            .context("native failed owned VM power-off failed")
    }

    fn run_abi_gate(self: Box<Self>, directory: &Path) -> Result<AbiGateReport> {
        let Self { inner } = *self;
        inner
            .run_abi_gate(directory)
            .map(map_abi_gate)
            .context("native VirtualBox 7.2 ABI gate failed")
    }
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

fn map_guest_additions(value: winbranch_vbox::GuestAdditionsInfo) -> GuestAdditionsInfo {
    GuestAdditionsInfo {
        machine: map_machine(value.machine),
        version: value.version,
        run_level: value.run_level,
        system_active: value.system_active,
        vbox_service_status: value.vbox_service_status,
        vbox_service_timestamp_ms: value.vbox_service_timestamp_ms,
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
    }
}

fn map_guest_copy_request(
    request: GuestFileCopyRequest<'_>,
) -> winbranch_vbox::GuestFileCopyRequest<'_> {
    winbranch_vbox::GuestFileCopyRequest {
        machine_id: request.machine_id,
        user: request.user,
        password: request.password,
        domain: request.domain,
        session_name: request.session_name,
        source: request.source,
        destination: request.destination,
        timeout: request.timeout,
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

fn map_serial_port(value: winbranch_vbox::SerialPortState) -> SerialPortState {
    SerialPortState {
        machine: map_machine(value.machine),
        slot: value.slot,
        enabled: value.enabled,
        io_address: value.io_address,
        irq: value.irq,
        host_mode: value.host_mode,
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

fn map_network_adapter(value: winbranch_vbox::NetworkAdapterState) -> NetworkAdapterState {
    NetworkAdapterState {
        machine: map_machine(value.machine),
        slot: value.slot,
        enabled: value.enabled,
        attachment_type: value.attachment_type,
        adapter_type: value.adapter_type,
        mac_address: value.mac_address,
        cable_connected: value.cable_connected,
        host_only_network: value.host_only_network,
    }
}

fn map_host_only_network(value: winbranch_vbox::HostOnlyNetworkState) -> HostOnlyNetworkState {
    HostOnlyNetworkState {
        id: value.id,
        name: value.name,
        network_name: value.network_name,
        interface_status: value.interface_status,
        dhcp_enabled: value.dhcp_enabled,
        network_mask: value.network_mask,
        host_ip: value.host_ip,
        dhcp_server_ip: value.dhcp_server_ip,
        lower_ip: value.lower_ip,
        upper_ip: value.upper_ip,
    }
}

fn map_host_only_attachment(
    value: winbranch_vbox::HostOnlyAttachmentReport,
) -> HostOnlyAttachmentReport {
    HostOnlyAttachmentReport {
        network: map_host_only_network(value.network),
        primary_before: map_network_adapter(value.primary_before),
        primary_after: map_network_adapter(value.primary_after),
        secondary: map_network_adapter(value.secondary),
        primary_unchanged: value.primary_unchanged,
    }
}

fn map_base_finalize(value: winbranch_vbox::BaseFinalizeReport) -> BaseFinalizeReport {
    BaseFinalizeReport {
        machine: map_machine(value.machine),
        dvd_drives_unmounted: value.dvd_drives_unmounted,
        hdd_first_boot: value.hdd_first_boot,
    }
}
