//! VirtualBox adapter for the vendor-neutral WinBranch hypervisor contract.

use crate::{NativeVBoxBackend, VBoxBackend};
use anyhow::Result;
use serde::{Serialize, de::DeserializeOwned};
use std::path::Path;
use winbranch_hypervisor as h;

pub struct ProjectVBoxBackend {
    inner: NativeVBoxBackend,
}

impl ProjectVBoxBackend {
    pub fn connect() -> Result<Self> {
        Ok(Self {
            inner: NativeVBoxBackend::connect()?,
        })
    }
}

fn owned<T: Serialize, U: DeserializeOwned>(value: T) -> Result<U> {
    Ok(serde_json::from_value(serde_json::to_value(value)?)?)
}

impl h::HypervisorBackend for ProjectVBoxBackend {
    fn host_environment(&self) -> h::HostEnvironment {
        let environment = VBoxBackend::host_environment(&self.inner);
        h::HostEnvironment {
            architecture: environment.architecture,
            hypervisor_kind: "virtualbox".to_owned(),
            hypervisor_version: environment.virtualbox_version,
            hypervisor_api_version: environment.virtualbox_api_version,
        }
    }

    fn detect_iso(&self, path: &Path) -> Result<h::IsoDetection> {
        owned(VBoxBackend::detect_iso(&self.inner, path)?)
    }

    fn list_machines(&self) -> Result<Vec<h::MachineSummary>> {
        owned(VBoxBackend::list_machines(&self.inner)?)
    }

    fn create_base_machine(&self, spec: &h::BaseMachineSpec) -> Result<h::BaseMachineResources> {
        owned(VBoxBackend::create_base_machine(
            &self.inner,
            &crate::BaseMachineSpec {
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
            },
        )?)
    }

    fn configure_unattended(
        &self,
        spec: h::UnattendedInstallRequest<'_>,
    ) -> Result<h::IsoDetection> {
        owned(VBoxBackend::configure_unattended(
            &self.inner,
            crate::UnattendedInstallRequest {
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
            },
        )?)
    }

    fn start_machine(&self, machine_id: &str) -> Result<h::ProgressReport> {
        owned(VBoxBackend::start_machine(&self.inner, machine_id)?)
    }

    fn machine_state(&self, machine_id: &str) -> Result<h::MachineStateInfo> {
        owned(VBoxBackend::machine_state(&self.inner, machine_id)?)
    }

    fn capture_primary_screen_png(&self, machine_id: &str) -> Result<h::ScreenCapture> {
        let capture = VBoxBackend::capture_primary_screen_png(&self.inner, machine_id)?;
        Ok(h::ScreenCapture {
            width: capture.width,
            height: capture.height,
            png: capture.png,
        })
    }

    fn guest_additions_info(&self, machine_id: &str) -> Result<h::GuestAdditionsInfo> {
        owned(VBoxBackend::guest_additions_info(&self.inner, machine_id)?)
    }

    fn request_acpi_shutdown(&self, machine_id: &str) -> Result<h::AcpiPowerButtonReport> {
        owned(VBoxBackend::request_acpi_shutdown(&self.inner, machine_id)?)
    }

    fn request_guest_shutdown(&self, machine_id: &str) -> Result<h::GuestShutdownReport> {
        owned(VBoxBackend::request_guest_shutdown(
            &self.inner,
            machine_id,
        )?)
    }

    fn force_reset_machine(&self, machine_id: &str) -> Result<h::MachineResetReport> {
        owned(VBoxBackend::force_reset_machine(&self.inner, machine_id)?)
    }

    fn guest_process(&self, request: h::GuestProcessRequest<'_>) -> Result<h::GuestProcessReport> {
        owned(VBoxBackend::guest_process(
            &self.inner,
            crate::GuestProcessRequest {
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
            },
        )?)
    }

    fn guest_copy_to(&self, request: h::GuestFileCopyRequest<'_>) -> Result<h::ProgressReport> {
        owned(VBoxBackend::guest_copy_to(
            &self.inner,
            crate::GuestFileCopyRequest {
                machine_id: request.machine_id,
                user: request.user,
                password: request.password,
                domain: request.domain,
                session_name: request.session_name,
                source: request.source,
                destination: request.destination,
                timeout: request.timeout,
            },
        )?)
    }

    fn guest_copy_from(&self, request: h::GuestFileCopyRequest<'_>) -> Result<h::ProgressReport> {
        owned(VBoxBackend::guest_copy_from(
            &self.inner,
            crate::GuestFileCopyRequest {
                machine_id: request.machine_id,
                user: request.user,
                password: request.password,
                domain: request.domain,
                session_name: request.session_name,
                source: request.source,
                destination: request.destination,
                timeout: request.timeout,
            },
        )?)
    }

    fn take_offline_snapshot(&self, machine_id: &str, name: &str) -> Result<h::SnapshotResult> {
        owned(VBoxBackend::take_offline_snapshot(
            &self.inner,
            machine_id,
            name,
        )?)
    }

    fn branch_snapshot_tree(&self, machine_id: &str) -> Result<h::SnapshotTreeReport> {
        owned(VBoxBackend::branch_snapshot_tree(&self.inner, machine_id)?)
    }

    fn take_branch_snapshot(
        &self,
        spec: &h::TakeBranchSnapshotSpec,
    ) -> Result<h::BranchSnapshotResult> {
        owned(VBoxBackend::take_branch_snapshot(
            &self.inner,
            &crate::TakeBranchSnapshotSpec {
                machine_id: spec.machine_id.clone(),
                name: spec.name.clone(),
                description_marker: spec.description_marker.clone(),
            },
        )?)
    }

    fn restore_branch_snapshot(
        &self,
        spec: &h::RestoreBranchSnapshotSpec,
    ) -> Result<h::SnapshotRestoreResult> {
        owned(VBoxBackend::restore_branch_snapshot(
            &self.inner,
            &crate::RestoreBranchSnapshotSpec {
                machine_id: spec.machine_id.clone(),
                snapshot_id: spec.snapshot_id.clone(),
            },
        )?)
    }

    fn delete_branch_snapshot(
        &self,
        spec: &h::DeleteBranchSnapshotSpec,
    ) -> Result<h::SnapshotDeleteResult> {
        owned(VBoxBackend::delete_branch_snapshot(
            &self.inner,
            &crate::DeleteBranchSnapshotSpec {
                machine_id: spec.machine_id.clone(),
                snapshot_id: spec.snapshot_id.clone(),
                expected_current_leaf_description: spec.expected_current_leaf_description.clone(),
            },
        )?)
    }

    fn clone_branch_from_snapshot(
        &self,
        spec: &h::CloneBranchSnapshotSpec,
    ) -> Result<h::BranchCloneResult> {
        owned(VBoxBackend::clone_branch_from_snapshot(
            &self.inner,
            &crate::CloneBranchSnapshotSpec {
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
                    h::BranchCloneMode::Linked => crate::BranchCloneMode::Linked,
                    h::BranchCloneMode::Full => crate::BranchCloneMode::Full,
                },
                max_chain_depth: spec.max_chain_depth,
            },
        )?)
    }

    fn create_linked_clone(&self, spec: &h::LinkedCloneSpec) -> Result<h::LinkedCloneResult> {
        owned(VBoxBackend::create_linked_clone(
            &self.inner,
            &crate::LinkedCloneSpec {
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
            },
        )?)
    }

    fn serial_port_state(&self, machine_id: &str) -> Result<h::SerialPortState> {
        owned(VBoxBackend::serial_port_state(&self.inner, machine_id)?)
    }

    fn configure_serial_pipe(
        &self,
        machine_id: &str,
        enabled: bool,
        path: &str,
    ) -> Result<h::SerialPortState> {
        owned(VBoxBackend::configure_serial_pipe(
            &self.inner,
            machine_id,
            enabled,
            path,
        )?)
    }

    fn nat_redirects(&self, machine_id: &str) -> Result<Vec<h::NatRedirectRule>> {
        owned(VBoxBackend::nat_redirects(&self.inner, machine_id)?)
    }

    fn configure_nat_redirect(
        &self,
        machine_id: &str,
        rule: &h::NatRedirectRule,
        enabled: bool,
    ) -> Result<Vec<h::NatRedirectRule>> {
        owned(VBoxBackend::configure_nat_redirect(
            &self.inner,
            machine_id,
            &crate::NatRedirectRule {
                name: rule.name.clone(),
                protocol: rule.protocol.clone(),
                host_ip: rule.host_ip.clone(),
                host_port: rule.host_port,
                guest_ip: rule.guest_ip.clone(),
                guest_port: rule.guest_port,
            },
            enabled,
        )?)
    }

    fn finalize_base_machine(&self, machine_id: &str) -> Result<h::BaseFinalizeReport> {
        owned(VBoxBackend::finalize_base_machine(&self.inner, machine_id)?)
    }

    fn delete_owned_machine(&self, spec: &h::OwnedMachineDeleteSpec) -> Result<h::ProgressReport> {
        owned(VBoxBackend::delete_owned_machine(
            &self.inner,
            &crate::OwnedMachineDeleteSpec {
                machine_id: spec.machine_id.clone(),
                expected_name: spec.expected_name.clone(),
                allowed_groups: spec.allowed_groups.clone(),
                ownership_key: spec.ownership_key.clone(),
                expected_ownership_value: spec.expected_ownership_value.clone(),
            },
        )?)
    }

    fn force_power_off_owned_machine(
        &self,
        spec: &h::OwnedMachineDeleteSpec,
    ) -> Result<h::ProgressReport> {
        owned(VBoxBackend::force_power_off_owned_machine(
            &self.inner,
            &crate::OwnedMachineDeleteSpec {
                machine_id: spec.machine_id.clone(),
                expected_name: spec.expected_name.clone(),
                allowed_groups: spec.allowed_groups.clone(),
                ownership_key: spec.ownership_key.clone(),
                expected_ownership_value: spec.expected_ownership_value.clone(),
            },
        )?)
    }
}
