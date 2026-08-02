use serde::{Deserialize, Serialize};
use std::{fmt, path::PathBuf, str::FromStr};

fn schema_v2() -> u32 {
    2
}

fn default_snapshot() -> String {
    "frozen-base".to_owned()
}

fn default_group() -> String {
    "/WinBranch/Templates".to_owned()
}

fn default_firmware() -> Firmware {
    Firmware::Bios
}

fn default_vm_cpu() -> u32 {
    1
}

fn default_vm_memory_mb() -> u32 {
    2_048
}

fn default_vm_disk_gb() -> u64 {
    32
}

fn default_install_timeout() -> u64 {
    7_200
}

fn default_guest_timeout() -> u64 {
    900
}

fn default_max_running_branches() -> u32 {
    1
}

fn default_min_host_free_after_start_mb() -> u64 {
    4_096
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BaseSpec {
    #[serde(default = "schema_v2")]
    pub schema_version: u32,
    pub project: String,
    pub base_id: String,
    #[serde(default = "default_snapshot")]
    pub snapshot_name: String,
    pub iso: IsoSelector,
    pub vm: BaseVmSpec,
    pub windows: WindowsInstallSpec,
    #[serde(default)]
    pub guest_agent: GuestAgentSpec,
    #[serde(default)]
    pub timeouts: ProvisionTimeouts,
    #[serde(default)]
    pub resources: ResourcePolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IsoSelector {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BaseVmSpec {
    pub name: String,
    #[serde(default = "default_vm_cpu")]
    pub cpu: u32,
    #[serde(default = "default_vm_memory_mb")]
    pub memory_mb: u32,
    #[serde(default = "default_vm_disk_gb")]
    pub disk_gb: u64,
    #[serde(default = "default_firmware")]
    pub firmware: Firmware,
    #[serde(default = "default_group")]
    pub group: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Firmware {
    Bios,
    Efi,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WindowsInstallSpec {
    #[serde(default)]
    pub edition: Option<String>,
    #[serde(default)]
    pub image_index: Option<u32>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub keyboard_layout: Option<String>,
    #[serde(default)]
    pub time_zone: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    pub username: String,
    pub credential_id: String,
    #[serde(default)]
    pub product_key: Option<String>,
    #[serde(default = "default_true")]
    pub install_guest_additions: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GuestAgentSpec {
    #[serde(default)]
    pub host_binary: Option<PathBuf>,
    #[serde(default = "default_agent_service")]
    pub service_name: String,
}

fn default_agent_service() -> String {
    "WinBranchAgent".to_owned()
}

impl Default for GuestAgentSpec {
    fn default() -> Self {
        Self {
            host_binary: None,
            service_name: default_agent_service(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProvisionTimeouts {
    #[serde(default = "default_install_timeout")]
    pub install_seconds: u64,
    #[serde(default = "default_guest_timeout")]
    pub guest_control_seconds: u64,
}

impl Default for ProvisionTimeouts {
    fn default() -> Self {
        Self {
            install_seconds: default_install_timeout(),
            guest_control_seconds: default_guest_timeout(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResourcePolicy {
    #[serde(default = "default_max_running_branches")]
    pub max_running_branches: u32,
    #[serde(default = "default_min_host_free_after_start_mb")]
    pub min_host_free_after_start_mb: u64,
}

impl Default for ResourcePolicy {
    fn default() -> Self {
        Self {
            max_running_branches: default_max_running_branches(),
            min_host_free_after_start_mb: default_min_host_free_after_start_mb(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BaseState {
    Planned,
    IsoVerified,
    CreatingVm,
    Installing,
    NeedsUserAction,
    GuestControlReady,
    AgentReady,
    Preparing,
    ShuttingDown,
    Snapshotting,
    Sealed,
    BaseDirty,
    EnvironmentBlocked,
    Failed,
    Drifted,
}

impl fmt::Display for BaseState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", format!("{self:?}").to_ascii_uppercase())
    }
}

impl FromStr for BaseState {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let compact = value.replace('_', "").to_ascii_uppercase();
        match compact.as_str() {
            "PLANNED" => Ok(Self::Planned),
            "ISOVERIFIED" => Ok(Self::IsoVerified),
            "CREATINGVM" => Ok(Self::CreatingVm),
            "INSTALLING" => Ok(Self::Installing),
            "NEEDSUSERACTION" => Ok(Self::NeedsUserAction),
            "GUESTCONTROLREADY" => Ok(Self::GuestControlReady),
            "AGENTREADY" => Ok(Self::AgentReady),
            "PREPARING" => Ok(Self::Preparing),
            "SHUTTINGDOWN" => Ok(Self::ShuttingDown),
            "SNAPSHOTTING" => Ok(Self::Snapshotting),
            "SEALED" => Ok(Self::Sealed),
            "BASEDIRTY" => Ok(Self::BaseDirty),
            "ENVIRONMENTBLOCKED" => Ok(Self::EnvironmentBlocked),
            "FAILED" => Ok(Self::Failed),
            "DRIFTED" => Ok(Self::Drifted),
            _ => Err(format!("unknown base state {value:?}")),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NativeBranchState {
    Planned,
    Cloning,
    Configuring,
    Booting,
    GuestControlReady,
    AgentReady,
    ApplyingUpdate,
    Rebooting,
    Verifying,
    NeedsUserAction,
    /// Read compatibility for schema v2 records. New runs use `ApplyingUpdate`.
    ApplyingUpdates,
    /// Read compatibility for schema v2 records. New runs use `Rebooting`.
    RebootRequired,
    ApplyingDrivers,
    ConfiguringDebug,
    Collecting,
    Ready,
    Failed,
    Drifted,
    EnvironmentBlocked,
}

impl fmt::Display for NativeBranchState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", format!("{self:?}").to_ascii_uppercase())
    }
}

impl FromStr for NativeBranchState {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let compact = value.replace('_', "").to_ascii_uppercase();
        match compact.as_str() {
            "PLANNED" => Ok(Self::Planned),
            "CLONING" => Ok(Self::Cloning),
            "CONFIGURING" => Ok(Self::Configuring),
            "BOOTING" => Ok(Self::Booting),
            "GUESTCONTROLREADY" => Ok(Self::GuestControlReady),
            "AGENTREADY" => Ok(Self::AgentReady),
            "APPLYINGUPDATE" => Ok(Self::ApplyingUpdate),
            "REBOOTING" => Ok(Self::Rebooting),
            "VERIFYING" => Ok(Self::Verifying),
            "NEEDSUSERACTION" => Ok(Self::NeedsUserAction),
            "APPLYINGUPDATES" => Ok(Self::ApplyingUpdates),
            "REBOOTREQUIRED" => Ok(Self::RebootRequired),
            "APPLYINGDRIVERS" => Ok(Self::ApplyingDrivers),
            "CONFIGURINGDEBUG" => Ok(Self::ConfiguringDebug),
            "COLLECTING" => Ok(Self::Collecting),
            "READY" => Ok(Self::Ready),
            "FAILED" => Ok(Self::Failed),
            "DRIFTED" => Ok(Self::Drifted),
            "ENVIRONMENTBLOCKED" => Ok(Self::EnvironmentBlocked),
            _ => Err(format!("unknown native branch state {value:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_spec_never_contains_a_password_field() {
        let yaml = r#"
project: lab
base_id: base
iso: { path: windows.iso }
vm: { name: base, cpu: 2, memory_mb: 4096, disk_gb: 64 }
windows: { username: vmadmin, credential_id: lab-admin }
"#;
        let spec: BaseSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.snapshot_name, "frozen-base");
        assert_eq!(spec.windows.credential_id, "lab-admin");
        assert_eq!(spec.resources.max_running_branches, 1);
        assert_eq!(spec.resources.min_host_free_after_start_mb, 4_096);
    }

    #[test]
    fn base_vm_uses_minimum_windows_x64_resources_when_omitted() {
        let yaml = r#"
project: lab
base_id: base
iso: { path: windows.iso }
vm: { name: "[SEALED] base" }
windows: { username: vmadmin, credential_id: lab-admin }
"#;
        let spec: BaseSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.vm.cpu, 1);
        assert_eq!(spec.vm.memory_mb, 2_048);
        assert_eq!(spec.vm.disk_gb, 32);
    }
}
