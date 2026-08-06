// Portions derived from virtualbox_rs 0.4.2
// <https://github.com/khodorovskyi/virtualbox_rs>, BSD-3-Clause.
// Copyright (c) 2024, Mykola Khodorovskyi.
// See ../LICENSE-BSD-3-CLAUSE and ../THIRD_PARTY_NOTICES.md.

use std::{
    collections::HashSet,
    ffi::{CStr, CString, c_char},
    fmt, fs,
    marker::PhantomData,
    path::Path,
    ptr::{self, NonNull},
    rc::Rc,
    slice,
    sync::{Mutex, MutexGuard, OnceLock},
    thread::{self, ThreadId},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use vbox_raw::sys_lib as raw;

const VT_BSTR: raw::VARTYPE = 8;
const VT_I4: raw::VARTYPE = 3;
const VT_UI1: raw::VARTYPE = 17;
const VT_UI4: raw::VARTYPE = 19;
const PLATFORM_X86: raw::PlatformArchitecture = 1;
const LOCK_SHARED: raw::LockType = 1;
const LOCK_WRITE: raw::LockType = 2;
const ACCESS_READ_WRITE: raw::AccessMode = 2;
const DEVICE_HARD_DISK: raw::DeviceType = 3;
const DEVICE_DVD: raw::DeviceType = 2;
const DEVICE_NULL: raw::DeviceType = 0;
const CLEANUP_FULL: raw::CleanupMode = 4;
const MEDIUM_VARIANT_STANDARD: i32 = 0;
const MEDIUM_TYPE_NORMAL: raw::MediumType = 0;
const STORAGE_BUS_SATA: raw::StorageBus = 2;
const FIRMWARE_BIOS: raw::FirmwareType = 1;
const NETWORK_NAT: raw::NetworkAttachmentType = 1;
const NAT_PROTOCOL_TCP: raw::NATProtocol = 1;
const CLONE_MODE_MACHINE_STATE: raw::CloneMode = 1;
const CLONE_OPTION_LINK: i32 = 1;
const PORT_MODE_HOST_PIPE: raw::PortMode = 1;
const UART_TYPE_16550A: raw::UartType = 1;
const MACHINE_POWERED_OFF: raw::MachineState = 1;
const MACHINE_SAVED: raw::MachineState = 2;
const MACHINE_ABORTED: raw::MachineState = 4;
const MACHINE_RUNNING: raw::MachineState = 6;
const GUEST_SESSION_WAIT_START: u32 = 1;
const GUEST_SESSION_WAIT_RESULT_START: i32 = 1;
const GUEST_SESSION_STATUS_STARTED: i32 = 100;
const PROCESS_CREATE_HIDDEN: i32 = 4;
const PROCESS_CREATE_WAIT_STDOUT: i32 = 16;
const PROCESS_CREATE_WAIT_STDERR: i32 = 32;
const PROCESS_WAIT_TERMINATE: u32 = 2;
const PROCESS_WAIT_START: u32 = 1;
const PROCESS_WAIT_STDOUT: u32 = 8;
const PROCESS_WAIT_STDERR: u32 = 16;
const PROCESS_WAIT_RESULT_TERMINATE: i32 = 2;
const PROCESS_WAIT_RESULT_START: i32 = 1;
const PROCESS_WAIT_RESULT_ERROR: i32 = 4;
const PROCESS_WAIT_RESULT_TIMEOUT: i32 = 5;
const PROCESS_WAIT_RESULT_STDOUT: i32 = 7;
const PROCESS_WAIT_RESULT_STDERR: i32 = 8;
const PROCESS_WAIT_RESULT_FLAG_NOT_SUPPORTED: i32 = 9;
const PROCESS_STATUS_TERMINATED_NORMALLY: i32 = 500;
const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;

static CLIENT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VboxError {
    pub operation: String,
    pub hresult: i32,
    pub message: String,
}

impl VboxError {
    fn new(operation: impl Into<String>, hresult: i32, message: impl Into<String>) -> Self {
        Self {
            operation: operation.into(),
            hresult,
            message: message.into(),
        }
    }

    fn missing(operation: &str) -> Self {
        Self::new(operation, -1, "VirtualBox COM function pointer is null")
    }
}

impl fmt::Display for VboxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} failed (HRESULT 0x{:08X}): {}",
            self.operation, self.hresult as u32, self.message
        )
    }
}

impl std::error::Error for VboxError {}

pub type Result<T> = std::result::Result<T, VboxError>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeVersion {
    pub raw: u32,
    pub api_raw: u32,
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub api_major: u32,
    pub api_minor: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedImage {
    pub index: u32,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IsoDetection {
    pub os_type_id: String,
    pub version: String,
    pub flavor: String,
    pub languages: String,
    pub hints: String,
    pub unattended_supported: bool,
    pub images: Vec<DetectedImage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachineSummary {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgressReport {
    pub completed: bool,
    pub canceled: bool,
    pub result_code: i32,
    pub error_info: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AbiGateReport {
    pub runtime: RuntimeVersion,
    pub machines_before: Vec<MachineSummary>,
    pub test_machine: MachineSummary,
    pub saved_cpu: u32,
    pub saved_memory_mb: u32,
    pub storage_create: ProgressReport,
    pub storage_delete: ProgressReport,
    pub machine_delete: ProgressReport,
    pub machines_after: Vec<MachineSummary>,
    pub client_shutdown: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaseMachineSpec {
    pub name: String,
    pub settings_file: String,
    pub group: String,
    pub os_type_id: String,
    pub cpu_count: u32,
    pub memory_mb: u32,
    pub disk_path: String,
    pub disk_size_bytes: i64,
    pub ownership_key: String,
    pub ownership_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnedMachineDeleteSpec {
    pub machine_id: String,
    pub expected_name: String,
    pub allowed_groups: Vec<String>,
    pub ownership_key: String,
    pub expected_ownership_value: String,
}

/// Unattended credentials are borrowed and this type deliberately implements
/// neither Debug nor Serialize so secrets cannot be logged accidentally.
pub struct UnattendedInstall<'a> {
    pub machine_id: &'a str,
    pub iso_path: &'a str,
    pub additions_iso_path: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    pub full_user_name: &'a str,
    pub hostname: &'a str,
    pub locale: &'a str,
    pub language: &'a str,
    pub country: &'a str,
    pub keyboard_layout: &'a str,
    pub time_zone: &'a str,
    pub post_install_command: &'a str,
    pub image_index: u32,
    pub expected_os_type_id: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaseMachineResources {
    pub machine: MachineSummary,
    pub settings_file: String,
    pub medium_id: String,
    pub medium_path: String,
    pub mac_address: String,
    pub disk_create: ProgressReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkedCloneSpec {
    pub source_machine_id: String,
    pub snapshot_id: String,
    pub expected_root_medium_id: String,
    pub expected_ownership_key: String,
    pub expected_ownership_value: String,
    pub target_name: String,
    pub target_settings_file: String,
    pub target_group: String,
    pub target_ownership_key: String,
    pub target_ownership_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkedCloneResult {
    pub machine: MachineSummary,
    pub source_machine_id: String,
    pub snapshot_id: String,
    pub source_mac_address: String,
    pub clone_mac_address: String,
    /// Ordered from the clone's writable differencing medium to its root.
    pub medium_chain_ids: Vec<String>,
    pub differencing_medium_id: String,
    pub parent_medium_id: String,
    pub root_medium_id: String,
    pub progress: ProgressReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SerialPortState {
    pub machine: MachineSummary,
    pub slot: u32,
    pub enabled: bool,
    pub io_address: u32,
    pub irq: u32,
    pub host_mode: i32,
    pub server: bool,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NatRedirectRule {
    pub name: String,
    pub protocol: String,
    pub host_ip: String,
    pub host_port: u16,
    pub guest_ip: String,
    pub guest_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachineStateInfo {
    pub machine: MachineSummary,
    pub state_code: i32,
    pub powered_off: bool,
    pub saved: bool,
    pub aborted: bool,
    pub running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestAdditionsInfo {
    pub machine: MachineSummary,
    pub version: String,
    pub run_level: i32,
    pub system_active: bool,
    pub vbox_service_status: i32,
    pub vbox_service_timestamp_ms: i64,
    pub guest_control_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcpiPowerButtonReport {
    pub machine: MachineSummary,
    pub guest_entered_acpi_mode: bool,
    pub handled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestShutdownReport {
    pub machine: MachineSummary,
    pub power_off_requested: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachineResetReport {
    pub machine: MachineSummary,
    pub reset_requested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenCapture {
    pub width: u32,
    pub height: u32,
    pub png: Vec<u8>,
}

/// Guest credentials are borrowed and cannot be formatted or serialized.
pub struct GuestProcessRequest<'a> {
    pub machine_id: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    pub domain: &'a str,
    pub session_name: &'a str,
    pub executable: &'a str,
    pub working_directory: &'a str,
    /// Arguments excluding `argv[0]`; the executable is inserted as `argv[0]`.
    pub arguments: &'a [&'a str],
    pub environment_changes: &'a [&'a str],
    pub cancel_requested: Option<&'a dyn Fn() -> bool>,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestProcessReport {
    pub pid: u32,
    pub status_code: i32,
    pub terminated_normally: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

/// File-copy credentials are borrowed and cannot be formatted or serialized.
pub struct GuestFileCopyRequest<'a> {
    pub machine_id: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    pub domain: &'a str,
    pub session_name: &'a str,
    pub source: &'a str,
    pub destination: &'a str,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotResult {
    pub machine: MachineSummary,
    pub snapshot_name: String,
    pub snapshot_id: String,
    pub snapshot_count: u32,
    pub progress: ProgressReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageMedium {
    pub id: String,
    pub location: String,
    pub format: String,
    pub medium_type: i32,
    pub device_type: i32,
    pub logical_size: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageAttachment {
    pub controller: String,
    pub port: i32,
    pub device: i32,
    pub device_type: i32,
    pub medium_chain: Vec<StorageMedium>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchSnapshotNode {
    pub snapshot_id: String,
    pub name: String,
    pub description: String,
    pub timestamp_ms: i64,
    pub online: bool,
    pub parent_snapshot_id: Option<String>,
    pub child_snapshot_ids: Vec<String>,
    pub attachments: Vec<StorageAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotTreeReport {
    pub machine: MachineSummary,
    pub machine_state: MachineStateInfo,
    pub session_state_code: i32,
    pub current_snapshot_id: Option<String>,
    pub current_state_modified: bool,
    pub nodes: Vec<BranchSnapshotNode>,
    pub working_attachments: Vec<StorageAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TakeBranchSnapshotSpec {
    pub machine_id: String,
    pub name: String,
    pub description_marker: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchSnapshotResult {
    pub snapshot_id: String,
    pub progress: ProgressReport,
    pub before: SnapshotTreeReport,
    pub after: SnapshotTreeReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestoreBranchSnapshotSpec {
    pub machine_id: String,
    pub snapshot_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotRestoreResult {
    pub snapshot_id: String,
    pub progress: ProgressReport,
    pub before: SnapshotTreeReport,
    pub after: SnapshotTreeReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeleteBranchSnapshotSpec {
    pub machine_id: String,
    pub snapshot_id: String,
    pub expected_current_leaf_description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotDeleteResult {
    pub snapshot_id: String,
    pub progress: ProgressReport,
    pub before: SnapshotTreeReport,
    pub after: SnapshotTreeReport,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BranchCloneMode {
    Linked,
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloneBranchSnapshotSpec {
    pub source_machine_id: String,
    pub snapshot_id: String,
    pub expected_source_ownership_key: String,
    pub expected_source_ownership_value: String,
    pub target_name: String,
    pub target_settings_file: String,
    pub target_group: String,
    pub target_ownership_key: String,
    pub target_ownership_value: String,
    pub mode: BranchCloneMode,
    pub max_chain_depth: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchCloneResult {
    pub machine: MachineSummary,
    pub source_machine_id: String,
    pub source_snapshot_id: String,
    pub mode: BranchCloneMode,
    pub source_mac_address: String,
    pub target_mac_address: String,
    pub source_attachments: Vec<StorageAttachment>,
    pub target_attachments: Vec<StorageAttachment>,
    pub progress: ProgressReport,
    pub source_before: SnapshotTreeReport,
    pub source_after: SnapshotTreeReport,
    pub target_after: SnapshotTreeReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaseFinalizeReport {
    pub machine: MachineSummary,
    pub dvd_drives_unmounted: u32,
    pub hdd_first_boot: bool,
}

/// A single-threaded VirtualBox client. `Rc` markers in the internal COM
/// pointers intentionally make this type `!Send` and `!Sync`; initialization,
/// all calls, interface releases, client uninitialization, and glue teardown
/// therefore happen on the creating thread.
pub struct VirtualBox {
    api: NonNull<raw::VBOXCAPI>,
    owner: ThreadId,
    object: Option<ComPtr<raw::IVirtualBox>>,
    client: Option<ComPtr<raw::IVirtualBoxClient>>,
    runtime: Option<ClientRuntime>,
    process_lock: Option<MutexGuard<'static, ()>>,
    version: RuntimeVersion,
    _thread_affinity: PhantomData<Rc<()>>,
}

impl VirtualBox {
    pub fn connect() -> Result<Self> {
        let process_lock = CLIENT_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .map_err(|_| VboxError::new("VirtualBox::connect", -1, "client lock is poisoned"))?;
        let owner = thread::current().id();

        unsafe {
            if raw::VBoxCGlueInit() != 0 {
                return Err(VboxError::new("VBoxCGlueInit", -1, glue_error_message()));
            }
        }

        let api =
            unsafe { NonNull::new(raw::g_pVBoxFuncs as *mut raw::VBOXCAPI) }.ok_or_else(|| {
                unsafe { raw::VBoxCGlueTerm() };
                VboxError::new("VBoxCGlueInit", -1, "g_pVBoxFuncs is null")
            })?;
        let mut runtime = ClientRuntime {
            api,
            owner,
            client_initialized: false,
            glue_initialized: true,
            _thread_affinity: PhantomData,
        };

        let get_version = unsafe { api.as_ref() }
            .pfnGetVersion
            .ok_or_else(|| VboxError::missing("pfnGetVersion"))?;
        let get_api_version = unsafe { api.as_ref() }
            .pfnGetAPIVersion
            .ok_or_else(|| VboxError::missing("pfnGetAPIVersion"))?;
        let version_raw = unsafe { get_version() };
        let api_raw = unsafe { get_api_version() };
        let version = RuntimeVersion {
            raw: version_raw,
            api_raw,
            major: version_raw / 1_000_000,
            minor: (version_raw / 1_000) % 1_000,
            patch: version_raw % 1_000,
            api_major: api_raw / 1_000,
            api_minor: api_raw % 1_000,
        };
        if version.major != 7
            || version.minor != 2
            || version.api_major != 7
            || version.api_minor != 2
        {
            return Err(VboxError::new(
                "VirtualBox runtime ABI gate",
                -1,
                format!(
                    "v7_2 bindings require runtime/API 7.2; runtime is {}.{}.{}, API is {}.{}",
                    version.major,
                    version.minor,
                    version.patch,
                    version.api_major,
                    version.api_minor
                ),
            ));
        }

        validate_allocators(api)?;
        let initialize = unsafe { api.as_ref() }
            .pfnClientInitialize
            .ok_or_else(|| VboxError::missing("pfnClientInitialize"))?;
        let mut client_ptr = ptr::null_mut();
        let initialize_hr = unsafe { initialize(ptr::null(), &mut client_ptr) };
        check_hr("pfnClientInitialize", initialize_hr)?;
        runtime.client_initialized = true;
        let client = unsafe {
            ComPtr::<raw::IVirtualBoxClient>::from_owned(client_ptr, "pfnClientInitialize")?
        };
        let object = client.out_com("IVirtualBoxClient::get_VirtualBox", |methods, out| {
            let get = methods
                .get_VirtualBox
                .ok_or_else(|| VboxError::missing("IVirtualBoxClient::get_VirtualBox"))?;
            Ok(unsafe { get(client.as_ptr(), out) })
        })?;

        Ok(Self {
            api,
            owner,
            object: Some(object),
            client: Some(client),
            runtime: Some(runtime),
            process_lock: Some(process_lock),
            version,
            _thread_affinity: PhantomData,
        })
    }

    pub fn runtime_version(&self) -> &RuntimeVersion {
        &self.version
    }

    pub fn inspect_iso(&self, iso_path: &str) -> Result<IsoDetection> {
        self.ensure_owner("VirtualBox::inspect_iso")?;
        let object = self.object()?;
        let unattended: ComPtr<raw::IUnattended> =
            object.out_com("IVirtualBox::CreateUnattendedInstaller", |methods, out| {
                let create = methods
                    .CreateUnattendedInstaller
                    .ok_or_else(|| VboxError::missing("IVirtualBox::CreateUnattendedInstaller"))?;
                Ok(unsafe { create(object.as_ptr(), out) })
            })?;
        unattended.set_bstr(self.api, "IUnattended::put_IsoPath", iso_path, |methods| {
            methods.put_IsoPath
        })?;
        unattended.call("IUnattended::DetectIsoOS", |methods| {
            let detect = methods
                .DetectIsoOS
                .ok_or_else(|| VboxError::missing("IUnattended::DetectIsoOS"))?;
            Ok(unsafe { detect(unattended.as_ptr()) })
        })?;

        let names = unattended.get_bstr_array(
            self.api,
            "IUnattended::get_DetectedImageNames",
            |methods| methods.get_DetectedImageNames,
        )?;
        let indices = unattended.get_u32_array(
            self.api,
            "IUnattended::get_DetectedImageIndices",
            |methods| methods.get_DetectedImageIndices,
        )?;
        let images = indices
            .into_iter()
            .enumerate()
            .map(|(position, index)| DetectedImage {
                index,
                name: names
                    .get(position)
                    .cloned()
                    .unwrap_or_else(|| format!("image-{index}")),
            })
            .collect();

        Ok(IsoDetection {
            os_type_id: unattended.get_bstr(
                self.api,
                "IUnattended::get_DetectedOSTypeId",
                |methods| methods.get_DetectedOSTypeId,
            )?,
            version: unattended.get_bstr(
                self.api,
                "IUnattended::get_DetectedOSVersion",
                |methods| methods.get_DetectedOSVersion,
            )?,
            flavor: unattended.get_bstr(
                self.api,
                "IUnattended::get_DetectedOSFlavor",
                |methods| methods.get_DetectedOSFlavor,
            )?,
            languages: unattended.get_bstr(
                self.api,
                "IUnattended::get_DetectedOSLanguages",
                |methods| methods.get_DetectedOSLanguages,
            )?,
            hints: unattended.get_bstr(
                self.api,
                "IUnattended::get_DetectedOSHints",
                |methods| methods.get_DetectedOSHints,
            )?,
            unattended_supported: unattended
                .get_bool("IUnattended::get_IsUnattendedInstallSupported", |methods| {
                    methods.get_IsUnattendedInstallSupported
                })?,
            images,
        })
    }

    pub fn list_machines(&self) -> Result<Vec<MachineSummary>> {
        self.ensure_owner("VirtualBox::list_machines")?;
        let object = self.object()?;
        object.get_interface_array(
            self.api,
            "IVirtualBox::get_Machines",
            |methods, out| {
                let get = methods
                    .get_Machines
                    .ok_or_else(|| VboxError::missing("IVirtualBox::get_Machines"))?;
                Ok(unsafe { get(object.as_ptr(), out) })
            },
            |array, machine: *mut raw::IMachine| {
                let methods = unsafe { borrowed_methods(array, machine, "IMachine")? };
                let name = output_bstr(self.api, "IMachine::get_Name", |out| {
                    let get = methods
                        .get_Name
                        .ok_or_else(|| VboxError::missing("IMachine::get_Name"))?;
                    Ok(unsafe { get(machine, out) })
                })?;
                let id = output_bstr(self.api, "IMachine::get_Id", |out| {
                    let get = methods
                        .get_Id
                        .ok_or_else(|| VboxError::missing("IMachine::get_Id"))?;
                    Ok(unsafe { get(machine, out) })
                })?;
                Ok(MachineSummary { id, name })
            },
        )
    }

    pub fn create_base_machine(&self, spec: &BaseMachineSpec) -> Result<BaseMachineResources> {
        self.ensure_owner("VirtualBox::create_base_machine")?;
        if self
            .list_machines()?
            .iter()
            .any(|machine| machine.name == spec.name)
        {
            return Err(VboxError::new(
                "VirtualBox::create_base_machine",
                -1,
                format!(
                    "machine {:?} already exists; implicit recreation is forbidden",
                    spec.name
                ),
            ));
        }
        if spec.cpu_count == 0 || spec.memory_mb < 2048 || spec.disk_size_bytes <= 0 {
            return Err(VboxError::new(
                "VirtualBox::create_base_machine",
                -1,
                "invalid CPU, memory, or disk size",
            ));
        }

        let machine = self.create_machine(
            Path::new(&spec.settings_file),
            &spec.name,
            &spec.group,
            &spec.os_type_id,
        )?;
        self.register_machine(&machine)?;
        let machine_summary = machine.summary(self.api)?;

        let medium = self.create_medium(Path::new(&spec.disk_path))?;
        let disk_create = medium.create_base_storage(self.api, spec.disk_size_bytes)?;
        let medium_id = medium.id(self.api)?;
        let medium_path = medium.location(self.api)?;

        let session = self.new_session()?;
        let mut locked = LockedMachine::lock(machine.clone(), session)?;
        let mac_address = locked.configure_base_hardware(
            self.api,
            spec.cpu_count,
            spec.memory_mb,
            &medium.com,
            &spec.ownership_key,
            &spec.ownership_value,
        )?;
        locked.save_settings()?;
        locked.unlock()?;
        drop(locked);
        drop(medium);
        drop(machine);

        Ok(BaseMachineResources {
            machine: machine_summary,
            settings_file: spec.settings_file.clone(),
            medium_id,
            medium_path,
            mac_address,
            disk_create,
        })
    }

    pub fn configure_unattended(&self, spec: UnattendedInstall<'_>) -> Result<IsoDetection> {
        self.ensure_owner("VirtualBox::configure_unattended")?;
        let machine = self.find_machine(spec.machine_id)?;
        let object = self.object()?;
        let unattended: ComPtr<raw::IUnattended> =
            object.out_com("IVirtualBox::CreateUnattendedInstaller", |methods, out| {
                let create = methods
                    .CreateUnattendedInstaller
                    .ok_or_else(|| VboxError::missing("IVirtualBox::CreateUnattendedInstaller"))?;
                Ok(unsafe { create(object.as_ptr(), out) })
            })?;
        unattended.call("IUnattended::put_Machine", |methods| {
            let put = methods
                .put_Machine
                .ok_or_else(|| VboxError::missing("IUnattended::put_Machine"))?;
            Ok(unsafe { put(unattended.as_ptr(), machine.as_ptr()) })
        })?;
        macro_rules! set_string {
            ($operation:literal, $value:expr, $field:ident) => {
                unattended.set_bstr(self.api, $operation, $value, |methods| methods.$field)?
            };
        }
        set_string!("IUnattended::put_IsoPath", spec.iso_path, put_IsoPath);
        set_string!("IUnattended::put_User", spec.user, put_User);
        set_string!(
            "IUnattended::put_UserPassword",
            spec.password,
            put_UserPassword
        );
        set_string!(
            "IUnattended::put_AdminPassword",
            spec.password,
            put_AdminPassword
        );
        set_string!(
            "IUnattended::put_FullUserName",
            spec.full_user_name,
            put_FullUserName
        );
        set_string!(
            "IUnattended::put_AdditionsIsoPath",
            spec.additions_iso_path,
            put_AdditionsIsoPath
        );
        set_string!("IUnattended::put_Hostname", spec.hostname, put_Hostname);
        set_string!("IUnattended::put_Locale", spec.locale, put_Locale);
        set_string!("IUnattended::put_Language", spec.language, put_Language);
        set_string!("IUnattended::put_Country", spec.country, put_Country);
        // VirtualBox 7.2 documents put_KeyboardLayout as E_NOTIMPL. The
        // requested layout is applied later by the guest agent instead of
        // weakening HRESULT handling for this optional setter.
        let _requested_keyboard_layout = spec.keyboard_layout;
        set_string!("IUnattended::put_TimeZone", spec.time_zone, put_TimeZone);
        set_string!(
            "IUnattended::put_PostInstallCommand",
            spec.post_install_command,
            put_PostInstallCommand
        );
        unattended.set_bool("IUnattended::put_InstallGuestAdditions", true, |methods| {
            methods.put_InstallGuestAdditions
        })?;
        unattended.set_bool(
            "IUnattended::put_AvoidUpdatesOverNetwork",
            true,
            |methods| methods.put_AvoidUpdatesOverNetwork,
        )?;
        unattended.set_u32("IUnattended::put_ImageIndex", spec.image_index, |methods| {
            methods.put_ImageIndex
        })?;
        unattended.call("IUnattended::DetectIsoOS", |methods| {
            let detect = methods
                .DetectIsoOS
                .ok_or_else(|| VboxError::missing("IUnattended::DetectIsoOS"))?;
            Ok(unsafe { detect(unattended.as_ptr()) })
        })?;
        let detected = unattended.detection(self.api)?;
        if detected.os_type_id != spec.expected_os_type_id
            || !detected
                .images
                .iter()
                .any(|image| image.index == spec.image_index)
        {
            return Err(VboxError::new(
                "IUnattended metadata verification",
                -1,
                format!(
                    "expected OS {:?} image {}, got {:?}",
                    spec.expected_os_type_id, spec.image_index, detected
                ),
            ));
        }
        macro_rules! call_unattended {
            ($operation:literal, $field:ident) => {
                unattended.call($operation, |methods| {
                    let function = methods
                        .$field
                        .ok_or_else(|| VboxError::missing($operation))?;
                    Ok(unsafe { function(unattended.as_ptr()) })
                })?
            };
        }
        call_unattended!("IUnattended::Prepare", Prepare);
        call_unattended!("IUnattended::ConstructMedia", ConstructMedia);
        call_unattended!("IUnattended::ReconfigureVM", ReconfigureVM);
        call_unattended!("IUnattended::Done", Done);
        drop(unattended);
        drop(machine);
        Ok(detected)
    }

    pub fn start_machine(&self, machine_id: &str) -> Result<ProgressReport> {
        self.ensure_owner("VirtualBox::start_machine")?;
        let machine = self.find_machine(machine_id)?;
        let state = machine.state()?;
        if state != MACHINE_POWERED_OFF {
            return Err(VboxError::new(
                "VirtualBox::start_machine",
                -1,
                format!("machine must be PoweredOff (1), current state is {state}"),
            ));
        }
        let session = self.new_session()?;
        let frontend = Bstr::input(self.api, "headless")?;
        let environment = SafeArray::input_bstrs(self.api, &[])?;
        let methods = machine.methods("IMachine::LaunchVMProcess")?;
        let launch = methods
            .LaunchVMProcess
            .ok_or_else(|| VboxError::missing("IMachine::LaunchVMProcess"))?;
        let mut pointer = ptr::null_mut();
        let hresult = unsafe {
            launch(
                machine.as_ptr(),
                session.as_ptr(),
                frontend.as_ptr(),
                environment.as_ptr(),
                &mut pointer,
            )
        };
        check_hr("IMachine::LaunchVMProcess", hresult)?;
        let progress = Progress {
            api: self.api,
            com: unsafe { ComPtr::from_owned(pointer, "IMachine::LaunchVMProcess")? },
        }
        .wait(-1)?;
        session.call("ISession::UnlockMachine", |methods| {
            let unlock = methods
                .UnlockMachine
                .ok_or_else(|| VboxError::missing("ISession::UnlockMachine"))?;
            Ok(unsafe { unlock(session.as_ptr()) })
        })?;
        drop(session);
        drop(machine);
        Ok(progress)
    }

    pub fn machine_state(&self, machine_id: &str) -> Result<MachineStateInfo> {
        self.ensure_owner("VirtualBox::machine_state")?;
        let machine = self.find_machine(machine_id)?;
        let summary = machine.summary(self.api)?;
        let state_code = machine.state()?;
        Ok(MachineStateInfo {
            machine: summary,
            state_code,
            powered_off: state_code == MACHINE_POWERED_OFF,
            saved: state_code == MACHINE_SAVED,
            aborted: state_code == MACHINE_ABORTED,
            running: state_code == MACHINE_RUNNING,
        })
    }

    pub fn guest_additions_info(&self, machine_id: &str) -> Result<GuestAdditionsInfo> {
        self.ensure_owner("VirtualBox::guest_additions_info")?;
        let machine = self.find_machine(machine_id)?;
        let summary = machine.summary(self.api)?;
        if machine.state()? != MACHINE_RUNNING {
            return Err(VboxError::new(
                "VirtualBox::guest_additions_info",
                -1,
                format!("machine {:?} is not running", summary.name),
            ));
        }
        let mut console = GuestConsole::lock(machine, self.new_session()?)?;
        let version = console.additions_version(self.api)?;
        let run_level = console.additions_run_level()?;
        let (vbox_service_timestamp_ms, vbox_service_status) = console.facility_status(
            raw::__MIDL___MIDL_itf_VirtualBox_0000_0000_0065_AdditionsFacilityType_VBoxService,
        )?;
        console.close()?;
        Ok(GuestAdditionsInfo {
            machine: summary,
            version,
            run_level,
            system_active: run_level >= 1,
            vbox_service_status,
            vbox_service_timestamp_ms,
            guest_control_active: vbox_service_status
                == raw::__MIDL___MIDL_itf_VirtualBox_0000_0000_0067_AdditionsFacilityStatus_Active,
        })
    }

    pub fn request_acpi_shutdown(&self, machine_id: &str) -> Result<AcpiPowerButtonReport> {
        self.ensure_owner("VirtualBox::request_acpi_shutdown")?;
        let machine = self.find_machine(machine_id)?;
        let summary = machine.summary(self.api)?;
        if machine.state()? != MACHINE_RUNNING {
            return Err(VboxError::new(
                "VirtualBox::request_acpi_shutdown",
                -1,
                "ACPI shutdown requires a running VM",
            ));
        }
        let mut console = GuestConsole::lock(machine, self.new_session()?)?;
        let guest_entered_acpi_mode = console.guest_entered_acpi_mode()?;
        console.power_button()?;
        let handled = console.power_button_handled()?;
        console.close()?;
        Ok(AcpiPowerButtonReport {
            machine: summary,
            guest_entered_acpi_mode,
            handled,
        })
    }

    pub fn request_guest_shutdown(&self, machine_id: &str) -> Result<GuestShutdownReport> {
        self.ensure_owner("VirtualBox::request_guest_shutdown")?;
        let machine = self.find_machine(machine_id)?;
        let summary = machine.summary(self.api)?;
        if machine.state()? != MACHINE_RUNNING {
            return Err(VboxError::new(
                "VirtualBox::request_guest_shutdown",
                -1,
                "Guest Additions shutdown requires a running VM",
            ));
        }
        let mut console = GuestConsole::lock(machine, self.new_session()?)?;
        console.guest_shutdown(self.api)?;
        console.close()?;
        Ok(GuestShutdownReport {
            machine: summary,
            power_off_requested: true,
        })
    }

    /// Explicit hard reset for recovery only. The orchestrator never calls
    /// this from its normal provisioning path.
    pub fn force_reset_machine(&self, machine_id: &str) -> Result<MachineResetReport> {
        self.ensure_owner("VirtualBox::force_reset_machine")?;
        let machine = self.find_machine(machine_id)?;
        let summary = machine.summary(self.api)?;
        if machine.state()? != MACHINE_RUNNING {
            return Err(VboxError::new(
                "VirtualBox::force_reset_machine",
                -1,
                "hard reset requires a running VM",
            ));
        }
        let mut console = GuestConsole::lock(machine, self.new_session()?)?;
        console.reset()?;
        console.close()?;
        Ok(MachineResetReport {
            machine: summary,
            reset_requested: true,
        })
    }

    pub fn capture_primary_screen_png(&self, machine_id: &str) -> Result<ScreenCapture> {
        self.ensure_owner("VirtualBox::capture_primary_screen_png")?;
        let machine = self.find_machine(machine_id)?;
        if machine.state()? != MACHINE_RUNNING {
            return Err(VboxError::new(
                "VirtualBox::capture_primary_screen_png",
                -1,
                "screen capture requires a running VM",
            ));
        }
        let mut console = GuestConsole::lock(machine, self.new_session()?)?;
        let display = console.display()?;
        let methods = display.methods("IDisplay")?;
        let get_resolution = methods
            .GetScreenResolution
            .ok_or_else(|| VboxError::missing("IDisplay::GetScreenResolution"))?;
        let mut width = 0;
        let mut height = 0;
        let mut bits_per_pixel = 0;
        let mut x_origin = 0;
        let mut y_origin = 0;
        let mut monitor_status = 0;
        check_hr("IDisplay::GetScreenResolution", unsafe {
            get_resolution(
                display.as_ptr(),
                0,
                &mut width,
                &mut height,
                &mut bits_per_pixel,
                &mut x_origin,
                &mut y_origin,
                &mut monitor_status,
            )
        })?;
        if width == 0 || height == 0 {
            return Err(VboxError::new(
                "IDisplay::GetScreenResolution",
                -1,
                "primary guest display has zero size",
            ));
        }
        let take = methods
            .TakeScreenShotToArray
            .ok_or_else(|| VboxError::missing("IDisplay::TakeScreenShotToArray"))?;
        let data = SafeArray::output(self.api, "IDisplay::TakeScreenShotToArray", |out| unsafe {
            take(
                display.as_ptr(),
                0,
                width,
                height,
                raw::__MIDL___MIDL_itf_VirtualBox_0000_0000_0024_BitmapFormat_PNG,
                out,
            )
        })?;
        let png = data.to_bytes("IDisplay::TakeScreenShotToArray")?;
        drop(display);
        console.close()?;
        Ok(ScreenCapture { width, height, png })
    }

    pub fn guest_process(&self, request: GuestProcessRequest<'_>) -> Result<GuestProcessReport> {
        self.ensure_owner("VirtualBox::guest_process")?;
        let machine = self.find_machine(request.machine_id)?;
        if machine.state()? != MACHINE_RUNNING {
            return Err(VboxError::new(
                "VirtualBox::guest_process",
                -1,
                "guest process requires a running VM",
            ));
        }
        let console = GuestConsole::lock(machine, self.new_session()?)?;
        let mut session = GuestControlSession::open(
            console,
            self.api,
            request.user,
            request.password,
            request.domain,
            request.session_name,
            request.timeout,
        )?;
        let report = session.execute_process(self.api, &request)?;
        session.close()?;
        Ok(report)
    }

    pub fn guest_copy_to(&self, request: GuestFileCopyRequest<'_>) -> Result<ProgressReport> {
        self.guest_copy(request, true)
    }

    pub fn guest_copy_from(&self, request: GuestFileCopyRequest<'_>) -> Result<ProgressReport> {
        self.guest_copy(request, false)
    }

    fn guest_copy(
        &self,
        request: GuestFileCopyRequest<'_>,
        to_guest: bool,
    ) -> Result<ProgressReport> {
        self.ensure_owner("VirtualBox::guest_copy")?;
        let machine = self.find_machine(request.machine_id)?;
        if machine.state()? != MACHINE_RUNNING {
            return Err(VboxError::new(
                "VirtualBox::guest_copy",
                -1,
                "guest copy requires a running VM",
            ));
        }
        let console = GuestConsole::lock(machine, self.new_session()?)?;
        let mut session = GuestControlSession::open(
            console,
            self.api,
            request.user,
            request.password,
            request.domain,
            request.session_name,
            request.timeout,
        )?;
        let report = session.copy_file(
            self.api,
            request.source,
            request.destination,
            request.timeout,
            to_guest,
        )?;
        session.close()?;
        Ok(report)
    }

    pub fn take_offline_snapshot(&self, machine_id: &str, name: &str) -> Result<SnapshotResult> {
        self.ensure_owner("VirtualBox::take_offline_snapshot")?;
        let machine = self.find_machine(machine_id)?;
        let state = machine.state()?;
        if state != MACHINE_POWERED_OFF {
            return Err(VboxError::new(
                "VirtualBox::take_offline_snapshot",
                -1,
                format!("cold snapshot requires PoweredOff state, got {state}"),
            ));
        }
        let existing = machine.snapshot_count()?;
        if existing != 0 {
            return Err(VboxError::new(
                "VirtualBox::take_offline_snapshot",
                -1,
                format!("expected zero snapshots before sealing, found {existing}"),
            ));
        }
        // IMachine::TakeSnapshot is a mutating operation.  The registered
        // machine returned by IVirtualBox::FindMachine is read-only; invoke it
        // on the mutable IMachine exposed by a write-locked ISession and keep
        // that session alive until the asynchronous operation completes.
        let session = self.new_session()?;
        let mut locked = LockedMachine::lock(machine, session)?;
        let (snapshot_id, snapshot_progress) =
            locked.begin_snapshot(self.api, name, "WinBranch immutable cold base")?;
        let progress = snapshot_progress.wait(-1)?;
        locked.unlock()?;
        drop(locked);

        // Re-acquire the immutable machine after unlocking so verification is
        // performed against the committed VirtualBox registry state.
        let machine = self.find_machine(machine_id)?;
        let snapshot_count = machine.snapshot_count()?;
        if snapshot_count != 1 {
            return Err(VboxError::new(
                "IMachine::TakeSnapshot verification",
                -1,
                format!("expected one snapshot after sealing, found {snapshot_count}"),
            ));
        }
        let machine_summary = machine.summary(self.api)?;
        Ok(SnapshotResult {
            machine: machine_summary,
            snapshot_name: name.to_owned(),
            snapshot_id,
            snapshot_count,
            progress,
        })
    }

    pub fn branch_snapshot_tree(&self, machine_id: &str) -> Result<SnapshotTreeReport> {
        self.ensure_owner("VirtualBox::branch_snapshot_tree")?;
        let machine = self.find_machine(machine_id)?;
        let summary = machine.summary(self.api)?;
        let state_code = machine.state()?;
        let machine_state = MachineStateInfo {
            machine: summary.clone(),
            state_code,
            powered_off: state_code == MACHINE_POWERED_OFF,
            saved: state_code == MACHINE_SAVED,
            aborted: state_code == MACHINE_ABORTED,
            running: state_code == MACHINE_RUNNING,
        };
        let current = machine.current_snapshot()?;
        let current_snapshot_id = current
            .as_ref()
            .map(|snapshot| snapshot.id(self.api).map(|value| canonical_uuid(&value)))
            .transpose()?;
        let mut nodes = Vec::new();
        if let Some(mut root) = current {
            while let Some(parent) = root.parent()? {
                root = parent;
            }
            let mut visited = HashSet::new();
            collect_snapshot_nodes(self.api, &root, None, 0, &mut visited, &mut nodes)?;
        } else if machine.snapshot_count()? != 0 {
            return Err(VboxError::new(
                "IMachine::get_CurrentSnapshot",
                -1,
                "machine reports snapshots but has no current snapshot pointer",
            ));
        }
        nodes.sort_by(|left, right| left.snapshot_id.cmp(&right.snapshot_id));
        let report = SnapshotTreeReport {
            machine: summary,
            machine_state,
            session_state_code: machine.session_state()?,
            current_snapshot_id,
            current_state_modified: machine.current_state_modified()?,
            nodes,
            working_attachments: machine.storage_attachments(self.api)?,
        };
        validate_snapshot_tree(&report)?;
        Ok(report)
    }

    pub fn take_branch_snapshot(
        &self,
        spec: &TakeBranchSnapshotSpec,
    ) -> Result<BranchSnapshotResult> {
        self.ensure_owner("VirtualBox::take_branch_snapshot")?;
        let before = self.branch_snapshot_tree(&spec.machine_id)?;
        validate_cold_snapshot_mutation(&before)?;
        validate_supported_storage(&before.working_attachments)?;

        let machine = self.find_machine(&spec.machine_id)?;
        let session = self.new_session()?;
        let mut locked = LockedMachine::lock(machine, session)?;
        let (snapshot_id, progress) =
            locked.begin_snapshot(self.api, &spec.name, &spec.description_marker)?;
        let progress = progress.wait(-1)?;
        locked.unlock()?;
        drop(locked);

        let snapshot_id = canonical_uuid(&snapshot_id);
        let after = self.branch_snapshot_tree(&spec.machine_id)?;
        if after.nodes.len() != before.nodes.len().saturating_add(1)
            || after.current_snapshot_id.as_deref() != Some(&snapshot_id)
            || after.current_state_modified
        {
            return Err(VboxError::new(
                "IMachine::TakeSnapshot verification",
                -1,
                "snapshot count/current/modified postcondition failed",
            ));
        }
        let created = after
            .nodes
            .iter()
            .find(|node| node.snapshot_id == snapshot_id)
            .ok_or_else(|| {
                VboxError::new(
                    "IMachine::TakeSnapshot verification",
                    -1,
                    "returned snapshot UUID is absent from the live tree",
                )
            })?;
        if created.parent_snapshot_id != before.current_snapshot_id
            || created.name != spec.name
            || created.description != spec.description_marker
            || created.online
        {
            return Err(VboxError::new(
                "IMachine::TakeSnapshot verification",
                -1,
                "new snapshot parent/name/marker/offline contract failed",
            ));
        }
        Ok(BranchSnapshotResult {
            snapshot_id,
            progress,
            before,
            after,
        })
    }

    pub fn restore_branch_snapshot(
        &self,
        spec: &RestoreBranchSnapshotSpec,
    ) -> Result<SnapshotRestoreResult> {
        self.ensure_owner("VirtualBox::restore_branch_snapshot")?;
        let before = self.branch_snapshot_tree(&spec.machine_id)?;
        validate_cold_snapshot_mutation(&before)?;
        validate_supported_storage(&before.working_attachments)?;
        let snapshot_id = canonical_uuid(&spec.snapshot_id);
        let target = before
            .nodes
            .iter()
            .find(|node| node.snapshot_id == snapshot_id)
            .ok_or_else(|| {
                VboxError::new(
                    "VirtualBox::restore_branch_snapshot",
                    -1,
                    "target snapshot is absent from the live tree",
                )
            })?;
        if target.online {
            return Err(VboxError::new(
                "VirtualBox::restore_branch_snapshot",
                -1,
                "online snapshots are not supported",
            ));
        }

        let machine = self.find_machine(&spec.machine_id)?;
        let target = machine.find_snapshot(self.api, &snapshot_id)?;
        let session = self.new_session()?;
        let mut locked = LockedMachine::lock(machine, session)?;
        let progress = locked.begin_restore(self.api, &target)?.wait(-1)?;
        locked.unlock()?;
        drop(locked);

        let after = self.branch_snapshot_tree(&spec.machine_id)?;
        let before_ids = before
            .nodes
            .iter()
            .map(|node| &node.snapshot_id)
            .collect::<HashSet<_>>();
        let after_ids = after
            .nodes
            .iter()
            .map(|node| &node.snapshot_id)
            .collect::<HashSet<_>>();
        if before_ids != after_ids
            || after.current_snapshot_id.as_deref() != Some(&snapshot_id)
            || after.current_state_modified
            || !after.machine_state.powered_off
        {
            return Err(VboxError::new(
                "IMachine::RestoreSnapshot verification",
                -1,
                "restore changed topology or failed current/modified/power postconditions",
            ));
        }
        validate_supported_storage(&after.working_attachments)?;
        Ok(SnapshotRestoreResult {
            snapshot_id,
            progress,
            before,
            after,
        })
    }

    pub fn delete_branch_snapshot(
        &self,
        spec: &DeleteBranchSnapshotSpec,
    ) -> Result<SnapshotDeleteResult> {
        self.ensure_owner("VirtualBox::delete_branch_snapshot")?;
        let before = self.branch_snapshot_tree(&spec.machine_id)?;
        validate_cold_snapshot_mutation(&before)?;
        validate_supported_storage(&before.working_attachments)?;
        let snapshot_id = canonical_uuid(&spec.snapshot_id);
        let target = before
            .nodes
            .iter()
            .find(|node| node.snapshot_id == snapshot_id)
            .ok_or_else(|| {
                VboxError::new(
                    "VirtualBox::delete_branch_snapshot",
                    -1,
                    "target snapshot is absent from the live tree",
                )
            })?;
        let deleting_current = before.current_snapshot_id.as_deref() == Some(&snapshot_id);
        let current_leaf_cleanup_authorized = deleting_current
            && spec
                .expected_current_leaf_description
                .as_deref()
                .is_some_and(|expected| !expected.is_empty() && target.description == expected);
        if !target.child_snapshot_ids.is_empty()
            || (deleting_current && !current_leaf_cleanup_authorized)
            || (!deleting_current
                && snapshot_is_ancestor(
                    &before,
                    &snapshot_id,
                    before.current_snapshot_id.as_deref(),
                ))
        {
            return Err(VboxError::new(
                "VirtualBox::delete_branch_snapshot",
                -1,
                "only a non-current leaf outside the current lineage, or an explicitly matched current cleanup leaf, may be deleted",
            ));
        }

        let machine = self.find_machine(&spec.machine_id)?;
        let session = self.new_session()?;
        let mut locked = LockedMachine::lock(machine, session)?;
        let progress = locked
            .begin_delete_snapshot(self.api, &snapshot_id)?
            .wait(-1)?;
        locked.unlock()?;
        drop(locked);

        let after = self.branch_snapshot_tree(&spec.machine_id)?;
        let expected_current = if deleting_current {
            target.parent_snapshot_id.as_deref()
        } else {
            before.current_snapshot_id.as_deref()
        };
        if after.nodes.len().saturating_add(1) != before.nodes.len()
            || after
                .nodes
                .iter()
                .any(|node| node.snapshot_id == snapshot_id)
            || after.current_snapshot_id.as_deref() != expected_current
            || (!deleting_current && after.current_state_modified != before.current_state_modified)
        {
            return Err(VboxError::new(
                "IMachine::DeleteSnapshot verification",
                -1,
                "delete count/absence/current/materialization postcondition failed",
            ));
        }
        Ok(SnapshotDeleteResult {
            snapshot_id,
            progress,
            before,
            after,
        })
    }

    pub fn clone_branch_from_snapshot(
        &self,
        spec: &CloneBranchSnapshotSpec,
    ) -> Result<BranchCloneResult> {
        self.ensure_owner("VirtualBox::clone_branch_from_snapshot")?;
        if spec.max_chain_depth == 0 {
            return Err(VboxError::new(
                "branch clone policy",
                -1,
                "max chain depth must be positive",
            ));
        }
        if self
            .list_machines()?
            .iter()
            .any(|machine| machine.name == spec.target_name)
        {
            return Err(VboxError::new(
                "VirtualBox::clone_branch_from_snapshot",
                -1,
                format!("target machine {:?} already exists", spec.target_name),
            ));
        }

        let source = self.find_machine(&spec.source_machine_id)?;
        let source_before = self.branch_snapshot_tree(&spec.source_machine_id)?;
        validate_cold_snapshot_mutation(&source_before)?;
        let ownership = source.extra_data(self.api, &spec.expected_source_ownership_key)?;
        if ownership != spec.expected_source_ownership_value {
            return Err(VboxError::new(
                "branch clone source ownership verification",
                -1,
                format!("source ownership marker mismatch: {ownership:?}"),
            ));
        }
        let requested_snapshot_id = canonical_uuid(&spec.snapshot_id);
        let source_node = source_before
            .nodes
            .iter()
            .find(|node| node.snapshot_id == requested_snapshot_id)
            .ok_or_else(|| {
                VboxError::new(
                    "branch clone source verification",
                    -1,
                    "source snapshot is not present in the stable live tree",
                )
            })?
            .clone();
        validate_supported_storage(&source_node.attachments)?;
        let source_chain = source_node.attachments[0].medium_chain.clone();
        let projected_depth =
            source_chain.len() + usize::from(spec.mode == BranchCloneMode::Linked);
        if projected_depth > spec.max_chain_depth {
            return Err(VboxError::new(
                "branch clone chain budget",
                -1,
                format!(
                    "projected chain depth {projected_depth} exceeds policy limit {}",
                    spec.max_chain_depth
                ),
            ));
        }

        let snapshot = source.find_snapshot(self.api, &requested_snapshot_id)?;
        let actual_snapshot_id = canonical_uuid(&snapshot.id(self.api)?);
        if actual_snapshot_id != requested_snapshot_id || snapshot.online()? {
            return Err(VboxError::new(
                "branch clone snapshot verification",
                -1,
                "source UUID did not resolve to the expected offline snapshot",
            ));
        }
        let snapshot_machine = snapshot.machine()?;
        let source_mac_address = snapshot_machine.mac_address(self.api)?;
        let os_type_id = snapshot_machine.os_type_id(self.api)?;
        let target = self.create_machine(
            Path::new(&spec.target_settings_file),
            &spec.target_name,
            &spec.target_group,
            &os_type_id,
        )?;
        target.call("IMachine::SaveSettings", |methods| {
            let save = methods
                .SaveSettings
                .ok_or_else(|| VboxError::missing("IMachine::SaveSettings"))?;
            Ok(unsafe { save(target.as_ptr()) })
        })?;
        let clone_options = match spec.mode {
            BranchCloneMode::Linked => vec![CLONE_OPTION_LINK],
            BranchCloneMode::Full => Vec::new(),
        };
        let options = SafeArray::input_i32s(self.api, &clone_options)?;
        let clone = snapshot_machine
            .methods("IMachine::CloneTo")?
            .CloneTo
            .ok_or_else(|| VboxError::missing("IMachine::CloneTo"))?;
        let mut progress_pointer = ptr::null_mut();
        let hresult = unsafe {
            clone(
                snapshot_machine.as_ptr(),
                target.as_ptr(),
                CLONE_MODE_MACHINE_STATE,
                options.as_ptr(),
                &mut progress_pointer,
            )
        };
        if failed(hresult) {
            let message = take_exception_message(self.api)
                .unwrap_or_else(|| "VirtualBox branch clone request failed".to_owned());
            if !progress_pointer.is_null() {
                unsafe { raw::IProgress::release(progress_pointer) };
            }
            return Err(VboxError::new("IMachine::CloneTo", hresult, message));
        }
        let progress = Progress {
            api: self.api,
            com: unsafe { ComPtr::from_owned(progress_pointer, "IMachine::CloneTo")? },
        }
        .wait(-1)?;
        self.register_machine(&target)?;
        let target_summary = target.summary(self.api)?;

        let session = self.new_session()?;
        let mut locked = LockedMachine::lock(target.clone(), session)?;
        locked.set_groups(self.api, &[&spec.target_group])?;
        locked.set_extra_data(
            self.api,
            &spec.target_ownership_key,
            &spec.target_ownership_value,
        )?;
        locked.save_settings()?;
        locked.unlock()?;
        drop(locked);

        self.configure_serial_pipe(&target_summary.id, false, "")?;
        for redirect in self.nat_redirects(&target_summary.id)? {
            self.configure_nat_redirect(&target_summary.id, &redirect, false)?;
        }

        let target_after = self.branch_snapshot_tree(&target_summary.id)?;
        validate_cold_snapshot_mutation(&target_after)?;
        if !target_after.nodes.is_empty() || target_after.current_snapshot_id.is_some() {
            return Err(VboxError::new(
                "branch clone target verification",
                -1,
                "MachineState clone unexpectedly copied the source snapshot tree",
            ));
        }
        validate_supported_storage(&target_after.working_attachments)?;
        let target_chain = &target_after.working_attachments[0].medium_chain;
        if target_chain.len() > spec.max_chain_depth {
            return Err(VboxError::new(
                "branch clone target chain verification",
                -1,
                "target chain exceeds the configured depth budget",
            ));
        }
        match spec.mode {
            BranchCloneMode::Linked => {
                if target_chain.len() < 2
                    || target_chain.get(1).map(|medium| &medium.id)
                        != source_chain.first().map(|medium| &medium.id)
                {
                    return Err(VboxError::new(
                        "linked branch clone verification",
                        -1,
                        "target differencing medium is not parented by the chosen source point",
                    ));
                }
            }
            BranchCloneMode::Full => {
                let source_ids = source_chain
                    .iter()
                    .map(|medium| &medium.id)
                    .collect::<HashSet<_>>();
                let source_paths = source_chain
                    .iter()
                    .map(|medium| &medium.location)
                    .collect::<HashSet<_>>();
                if target_chain.iter().any(|medium| {
                    source_ids.contains(&medium.id) || source_paths.contains(&medium.location)
                }) {
                    return Err(VboxError::new(
                        "full branch clone independence verification",
                        -1,
                        "target full clone still references a source medium UUID/path",
                    ));
                }
            }
        }
        let target_mac_address = target.mac_address(self.api)?;
        if target_mac_address == source_mac_address {
            return Err(VboxError::new(
                "branch clone MAC verification",
                -1,
                "target unexpectedly preserved the source MAC address",
            ));
        }
        if target.groups(self.api)? != [spec.target_group.clone()]
            || target.extra_data(self.api, &spec.target_ownership_key)?
                != spec.target_ownership_value
        {
            return Err(VboxError::new(
                "branch clone target ownership verification",
                -1,
                "target group or ownership marker was not persisted",
            ));
        }
        let source_after = self.branch_snapshot_tree(&spec.source_machine_id)?;
        if source_after != source_before {
            return Err(VboxError::new(
                "branch clone source immutability verification",
                -1,
                "source tree/current/working state changed during clone",
            ));
        }
        Ok(BranchCloneResult {
            machine: target_summary,
            source_machine_id: source_before.machine.id.clone(),
            source_snapshot_id: actual_snapshot_id,
            mode: spec.mode,
            source_mac_address,
            target_mac_address,
            source_attachments: source_node.attachments,
            target_attachments: target_after.working_attachments.clone(),
            progress,
            source_before,
            source_after,
            target_after,
        })
    }

    pub fn create_linked_clone(&self, spec: &LinkedCloneSpec) -> Result<LinkedCloneResult> {
        self.ensure_owner("VirtualBox::create_linked_clone")?;
        if self
            .list_machines()?
            .iter()
            .any(|machine| machine.name == spec.target_name)
        {
            return Err(VboxError::new(
                "VirtualBox::create_linked_clone",
                -1,
                format!(
                    "target machine {:?} already exists; implicit recreation is forbidden",
                    spec.target_name
                ),
            ));
        }

        let source = self.find_machine(&spec.source_machine_id)?;
        let source_summary = source.summary(self.api)?;
        if source_summary.id != spec.source_machine_id || source.state()? != MACHINE_POWERED_OFF {
            return Err(VboxError::new(
                "linked clone source verification",
                -1,
                "stored source UUID must resolve to a PoweredOff machine",
            ));
        }
        if source.snapshot_count()? != 1 {
            return Err(VboxError::new(
                "linked clone source verification",
                -1,
                "sealed base must contain exactly one snapshot",
            ));
        }
        let ownership = source.extra_data(self.api, &spec.expected_ownership_key)?;
        if ownership != spec.expected_ownership_value {
            return Err(VboxError::new(
                "linked clone ownership verification",
                -1,
                format!("base ownership marker mismatch: {ownership:?}"),
            ));
        }

        let snapshot = source.find_snapshot(self.api, &spec.snapshot_id)?;
        let actual_snapshot_id = snapshot.id(self.api)?;
        if actual_snapshot_id != spec.snapshot_id || snapshot.online()? {
            return Err(VboxError::new(
                "linked clone snapshot verification",
                -1,
                "stored snapshot UUID did not resolve to the expected offline snapshot",
            ));
        }
        let snapshot_machine = snapshot.machine()?;
        let source_mac_address = snapshot_machine.mac_address(self.api)?;
        let source_chain = snapshot_machine.hard_disk_chain(self.api)?;
        if source_chain.last() != Some(&spec.expected_root_medium_id) {
            return Err(VboxError::new(
                "linked clone source medium verification",
                -1,
                format!(
                    "snapshot medium root {:?} differs from stored base medium {:?}",
                    source_chain.last(),
                    spec.expected_root_medium_id
                ),
            ));
        }

        let os_type_id = snapshot_machine.os_type_id(self.api)?;
        let target = self.create_machine(
            Path::new(&spec.target_settings_file),
            &spec.target_name,
            &spec.target_group,
            &os_type_id,
        )?;
        target.call("IMachine::SaveSettings", |methods| {
            let save = methods
                .SaveSettings
                .ok_or_else(|| VboxError::missing("IMachine::SaveSettings"))?;
            Ok(unsafe { save(target.as_ptr()) })
        })?;
        let options = SafeArray::input_i32s(self.api, &[CLONE_OPTION_LINK])?;
        let clone = snapshot_machine
            .methods("IMachine::CloneTo")?
            .CloneTo
            .ok_or_else(|| VboxError::missing("IMachine::CloneTo"))?;
        let mut progress_pointer = ptr::null_mut();
        let hresult = unsafe {
            clone(
                snapshot_machine.as_ptr(),
                target.as_ptr(),
                CLONE_MODE_MACHINE_STATE,
                options.as_ptr(),
                &mut progress_pointer,
            )
        };
        if failed(hresult) {
            let message = take_exception_message(self.api)
                .unwrap_or_else(|| "VirtualBox linked clone request failed".to_owned());
            if !progress_pointer.is_null() {
                unsafe { raw::IProgress::release(progress_pointer) };
            }
            return Err(VboxError::new("IMachine::CloneTo", hresult, message));
        }
        let progress = Progress {
            api: self.api,
            com: unsafe { ComPtr::from_owned(progress_pointer, "IMachine::CloneTo")? },
        }
        .wait(-1)?;
        self.register_machine(&target)?;
        let target_summary = target.summary(self.api)?;

        let session = self.new_session()?;
        let mut locked = LockedMachine::lock(target.clone(), session)?;
        // CloneTo copies the source snapshot's group on VirtualBox 7.2 even
        // when the target shell was created in another group. Re-apply the
        // project-owned branch group through the mutable session and verify it
        // after SaveSettings so future ownership checks are deterministic.
        locked.set_groups(self.api, &[&spec.target_group])?;
        locked.set_extra_data(
            self.api,
            &spec.target_ownership_key,
            &spec.target_ownership_value,
        )?;
        locked.save_settings()?;
        locked.unlock()?;
        drop(locked);

        let target_groups = target.groups(self.api)?;
        if target_groups != [spec.target_group.clone()] {
            return Err(VboxError::new(
                "linked clone group verification",
                -1,
                format!(
                    "clone groups {target_groups:?} differ from requested group {:?}",
                    spec.target_group
                ),
            ));
        }

        let clone_mac_address = target.mac_address(self.api)?;
        if clone_mac_address == source_mac_address {
            return Err(VboxError::new(
                "linked clone MAC verification",
                -1,
                "clone unexpectedly preserved the source MAC address",
            ));
        }
        let medium_chain_ids = target.hard_disk_chain(self.api)?;
        if medium_chain_ids.len() < 2 {
            return Err(VboxError::new(
                "linked clone medium verification",
                -1,
                "clone disk is not a differencing medium",
            ));
        }
        if medium_chain_ids.get(1) != source_chain.first()
            || medium_chain_ids.last() != Some(&spec.expected_root_medium_id)
        {
            return Err(VboxError::new(
                "linked clone medium verification",
                -1,
                format!(
                    "clone chain {medium_chain_ids:?} is not parented by snapshot chain {source_chain:?}"
                ),
            ));
        }
        let target_ownership = target.extra_data(self.api, &spec.target_ownership_key)?;
        if target_ownership != spec.target_ownership_value {
            return Err(VboxError::new(
                "linked clone ownership verification",
                -1,
                "target ownership marker was not persisted",
            ));
        }

        Ok(LinkedCloneResult {
            machine: target_summary,
            source_machine_id: source_summary.id,
            snapshot_id: actual_snapshot_id,
            source_mac_address,
            clone_mac_address,
            differencing_medium_id: medium_chain_ids[0].clone(),
            parent_medium_id: medium_chain_ids[1].clone(),
            root_medium_id: medium_chain_ids
                .last()
                .expect("verified non-empty medium chain")
                .clone(),
            medium_chain_ids,
            progress,
        })
    }

    pub fn serial_port_state(&self, machine_id: &str) -> Result<SerialPortState> {
        self.ensure_owner("VirtualBox::serial_port_state")?;
        let machine = self.find_machine(machine_id)?;
        let summary = machine.summary(self.api)?;
        machine.serial_port(0)?.state(self.api, summary)
    }

    pub fn configure_serial_pipe(
        &self,
        machine_id: &str,
        enabled: bool,
        path: &str,
    ) -> Result<SerialPortState> {
        self.ensure_owner("VirtualBox::configure_serial_pipe")?;
        if enabled && path.is_empty() {
            return Err(VboxError::new(
                "VirtualBox::configure_serial_pipe",
                -1,
                "enabled serial pipe requires a non-empty path",
            ));
        }
        let machine = self.find_machine(machine_id)?;
        if machine.state()? != MACHINE_POWERED_OFF {
            return Err(VboxError::new(
                "VirtualBox::configure_serial_pipe",
                -1,
                "serial hardware may only be changed while PoweredOff",
            ));
        }
        let session = self.new_session()?;
        let mut locked = LockedMachine::lock(machine, session)?;
        locked.configure_serial_pipe(self.api, enabled, path)?;
        locked.save_settings()?;
        locked.unlock()?;
        drop(locked);
        self.serial_port_state(machine_id)
    }

    pub fn nat_redirects(&self, machine_id: &str) -> Result<Vec<NatRedirectRule>> {
        self.ensure_owner("VirtualBox::nat_redirects")?;
        self.find_machine(machine_id)?.nat_redirects(self.api)
    }

    pub fn configure_nat_redirect(
        &self,
        machine_id: &str,
        rule: &NatRedirectRule,
        enabled: bool,
    ) -> Result<Vec<NatRedirectRule>> {
        self.ensure_owner("VirtualBox::configure_nat_redirect")?;
        validate_nat_redirect(rule)?;
        let machine = self.find_machine(machine_id)?;
        if machine.state()? != MACHINE_POWERED_OFF {
            return Err(VboxError::new(
                "VirtualBox::configure_nat_redirect",
                -1,
                "NAT forwarding may only be changed while PoweredOff",
            ));
        }
        let existing = machine.nat_redirects(self.api)?;
        let same_name = existing.iter().find(|entry| entry.name == rule.name);
        match (enabled, same_name) {
            (true, Some(actual)) if actual == rule => return Ok(existing),
            (false, None) => return Ok(existing),
            (_, Some(actual)) if actual != rule => {
                return Err(VboxError::new(
                    "VirtualBox::configure_nat_redirect",
                    -1,
                    format!(
                        "DRIFTED: redirect name {:?} is owned by a different rule: {actual:?}",
                        rule.name
                    ),
                ));
            }
            _ => {}
        }
        let session = self.new_session()?;
        let mut locked = LockedMachine::lock(machine, session)?;
        locked.configure_nat_redirect(self.api, rule, enabled)?;
        locked.save_settings()?;
        locked.unlock()?;
        drop(locked);
        let actual = self.nat_redirects(machine_id)?;
        let present = actual.iter().any(|entry| entry == rule);
        if present != enabled {
            return Err(VboxError::new(
                "VirtualBox::configure_nat_redirect verification",
                -1,
                "saved NAT redirect state does not match the requested state",
            ));
        }
        Ok(actual)
    }

    pub fn finalize_base_machine(&self, machine_id: &str) -> Result<BaseFinalizeReport> {
        self.ensure_owner("VirtualBox::finalize_base_machine")?;
        let machine = self.find_machine(machine_id)?;
        if machine.state()? != MACHINE_POWERED_OFF {
            return Err(VboxError::new(
                "VirtualBox::finalize_base_machine",
                -1,
                "base finalization requires PoweredOff state",
            ));
        }
        let summary = machine.summary(self.api)?;
        let session = self.new_session()?;
        let mut locked = LockedMachine::lock(machine, session)?;
        let dvd_drives_unmounted = locked.unmount_dvd_media(self.api)?;
        locked.set_boot_order(&[DEVICE_HARD_DISK, DEVICE_DVD, DEVICE_NULL, DEVICE_NULL])?;
        locked.save_settings()?;
        locked.unlock()?;
        drop(locked);
        Ok(BaseFinalizeReport {
            machine: summary,
            dvd_drives_unmounted,
            hdd_first_boot: true,
        })
    }

    /// Runs the destructive ABI gate only against resources created by this
    /// call. The VirtualBox client is consumed and cleanly shut down as the
    /// final gate step.
    pub fn run_abi_gate(mut self, directory: &Path) -> Result<AbiGateReport> {
        self.ensure_owner("VirtualBox::run_abi_gate")?;
        abi_trace("1:list-machines:begin");
        fs::create_dir_all(directory).map_err(|error| {
            VboxError::new(
                "ABI gate directory",
                -1,
                format!("{}: {error}", directory.display()),
            )
        })?;
        let directory = fs::canonicalize(directory).map_err(|error| {
            VboxError::new(
                "ABI gate directory canonicalization",
                -1,
                format!("{}: {error}", directory.display()),
            )
        })?;
        let machines_before = self.list_machines()?;
        abi_trace("1:list-machines:complete");
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| VboxError::new("system clock", -1, error.to_string()))?
            .as_nanos();
        let name = format!("winbranch-abi-gate-{}-{suffix}", std::process::id());
        let settings_path = directory.join(format!("{name}.vbox"));
        let disk_path = directory.join(format!("{name}.vdi"));

        abi_trace("2:create-machine:begin");
        let machine =
            self.create_machine(&settings_path, &name, "/WinBranch/AbiGate", "Windows10_64")?;
        abi_trace("2:create-machine:complete");
        self.register_machine(&machine)?;
        abi_trace("2:register-machine:complete");
        let test_machine = machine.summary(self.api)?;

        abi_trace("3:session-lock:begin");
        let session =
            self.client()?
                .out_com("IVirtualBoxClient::get_Session", |methods, out| {
                    let get = methods
                        .get_Session
                        .ok_or_else(|| VboxError::missing("IVirtualBoxClient::get_Session"))?;
                    Ok(unsafe { get(self.client()?.as_ptr(), out) })
                })?;
        let mut locked = LockedMachine::lock(machine.clone(), session)?;
        abi_trace("3:session-lock:complete");
        locked.set_cpu_count(1)?;
        locked.set_memory_mb(256)?;
        locked.save_settings()?;
        abi_trace("4:save-settings:complete");
        let (saved_cpu, saved_memory_mb) = locked.read_settings()?;
        locked.unlock()?;
        abi_trace("5:unlock:complete");
        drop(locked);

        abi_trace("6:storage-progress:begin");
        let medium = self.create_medium(&disk_path)?;
        let storage_create = medium.create_base_storage(self.api, 4 * 1024 * 1024)?;
        let storage_delete = medium.delete_storage()?.wait(-1)?;
        drop(medium);
        abi_trace("6:storage-progress:complete");

        abi_trace("7:unregister-delete:begin");
        let media = machine.unregister(self.api)?;
        let machine_delete = machine.delete_config(&media)?.wait(-1)?;
        drop(media);
        drop(machine);
        abi_trace("7:unregister-delete:complete");

        let machines_after = self.list_machines()?;
        if machines_after.iter().any(|item| item.name == name) {
            return Err(VboxError::new(
                "ABI gate cleanup",
                -1,
                format!("test VM {name} is still registered"),
            ));
        }
        let runtime = self.version.clone();
        self.close()?;
        abi_trace("8:client-shutdown:complete");
        Ok(AbiGateReport {
            runtime,
            machines_before,
            test_machine,
            saved_cpu,
            saved_memory_mb,
            storage_create,
            storage_delete,
            machine_delete,
            machines_after,
            client_shutdown: true,
        })
    }

    /// Removes only a powered-off VM whose name and group prove that it was
    /// created by the WinBranch ABI gate. This is the recovery path for an
    /// interrupted gate and refuses all other machines.
    pub fn cleanup_abi_gate_machine(&self, machine_id: &str) -> Result<ProgressReport> {
        self.ensure_owner("VirtualBox::cleanup_abi_gate_machine")?;
        let machine = self.find_machine(machine_id)?;
        let summary = machine.summary(self.api)?;
        if !summary.name.starts_with("winbranch-abi-gate-") {
            return Err(VboxError::new(
                "ABI gate ownership verification",
                -1,
                format!("machine {:?} is not an ABI gate resource", summary.name),
            ));
        }
        let get_groups = machine
            .methods("IMachine::get_Groups")?
            .get_Groups
            .ok_or_else(|| VboxError::missing("IMachine::get_Groups"))?;
        let group_array = SafeArray::output(self.api, "IMachine::get_Groups", |out| unsafe {
            get_groups(machine.as_ptr(), out)
        })?;
        let groups = group_array.to_bstrs("IMachine::get_Groups")?;
        if groups.len() != 1 || groups[0] != "/WinBranch/AbiGate" {
            return Err(VboxError::new(
                "ABI gate ownership verification",
                -1,
                format!(
                    "machine {:?} has unexpected groups {groups:?}",
                    summary.name
                ),
            ));
        }
        if machine.state()? != MACHINE_POWERED_OFF {
            return Err(VboxError::new(
                "ABI gate cleanup power-state verification",
                -1,
                format!("machine {:?} is not powered off", summary.name),
            ));
        }
        let media = machine.unregister(self.api)?;
        let report = machine.delete_config(&media)?.wait(-1)?;
        drop(media);
        drop(machine);
        if self
            .list_machines()?
            .iter()
            .any(|candidate| candidate.id == summary.id)
        {
            return Err(VboxError::new(
                "ABI gate cleanup verification",
                -1,
                format!("machine {:?} remained registered", summary.name),
            ));
        }
        Ok(report)
    }

    pub fn delete_owned_machine(&self, spec: &OwnedMachineDeleteSpec) -> Result<ProgressReport> {
        self.ensure_owner("VirtualBox::delete_owned_machine")?;
        let machine = self.find_machine(&spec.machine_id)?;
        let summary = machine.summary(self.api)?;
        if summary.id != spec.machine_id || summary.name != spec.expected_name {
            return Err(VboxError::new(
                "owned machine deletion identity verification",
                -1,
                format!(
                    "machine identity mismatch: expected {:?}/{:?}, got {:?}/{:?}",
                    spec.machine_id, spec.expected_name, summary.id, summary.name
                ),
            ));
        }
        let ownership = machine.extra_data(self.api, &spec.ownership_key)?;
        if ownership != spec.expected_ownership_value {
            return Err(VboxError::new(
                "owned machine deletion marker verification",
                -1,
                format!("ownership marker mismatch for {:?}", summary.name),
            ));
        }
        let get_groups = machine
            .methods("IMachine::get_Groups")?
            .get_Groups
            .ok_or_else(|| VboxError::missing("IMachine::get_Groups"))?;
        let group_array = SafeArray::output(self.api, "IMachine::get_Groups", |out| unsafe {
            get_groups(machine.as_ptr(), out)
        })?;
        let groups = group_array.to_bstrs("IMachine::get_Groups")?;
        if groups.len() != 1 || !spec.allowed_groups.iter().any(|group| group == &groups[0]) {
            return Err(VboxError::new(
                "owned machine deletion group verification",
                -1,
                format!(
                    "machine {:?} has unexpected groups {groups:?}",
                    summary.name
                ),
            ));
        }
        let state = machine.state()?;
        if state != MACHINE_POWERED_OFF && state != MACHINE_ABORTED {
            return Err(VboxError::new(
                "owned machine deletion power-state verification",
                -1,
                format!(
                    "machine {:?} is neither PoweredOff nor Aborted (state {state})",
                    summary.name
                ),
            ));
        }
        let media = machine.unregister(self.api)?;
        let report = machine.delete_config(&media)?.wait(-1)?;
        drop(media);
        drop(machine);
        if self
            .list_machines()?
            .iter()
            .any(|candidate| candidate.id == summary.id)
        {
            return Err(VboxError::new(
                "owned machine deletion verification",
                -1,
                format!("machine {:?} remained registered", summary.name),
            ));
        }
        Ok(report)
    }

    /// Recovery-only power-off for an explicitly confirmed failed resource.
    /// Identity, project ownership and group are verified before PowerDown;
    /// normal provisioning and branch stop paths never call this method.
    pub fn force_power_off_owned_machine(
        &self,
        spec: &OwnedMachineDeleteSpec,
    ) -> Result<ProgressReport> {
        self.ensure_owner("VirtualBox::force_power_off_owned_machine")?;
        let machine = self.find_machine(&spec.machine_id)?;
        let summary = machine.summary(self.api)?;
        if summary.id != spec.machine_id || summary.name != spec.expected_name {
            return Err(VboxError::new(
                "failed owned machine power-off identity verification",
                -1,
                "machine UUID or name differs from the confirmed failed resource",
            ));
        }
        let ownership = machine.extra_data(self.api, &spec.ownership_key)?;
        if ownership != spec.expected_ownership_value {
            return Err(VboxError::new(
                "failed owned machine power-off marker verification",
                -1,
                "project ownership marker mismatch",
            ));
        }
        let groups = machine.groups(self.api)?;
        if groups.len() != 1 || !spec.allowed_groups.iter().any(|group| group == &groups[0]) {
            return Err(VboxError::new(
                "failed owned machine power-off group verification",
                -1,
                format!("machine has unexpected groups {groups:?}"),
            ));
        }
        if machine.state()? != MACHINE_RUNNING {
            return Err(VboxError::new(
                "failed owned machine power-off state verification",
                -1,
                "recovery power-off requires a Running failed resource",
            ));
        }
        let mut console = GuestConsole::lock(machine, self.new_session()?)?;
        let report = console.power_down(self.api)?.wait(-1)?;
        console.close()?;
        Ok(report)
    }

    pub fn close(&mut self) -> Result<()> {
        self.ensure_owner("VirtualBox::close")?;
        self.object.take();
        self.client.take();
        self.runtime.take();
        self.process_lock.take();
        Ok(())
    }

    fn object(&self) -> Result<&ComPtr<raw::IVirtualBox>> {
        self.object
            .as_ref()
            .ok_or_else(|| VboxError::new("VirtualBox", -1, "client is closed"))
    }

    fn client(&self) -> Result<&ComPtr<raw::IVirtualBoxClient>> {
        self.client
            .as_ref()
            .ok_or_else(|| VboxError::new("VirtualBox", -1, "client is closed"))
    }

    fn find_machine(&self, name_or_id: &str) -> Result<ComPtr<raw::IMachine>> {
        let object = self.object()?;
        let value = Bstr::input(self.api, name_or_id)?;
        object.out_com("IVirtualBox::FindMachine", |methods, out| {
            let find = methods
                .FindMachine
                .ok_or_else(|| VboxError::missing("IVirtualBox::FindMachine"))?;
            Ok(unsafe { find(object.as_ptr(), value.as_ptr(), out) })
        })
    }

    fn new_session(&self) -> Result<ComPtr<raw::ISession>> {
        let client = self.client()?;
        client.out_com("IVirtualBoxClient::get_Session", |methods, out| {
            let get = methods
                .get_Session
                .ok_or_else(|| VboxError::missing("IVirtualBoxClient::get_Session"))?;
            Ok(unsafe { get(client.as_ptr(), out) })
        })
    }

    fn ensure_owner(&self, operation: &str) -> Result<()> {
        if thread::current().id() != self.owner {
            return Err(VboxError::new(
                operation,
                -1,
                "VirtualBox client used from a different thread",
            ));
        }
        Ok(())
    }

    fn create_machine(
        &self,
        settings_path: &Path,
        name: &str,
        group: &str,
        os_type: &str,
    ) -> Result<ComPtr<raw::IMachine>> {
        let object = self.object()?;
        let settings = Bstr::input(self.api, &settings_path.to_string_lossy())?;
        let name = Bstr::input(self.api, name)?;
        let groups = SafeArray::input_bstrs(self.api, &[group])?;
        let os_type = Bstr::input(self.api, os_type)?;
        let empty = Bstr::input(self.api, "")?;
        object.out_com("IVirtualBox::CreateMachine", |methods, out| {
            let create = methods
                .CreateMachine
                .ok_or_else(|| VboxError::missing("IVirtualBox::CreateMachine"))?;
            Ok(unsafe {
                create(
                    object.as_ptr(),
                    settings.as_ptr(),
                    name.as_ptr(),
                    PLATFORM_X86,
                    groups.as_ptr(),
                    os_type.as_ptr(),
                    empty.as_ptr(),
                    empty.as_ptr(),
                    empty.as_ptr(),
                    empty.as_ptr(),
                    out,
                )
            })
        })
    }

    fn register_machine(&self, machine: &ComPtr<raw::IMachine>) -> Result<()> {
        let object = self.object()?;
        object.call("IVirtualBox::RegisterMachine", |methods| {
            let register = methods
                .RegisterMachine
                .ok_or_else(|| VboxError::missing("IVirtualBox::RegisterMachine"))?;
            Ok(unsafe { register(object.as_ptr(), machine.as_ptr()) })
        })
    }

    fn create_medium(&self, path: &Path) -> Result<Medium> {
        let object = self.object()?;
        let format = Bstr::input(self.api, "VDI")?;
        let location = Bstr::input(self.api, &path.to_string_lossy())?;
        let com = object.out_com("IVirtualBox::CreateMedium", |methods, out| {
            let create = methods
                .CreateMedium
                .ok_or_else(|| VboxError::missing("IVirtualBox::CreateMedium"))?;
            Ok(unsafe {
                create(
                    object.as_ptr(),
                    format.as_ptr(),
                    location.as_ptr(),
                    ACCESS_READ_WRITE,
                    DEVICE_HARD_DISK,
                    out,
                )
            })
        })?;
        Ok(Medium { api: self.api, com })
    }
}

fn abi_trace(message: &str) {
    if std::env::var_os("WINBRANCH_ABI_TRACE").is_some() {
        eprintln!("winbranch-abi-gate:{message}");
    }
}

impl Drop for VirtualBox {
    fn drop(&mut self) {
        debug_assert_eq!(thread::current().id(), self.owner);
        self.object.take();
        self.client.take();
        self.runtime.take();
        self.process_lock.take();
    }
}

struct ClientRuntime {
    api: NonNull<raw::VBOXCAPI>,
    owner: ThreadId,
    client_initialized: bool,
    glue_initialized: bool,
    _thread_affinity: PhantomData<Rc<()>>,
}

impl Drop for ClientRuntime {
    fn drop(&mut self) {
        debug_assert_eq!(thread::current().id(), self.owner);
        if self.client_initialized {
            if let Some(uninitialize) = unsafe { self.api.as_ref() }.pfnClientUninitialize {
                unsafe { uninitialize() };
            }
            self.client_initialized = false;
        }
        if self.glue_initialized {
            unsafe { raw::VBoxCGlueTerm() };
            self.glue_initialized = false;
        }
    }
}

trait Interface: Sized {
    type Vtbl;
    unsafe fn vtable(pointer: *mut Self) -> *mut Self::Vtbl;
    unsafe fn add_ref(pointer: *mut Self) -> raw::ULONG;
    unsafe fn release(pointer: *mut Self) -> raw::ULONG;
}

macro_rules! interface {
    ($interface:ty, $vtbl:ty) => {
        impl Interface for $interface {
            type Vtbl = $vtbl;

            unsafe fn vtable(pointer: *mut Self) -> *mut Self::Vtbl {
                unsafe { (*pointer).lpVtbl }
            }

            unsafe fn add_ref(pointer: *mut Self) -> raw::ULONG {
                let table = unsafe { &*Self::vtable(pointer) };
                unsafe { table.AddRef.expect("validated COM AddRef")(pointer) }
            }

            unsafe fn release(pointer: *mut Self) -> raw::ULONG {
                let table = unsafe { &*Self::vtable(pointer) };
                unsafe { table.Release.expect("validated COM Release")(pointer) }
            }
        }
    };
}

interface!(raw::IVirtualBoxClient, raw::IVirtualBoxClientVtbl);
interface!(raw::IVirtualBox, raw::IVirtualBoxVtbl);
interface!(raw::IUnattended, raw::IUnattendedVtbl);
interface!(raw::IMachine, raw::IMachineVtbl);
interface!(raw::ISession, raw::ISessionVtbl);
interface!(raw::IProgress, raw::IProgressVtbl);
interface!(raw::IMedium, raw::IMediumVtbl);
interface!(raw::IVirtualBoxErrorInfo, raw::IVirtualBoxErrorInfoVtbl);
interface!(raw::INetworkAdapter, raw::INetworkAdapterVtbl);
interface!(raw::INATEngine, raw::INATEngineVtbl);
interface!(raw::IHost, raw::IHostVtbl);
interface!(raw::IFirmwareSettings, raw::IFirmwareSettingsVtbl);
interface!(raw::IStorageController, raw::IStorageControllerVtbl);
interface!(raw::IConsole, raw::IConsoleVtbl);
interface!(raw::IDisplay, raw::IDisplayVtbl);
interface!(raw::IGuest, raw::IGuestVtbl);
interface!(raw::IGuestSession, raw::IGuestSessionVtbl);
interface!(raw::IGuestProcess, raw::IGuestProcessVtbl);
interface!(raw::IMediumAttachment, raw::IMediumAttachmentVtbl);
interface!(raw::ISnapshot, raw::ISnapshotVtbl);
interface!(raw::ISerialPort, raw::ISerialPortVtbl);
interface!(raw::IErrorInfo, raw::IErrorInfoVtbl);

struct ComPtr<I: Interface> {
    pointer: NonNull<I>,
    _thread_affinity: PhantomData<Rc<()>>,
}

impl<I: Interface> ComPtr<I> {
    unsafe fn from_owned(pointer: *mut I, operation: &str) -> Result<Self> {
        let pointer = NonNull::new(pointer)
            .ok_or_else(|| VboxError::new(operation, -1, "returned null interface pointer"))?;
        let table = unsafe { I::vtable(pointer.as_ptr()) };
        let table = unsafe { table.as_ref() }
            .ok_or_else(|| VboxError::new(operation, -1, "vtable pointer is null"))?;
        let unknown = table as *const I::Vtbl as *const raw::IUnknownVtbl;
        let unknown = unsafe { unknown.as_ref() }
            .ok_or_else(|| VboxError::new(operation, -1, "IUnknown vtable is null"))?;
        if unknown.AddRef.is_none() || unknown.Release.is_none() {
            return Err(VboxError::new(operation, -1, "COM AddRef/Release is null"));
        }
        Ok(Self {
            pointer,
            _thread_affinity: PhantomData,
        })
    }

    fn as_ptr(&self) -> *mut I {
        self.pointer.as_ptr()
    }

    fn methods(&self, operation: &str) -> Result<&I::Vtbl> {
        let table = unsafe { I::vtable(self.pointer.as_ptr()) };
        unsafe { table.as_ref() }
            .ok_or_else(|| VboxError::new(operation, -1, "vtable pointer is null"))
    }

    fn call(
        &self,
        operation: &str,
        invoke: impl FnOnce(&I::Vtbl) -> Result<raw::HRESULT>,
    ) -> Result<()> {
        let hresult = invoke(self.methods(operation)?)?;
        check_hr(operation, hresult)
    }

    fn out_com<O: Interface>(
        &self,
        operation: &str,
        invoke: impl FnOnce(&I::Vtbl, *mut *mut O) -> Result<raw::HRESULT>,
    ) -> Result<ComPtr<O>> {
        let mut pointer = ptr::null_mut();
        let hresult = invoke(self.methods(operation)?, &mut pointer)?;
        if failed(hresult) {
            if !pointer.is_null() {
                unsafe { O::release(pointer) };
            }
            return Err(VboxError::new(
                operation,
                hresult,
                "VirtualBox COM operation returned failure",
            ));
        }
        unsafe { ComPtr::from_owned(pointer, operation) }
    }

    fn out_com_optional<O: Interface>(
        &self,
        operation: &str,
        invoke: impl FnOnce(&I::Vtbl, *mut *mut O) -> Result<raw::HRESULT>,
    ) -> Result<Option<ComPtr<O>>> {
        let mut pointer = ptr::null_mut();
        let hresult = invoke(self.methods(operation)?, &mut pointer)?;
        if failed(hresult) {
            if !pointer.is_null() {
                unsafe { O::release(pointer) };
            }
            return Err(VboxError::new(
                operation,
                hresult,
                "VirtualBox COM operation returned failure",
            ));
        }
        if pointer.is_null() {
            Ok(None)
        } else {
            unsafe { ComPtr::from_owned(pointer, operation).map(Some) }
        }
    }
}

impl<I: Interface> Clone for ComPtr<I> {
    fn clone(&self) -> Self {
        unsafe { I::add_ref(self.pointer.as_ptr()) };
        Self {
            pointer: self.pointer,
            _thread_affinity: PhantomData,
        }
    }
}

impl<I: Interface> Drop for ComPtr<I> {
    fn drop(&mut self) {
        unsafe { I::release(self.pointer.as_ptr()) };
    }
}

impl ComPtr<raw::IUnattended> {
    fn set_bstr(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        operation: &str,
        value: &str,
        select: impl FnOnce(
            &raw::IUnattendedVtbl,
        ) -> Option<
            unsafe extern "C" fn(*mut raw::IUnattended, raw::BSTR) -> raw::HRESULT,
        >,
    ) -> Result<()> {
        let value = Bstr::input(api, value)?;
        self.call(operation, |methods| {
            let setter = select(methods).ok_or_else(|| VboxError::missing(operation))?;
            Ok(unsafe { setter(self.as_ptr(), value.as_ptr()) })
        })
    }

    fn get_bstr(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        operation: &str,
        select: impl FnOnce(
            &raw::IUnattendedVtbl,
        ) -> Option<
            unsafe extern "C" fn(*mut raw::IUnattended, *mut raw::BSTR) -> raw::HRESULT,
        >,
    ) -> Result<String> {
        let methods = self.methods(operation)?;
        let getter = select(methods).ok_or_else(|| VboxError::missing(operation))?;
        output_bstr(api, operation, |out| {
            Ok(unsafe { getter(self.as_ptr(), out) })
        })
    }

    fn get_bool(
        &self,
        operation: &str,
        select: impl FnOnce(
            &raw::IUnattendedVtbl,
        ) -> Option<
            unsafe extern "C" fn(*mut raw::IUnattended, *mut raw::BOOL) -> raw::HRESULT,
        >,
    ) -> Result<bool> {
        let methods = self.methods(operation)?;
        let getter = select(methods).ok_or_else(|| VboxError::missing(operation))?;
        let mut value = 0;
        check_hr(operation, unsafe { getter(self.as_ptr(), &mut value) })?;
        Ok(value != 0)
    }

    fn set_bool(
        &self,
        operation: &str,
        value: bool,
        select: impl FnOnce(
            &raw::IUnattendedVtbl,
        ) -> Option<
            unsafe extern "C" fn(*mut raw::IUnattended, raw::BOOL) -> raw::HRESULT,
        >,
    ) -> Result<()> {
        let methods = self.methods(operation)?;
        let setter = select(methods).ok_or_else(|| VboxError::missing(operation))?;
        check_hr(operation, unsafe {
            setter(self.as_ptr(), i32::from(value))
        })
    }

    fn set_u32(
        &self,
        operation: &str,
        value: u32,
        select: impl FnOnce(
            &raw::IUnattendedVtbl,
        ) -> Option<
            unsafe extern "C" fn(*mut raw::IUnattended, raw::ULONG) -> raw::HRESULT,
        >,
    ) -> Result<()> {
        let methods = self.methods(operation)?;
        let setter = select(methods).ok_or_else(|| VboxError::missing(operation))?;
        check_hr(operation, unsafe { setter(self.as_ptr(), value) })
    }

    fn get_bstr_array(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        operation: &str,
        select: impl FnOnce(
            &raw::IUnattendedVtbl,
        ) -> Option<
            unsafe extern "C" fn(*mut raw::IUnattended, *mut *mut raw::SAFEARRAY) -> raw::HRESULT,
        >,
    ) -> Result<Vec<String>> {
        let methods = self.methods(operation)?;
        let getter = select(methods).ok_or_else(|| VboxError::missing(operation))?;
        let array = SafeArray::output(api, operation, |out| unsafe { getter(self.as_ptr(), out) })?;
        array.to_bstrs(operation)
    }

    fn get_u32_array(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        operation: &str,
        select: impl FnOnce(
            &raw::IUnattendedVtbl,
        ) -> Option<
            unsafe extern "C" fn(*mut raw::IUnattended, *mut *mut raw::SAFEARRAY) -> raw::HRESULT,
        >,
    ) -> Result<Vec<u32>> {
        let methods = self.methods(operation)?;
        let getter = select(methods).ok_or_else(|| VboxError::missing(operation))?;
        let array = SafeArray::output(api, operation, |out| unsafe { getter(self.as_ptr(), out) })?;
        array.to_u32s(operation)
    }

    fn detection(&self, api: NonNull<raw::VBOXCAPI>) -> Result<IsoDetection> {
        let names = self.get_bstr_array(api, "IUnattended::get_DetectedImageNames", |methods| {
            methods.get_DetectedImageNames
        })?;
        let indices =
            self.get_u32_array(api, "IUnattended::get_DetectedImageIndices", |methods| {
                methods.get_DetectedImageIndices
            })?;
        Ok(IsoDetection {
            os_type_id: self.get_bstr(api, "IUnattended::get_DetectedOSTypeId", |methods| {
                methods.get_DetectedOSTypeId
            })?,
            version: self.get_bstr(api, "IUnattended::get_DetectedOSVersion", |methods| {
                methods.get_DetectedOSVersion
            })?,
            flavor: self.get_bstr(api, "IUnattended::get_DetectedOSFlavor", |methods| {
                methods.get_DetectedOSFlavor
            })?,
            languages: self.get_bstr(api, "IUnattended::get_DetectedOSLanguages", |methods| {
                methods.get_DetectedOSLanguages
            })?,
            hints: self.get_bstr(api, "IUnattended::get_DetectedOSHints", |methods| {
                methods.get_DetectedOSHints
            })?,
            unattended_supported: self
                .get_bool("IUnattended::get_IsUnattendedInstallSupported", |methods| {
                    methods.get_IsUnattendedInstallSupported
                })?,
            images: indices
                .into_iter()
                .enumerate()
                .map(|(position, index)| DetectedImage {
                    index,
                    name: names
                        .get(position)
                        .cloned()
                        .unwrap_or_else(|| format!("image-{index}")),
                })
                .collect(),
        })
    }
}

struct GuestConsole {
    session: ComPtr<raw::ISession>,
    console: Option<ComPtr<raw::IConsole>>,
    guest: Option<ComPtr<raw::IGuest>>,
    unlocked: bool,
}

impl GuestConsole {
    fn lock(machine: ComPtr<raw::IMachine>, session: ComPtr<raw::ISession>) -> Result<Self> {
        machine.call("IMachine::LockMachine(shared)", |methods| {
            let lock = methods
                .LockMachine
                .ok_or_else(|| VboxError::missing("IMachine::LockMachine"))?;
            Ok(unsafe { lock(machine.as_ptr(), session.as_ptr(), LOCK_SHARED) })
        })?;
        let result = (|| {
            let console = session.out_com("ISession::get_Console", |methods, out| {
                let get = methods
                    .get_Console
                    .ok_or_else(|| VboxError::missing("ISession::get_Console"))?;
                Ok(unsafe { get(session.as_ptr(), out) })
            })?;
            let guest = console.out_com("IConsole::get_Guest", |methods, out| {
                let get = methods
                    .get_Guest
                    .ok_or_else(|| VboxError::missing("IConsole::get_Guest"))?;
                Ok(unsafe { get(console.as_ptr(), out) })
            })?;
            Ok((console, guest))
        })();
        drop(machine);
        match result {
            Ok((console, guest)) => Ok(Self {
                session,
                console: Some(console),
                guest: Some(guest),
                unlocked: false,
            }),
            Err(error) => {
                let _ = unlock_session(&session);
                Err(error)
            }
        }
    }

    fn additions_version(&self, api: NonNull<raw::VBOXCAPI>) -> Result<String> {
        let guest = self
            .guest
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestConsole", -1, "guest is closed"))?;
        let methods = guest.methods("IGuest::get_AdditionsVersion")?;
        let get = methods
            .get_AdditionsVersion
            .ok_or_else(|| VboxError::missing("IGuest::get_AdditionsVersion"))?;
        output_bstr(api, "IGuest::get_AdditionsVersion", |out| {
            Ok(unsafe { get(guest.as_ptr(), out) })
        })
    }

    fn additions_run_level(&self) -> Result<i32> {
        let guest = self
            .guest
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestConsole", -1, "guest is closed"))?;
        let get = guest
            .methods("IGuest::get_AdditionsRunLevel")?
            .get_AdditionsRunLevel
            .ok_or_else(|| VboxError::missing("IGuest::get_AdditionsRunLevel"))?;
        let mut level = 0;
        check_hr("IGuest::get_AdditionsRunLevel", unsafe {
            get(guest.as_ptr(), &mut level)
        })?;
        Ok(level)
    }

    fn facility_status(&self, facility: raw::AdditionsFacilityType) -> Result<(i64, i32)> {
        let guest = self
            .guest
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestConsole", -1, "guest is closed"))?;
        let get = guest
            .methods("IGuest::GetFacilityStatus")?
            .GetFacilityStatus
            .ok_or_else(|| VboxError::missing("IGuest::GetFacilityStatus"))?;
        let mut timestamp = 0;
        let mut status =
            raw::__MIDL___MIDL_itf_VirtualBox_0000_0000_0067_AdditionsFacilityStatus_Unknown;
        check_hr("IGuest::GetFacilityStatus", unsafe {
            get(guest.as_ptr(), facility, &mut timestamp, &mut status)
        })?;
        Ok((timestamp, status))
    }

    fn guest_entered_acpi_mode(&self) -> Result<bool> {
        let console = self
            .console
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestConsole", -1, "console is closed"))?;
        let get = console
            .methods("IConsole::GetGuestEnteredACPIMode")?
            .GetGuestEnteredACPIMode
            .ok_or_else(|| VboxError::missing("IConsole::GetGuestEnteredACPIMode"))?;
        let mut entered = 0;
        check_hr("IConsole::GetGuestEnteredACPIMode", unsafe {
            get(console.as_ptr(), &mut entered)
        })?;
        Ok(entered != 0)
    }

    fn power_button(&self) -> Result<()> {
        let console = self
            .console
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestConsole", -1, "console is closed"))?;
        console.call("IConsole::PowerButton", |methods| {
            let power_button = methods
                .PowerButton
                .ok_or_else(|| VboxError::missing("IConsole::PowerButton"))?;
            Ok(unsafe { power_button(console.as_ptr()) })
        })
    }

    fn power_button_handled(&self) -> Result<bool> {
        let console = self
            .console
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestConsole", -1, "console is closed"))?;
        let get = console
            .methods("IConsole::GetPowerButtonHandled")?
            .GetPowerButtonHandled
            .ok_or_else(|| VboxError::missing("IConsole::GetPowerButtonHandled"))?;
        let mut handled = 0;
        check_hr("IConsole::GetPowerButtonHandled", unsafe {
            get(console.as_ptr(), &mut handled)
        })?;
        Ok(handled != 0)
    }

    fn guest_shutdown(&self, api: NonNull<raw::VBOXCAPI>) -> Result<()> {
        let guest = self
            .guest
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestConsole", -1, "guest is closed"))?;
        let shutdown = guest
            .methods("IGuest::Shutdown")?
            .Shutdown
            .ok_or_else(|| VboxError::missing("IGuest::Shutdown"))?;
        let flags = SafeArray::input_i32s(
            api,
            &[raw::__MIDL___MIDL_itf_VirtualBox_0000_0000_0070_GuestShutdownFlag_PowerOff],
        )?;
        check_hr("IGuest::Shutdown", unsafe {
            shutdown(guest.as_ptr(), flags.as_ptr())
        })
    }

    fn display(&self) -> Result<ComPtr<raw::IDisplay>> {
        let console = self
            .console
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestConsole", -1, "console is closed"))?;
        console.out_com("IConsole::get_Display", |methods, out| {
            let get = methods
                .get_Display
                .ok_or_else(|| VboxError::missing("IConsole::get_Display"))?;
            Ok(unsafe { get(console.as_ptr(), out) })
        })
    }

    fn reset(&self) -> Result<()> {
        let console = self
            .console
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestConsole", -1, "console is closed"))?;
        console.call("IConsole::Reset", |methods| {
            let reset = methods
                .Reset
                .ok_or_else(|| VboxError::missing("IConsole::Reset"))?;
            Ok(unsafe { reset(console.as_ptr()) })
        })
    }

    fn power_down(&self, api: NonNull<raw::VBOXCAPI>) -> Result<Progress> {
        let console = self
            .console
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestConsole", -1, "console is closed"))?;
        let methods = console.methods("IConsole::PowerDown")?;
        let power_down = methods
            .PowerDown
            .ok_or_else(|| VboxError::missing("IConsole::PowerDown"))?;
        let mut pointer = ptr::null_mut();
        check_hr("IConsole::PowerDown", unsafe {
            power_down(console.as_ptr(), &mut pointer)
        })?;
        Ok(Progress {
            api,
            com: unsafe { ComPtr::from_owned(pointer, "IConsole::PowerDown")? },
        })
    }

    fn close(&mut self) -> Result<()> {
        self.guest.take();
        self.console.take();
        if !self.unlocked {
            unlock_session(&self.session)?;
            self.unlocked = true;
        }
        Ok(())
    }
}

impl Drop for GuestConsole {
    fn drop(&mut self) {
        self.guest.take();
        self.console.take();
        if !self.unlocked {
            let _ = unlock_session(&self.session);
            self.unlocked = true;
        }
    }
}

struct GuestControlSession {
    console: GuestConsole,
    session: Option<ComPtr<raw::IGuestSession>>,
    closed: bool,
}

impl GuestControlSession {
    fn open(
        console: GuestConsole,
        api: NonNull<raw::VBOXCAPI>,
        user: &str,
        password: &str,
        domain: &str,
        session_name: &str,
        timeout: Duration,
    ) -> Result<Self> {
        let user = Bstr::input(api, user)?;
        let password = Bstr::input(api, password)?;
        let domain = Bstr::input(api, domain)?;
        let name = Bstr::input(api, session_name)?;
        let guest = console
            .guest
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestControlSession", -1, "guest is closed"))?;
        let session = guest.out_com("IGuest::CreateSession", |methods, out| {
            let create = methods
                .CreateSession
                .ok_or_else(|| VboxError::missing("IGuest::CreateSession"))?;
            Ok(unsafe {
                create(
                    guest.as_ptr(),
                    user.as_ptr(),
                    password.as_ptr(),
                    domain.as_ptr(),
                    name.as_ptr(),
                    out,
                )
            })
        })?;
        let wait = session
            .methods("IGuestSession::WaitFor")?
            .WaitFor
            .ok_or_else(|| VboxError::missing("IGuestSession::WaitFor"))?;
        let mut reason = 0;
        let wait_hresult = unsafe {
            wait(
                session.as_ptr(),
                GUEST_SESSION_WAIT_START,
                duration_millis_u32(timeout, "guest session timeout")?,
                &mut reason,
            )
        };
        if failed(wait_hresult) {
            let message = take_exception_message(api)
                .unwrap_or_else(|| "VirtualBox guest session wait failed".to_owned());
            let _ = close_guest_session(&session);
            return Err(VboxError::new(
                "IGuestSession::WaitFor(Start)",
                wait_hresult,
                message,
            ));
        }
        let status = guest_session_status(&session)?;
        if reason != GUEST_SESSION_WAIT_RESULT_START || status != GUEST_SESSION_STATUS_STARTED {
            let _ = close_guest_session(&session);
            return Err(VboxError::new(
                "IGuestSession start verification",
                -1,
                format!("wait result {reason}, status {status}"),
            ));
        }
        Ok(Self {
            console,
            session: Some(session),
            closed: false,
        })
    }

    fn execute_process(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        request: &GuestProcessRequest<'_>,
    ) -> Result<GuestProcessReport> {
        if request.executable.is_empty() {
            return Err(VboxError::new(
                "IGuestSession::ProcessCreate",
                -1,
                "executable path is empty",
            ));
        }
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestControlSession", -1, "session is closed"))?;
        let executable_bstr = Bstr::input(api, request.executable)?;
        let mut argv = Vec::with_capacity(request.arguments.len() + 1);
        argv.push(request.executable);
        argv.extend_from_slice(request.arguments);
        let argv = SafeArray::input_bstrs(api, &argv)?;
        let cwd = Bstr::input(api, request.working_directory)?;
        let environment = SafeArray::input_bstrs(api, request.environment_changes)?;
        let flags = SafeArray::input_i32s(
            api,
            &[
                PROCESS_CREATE_HIDDEN,
                PROCESS_CREATE_WAIT_STDOUT,
                PROCESS_CREATE_WAIT_STDERR,
            ],
        )?;
        let process = session.out_com("IGuestSession::ProcessCreate", |methods, out| {
            let create = methods
                .ProcessCreate
                .ok_or_else(|| VboxError::missing("IGuestSession::ProcessCreate"))?;
            Ok(unsafe {
                create(
                    session.as_ptr(),
                    executable_bstr.as_ptr(),
                    argv.as_ptr(),
                    cwd.as_ptr(),
                    environment.as_ptr(),
                    flags.as_ptr(),
                    duration_millis_u32(request.timeout, "guest process timeout")?,
                    out,
                )
            })
        })?;
        let pid = guest_process_pid(&process)?;
        let wait = process
            .methods("IGuestProcess::WaitFor")?
            .WaitForArray
            .ok_or_else(|| VboxError::missing("IGuestProcess::WaitForArray"))?;
        let start_flags = SafeArray::input_i32s(api, &[PROCESS_WAIT_START as i32])?;
        let mut start_reason = 0;
        check_hr("IGuestProcess::WaitForArray(Start)", unsafe {
            wait(
                process.as_ptr(),
                start_flags.as_ptr(),
                duration_millis_u32(
                    request.timeout.min(Duration::from_secs(30)),
                    "guest process start timeout",
                )?,
                &mut start_reason,
            )
        })?;
        if start_reason != PROCESS_WAIT_RESULT_START {
            let status = guest_process_status(&process)?;
            return Err(VboxError::new(
                "IGuestProcess::WaitForArray(Start)",
                -1,
                format!("unexpected wait result {start_reason}, process status {status}"),
            ));
        }
        let wait_flags = SafeArray::input_i32s(
            api,
            &[
                PROCESS_WAIT_TERMINATE as i32,
                PROCESS_WAIT_STDOUT as i32,
                PROCESS_WAIT_STDERR as i32,
            ],
        )?;
        let deadline = Instant::now()
            .checked_add(request.timeout)
            .ok_or_else(|| VboxError::new("guest process timeout", -1, "deadline overflow"))?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut stdout_truncated = false;
        let mut stderr_truncated = false;
        loop {
            if request.cancel_requested.is_some_and(|check| check()) {
                let terminate = process
                    .methods("IGuestProcess::Terminate")?
                    .Terminate
                    .ok_or_else(|| VboxError::missing("IGuestProcess::Terminate"))?;
                let terminate_hresult = unsafe { terminate(process.as_ptr()) };
                let termination = if failed(terminate_hresult) {
                    format!(
                        "termination request failed: {}",
                        take_exception_message(api)
                            .unwrap_or_else(|| format!("HRESULT {terminate_hresult:#x}"))
                    )
                } else {
                    "termination requested".to_owned()
                };
                return Err(VboxError::new(
                    "IGuestProcess::WaitFor",
                    -1,
                    format!("guest process canceled; {termination}"),
                ));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let terminate = process
                    .methods("IGuestProcess::Terminate")?
                    .Terminate
                    .ok_or_else(|| VboxError::missing("IGuestProcess::Terminate"))?;
                let terminate_hresult = unsafe { terminate(process.as_ptr()) };
                let termination = if failed(terminate_hresult) {
                    format!(
                        "termination request failed: {}",
                        take_exception_message(api)
                            .unwrap_or_else(|| format!("HRESULT {terminate_hresult:#x}"))
                    )
                } else {
                    "termination requested".to_owned()
                };
                return Err(VboxError::new(
                    "IGuestProcess::WaitFor",
                    -1,
                    format!("guest process timed out; {termination}"),
                ));
            }
            let mut reason = 0;
            let wait_slice = remaining.min(Duration::from_secs(1));
            check_hr("IGuestProcess::WaitForArray", unsafe {
                wait(
                    process.as_ptr(),
                    wait_flags.as_ptr(),
                    duration_millis_u32(wait_slice, "guest process wait timeout")?,
                    &mut reason,
                )
            })?;
            match reason {
                PROCESS_WAIT_RESULT_STDOUT => append_capture(
                    &mut stdout,
                    read_guest_process(api, &process, 1, Duration::from_secs(1))?,
                    &mut stdout_truncated,
                ),
                PROCESS_WAIT_RESULT_STDERR => append_capture(
                    &mut stderr,
                    read_guest_process(api, &process, 2, Duration::from_secs(1))?,
                    &mut stderr_truncated,
                ),
                PROCESS_WAIT_RESULT_TERMINATE => break,
                PROCESS_WAIT_RESULT_TIMEOUT => {}
                PROCESS_WAIT_RESULT_ERROR => {
                    return Err(VboxError::new(
                        "IGuestProcess::WaitForArray",
                        -1,
                        "guest process wait returned error",
                    ));
                }
                PROCESS_WAIT_RESULT_FLAG_NOT_SUPPORTED => {
                    append_capture(
                        &mut stdout,
                        read_guest_process(api, &process, 1, Duration::from_secs(1))?,
                        &mut stdout_truncated,
                    );
                    append_capture(
                        &mut stderr,
                        read_guest_process(api, &process, 2, Duration::from_secs(1))?,
                        &mut stderr_truncated,
                    );
                }
                value => {
                    return Err(VboxError::new(
                        "IGuestProcess::WaitForArray",
                        -1,
                        format!("guest returned unexpected process wait result {value}"),
                    ));
                }
            }
        }
        let status_code = guest_process_status(&process)?;
        let exit_code = guest_process_exit_code(&process)?;
        let stdout_text = String::from_utf8_lossy(&stdout).into_owned();
        let stderr_text = String::from_utf8_lossy(&stderr).into_owned();
        Ok(GuestProcessReport {
            pid,
            status_code,
            terminated_normally: status_code == PROCESS_STATUS_TERMINATED_NORMALLY,
            exit_code,
            stdout: stdout_text,
            stderr: stderr_text,
            stdout_bytes: stdout,
            stderr_bytes: stderr,
            stdout_truncated,
            stderr_truncated,
        })
    }

    fn copy_file(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        source: &str,
        destination: &str,
        timeout: Duration,
        to_guest: bool,
    ) -> Result<ProgressReport> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| VboxError::new("GuestControlSession", -1, "session is closed"))?;
        let source = Bstr::input(api, source)?;
        let destination = Bstr::input(api, destination)?;
        let flags = SafeArray::input_i32s(api, &[])?;
        let operation = if to_guest {
            "IGuestSession::FileCopyToGuest"
        } else {
            "IGuestSession::FileCopyFromGuest"
        };
        let methods = session.methods(operation)?;
        let copy = if to_guest {
            methods
                .FileCopyToGuest
                .ok_or_else(|| VboxError::missing(operation))?
        } else {
            methods
                .FileCopyFromGuest
                .ok_or_else(|| VboxError::missing(operation))?
        };
        let mut pointer = ptr::null_mut();
        check_hr(operation, unsafe {
            copy(
                session.as_ptr(),
                source.as_ptr(),
                destination.as_ptr(),
                flags.as_ptr(),
                &mut pointer,
            )
        })?;
        Progress {
            api,
            com: unsafe { ComPtr::from_owned(pointer, operation)? },
        }
        .wait(duration_millis_i32(timeout, "guest copy timeout")?)
    }

    fn close(&mut self) -> Result<()> {
        if let Some(session) = self.session.take() {
            close_guest_session(&session)?;
            drop(session);
        }
        self.console.close()?;
        self.closed = true;
        Ok(())
    }
}

impl Drop for GuestControlSession {
    fn drop(&mut self) {
        if !self.closed {
            if let Some(session) = self.session.take() {
                let _ = close_guest_session(&session);
            }
            let _ = self.console.close();
            self.closed = true;
        }
    }
}

fn guest_session_status(session: &ComPtr<raw::IGuestSession>) -> Result<i32> {
    let get = session
        .methods("IGuestSession::get_Status")?
        .get_Status
        .ok_or_else(|| VboxError::missing("IGuestSession::get_Status"))?;
    let mut status = 0;
    check_hr("IGuestSession::get_Status", unsafe {
        get(session.as_ptr(), &mut status)
    })?;
    Ok(status)
}

fn close_guest_session(session: &ComPtr<raw::IGuestSession>) -> Result<()> {
    session.call("IGuestSession::Close", |methods| {
        let close = methods
            .Close
            .ok_or_else(|| VboxError::missing("IGuestSession::Close"))?;
        Ok(unsafe { close(session.as_ptr()) })
    })
}

fn guest_process_pid(process: &ComPtr<raw::IGuestProcess>) -> Result<u32> {
    let get = process
        .methods("IGuestProcess::get_PID")?
        .get_PID
        .ok_or_else(|| VboxError::missing("IGuestProcess::get_PID"))?;
    let mut value = 0;
    check_hr("IGuestProcess::get_PID", unsafe {
        get(process.as_ptr(), &mut value)
    })?;
    Ok(value)
}

fn guest_process_status(process: &ComPtr<raw::IGuestProcess>) -> Result<i32> {
    let get = process
        .methods("IGuestProcess::get_Status")?
        .get_Status
        .ok_or_else(|| VboxError::missing("IGuestProcess::get_Status"))?;
    let mut value = 0;
    check_hr("IGuestProcess::get_Status", unsafe {
        get(process.as_ptr(), &mut value)
    })?;
    Ok(value)
}

fn guest_process_exit_code(process: &ComPtr<raw::IGuestProcess>) -> Result<i32> {
    let get = process
        .methods("IGuestProcess::get_ExitCode")?
        .get_ExitCode
        .ok_or_else(|| VboxError::missing("IGuestProcess::get_ExitCode"))?;
    let mut value = 0;
    check_hr("IGuestProcess::get_ExitCode", unsafe {
        get(process.as_ptr(), &mut value)
    })?;
    Ok(value)
}

fn read_guest_process(
    api: NonNull<raw::VBOXCAPI>,
    process: &ComPtr<raw::IGuestProcess>,
    handle: u32,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let read = process
        .methods("IGuestProcess::Read")?
        .Read
        .ok_or_else(|| VboxError::missing("IGuestProcess::Read"))?;
    let timeout_ms = duration_millis_u32(timeout, "guest process read timeout")?;
    let data = SafeArray::output(api, "IGuestProcess::Read", |out| unsafe {
        read(process.as_ptr(), handle, 64 * 1024, timeout_ms, out)
    })?;
    data.to_bytes("IGuestProcess::Read")
}

fn append_capture(output: &mut Vec<u8>, data: Vec<u8>, truncated: &mut bool) {
    let remaining = MAX_CAPTURE_BYTES.saturating_sub(output.len());
    let captured = remaining.min(data.len());
    output.extend_from_slice(&data[..captured]);
    *truncated |= captured < data.len();
}

fn duration_millis_u32(duration: Duration, operation: &str) -> Result<u32> {
    u32::try_from(duration.as_millis())
        .map_err(|_| VboxError::new(operation, -1, "duration exceeds u32 milliseconds"))
}

fn duration_millis_i32(duration: Duration, operation: &str) -> Result<i32> {
    i32::try_from(duration.as_millis())
        .map_err(|_| VboxError::new(operation, -1, "duration exceeds i32 milliseconds"))
}

fn take_exception_message(api: NonNull<raw::VBOXCAPI>) -> Option<String> {
    let get_exception = unsafe { api.as_ref() }.pfnGetException?;
    let mut pointer = ptr::null_mut();
    let hresult = unsafe { get_exception(&mut pointer) };
    if failed(hresult) || pointer.is_null() {
        return None;
    }
    let error =
        unsafe { ComPtr::<raw::IErrorInfo>::from_owned(pointer, "pfnGetException") }.ok()?;
    let get_description = error
        .methods("IErrorInfo::GetDescription")
        .ok()?
        .GetDescription?;
    output_bstr(api, "IErrorInfo::GetDescription", |out| {
        Ok(unsafe { get_description(error.as_ptr(), out) })
    })
    .ok()
}

fn unlock_session(session: &ComPtr<raw::ISession>) -> Result<()> {
    session.call("ISession::UnlockMachine", |methods| {
        let unlock = methods
            .UnlockMachine
            .ok_or_else(|| VboxError::missing("ISession::UnlockMachine"))?;
        Ok(unsafe { unlock(session.as_ptr()) })
    })
}

impl ComPtr<raw::IVirtualBox> {
    fn get_interface_array<T: Interface, R>(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        operation: &str,
        invoke: impl FnOnce(&raw::IVirtualBoxVtbl, *mut *mut raw::SAFEARRAY) -> Result<raw::HRESULT>,
        mut map: impl FnMut(&InterfaceOutArray<T>, *mut T) -> Result<R>,
    ) -> Result<Vec<R>> {
        let allocate = unsafe { api.as_ref() }
            .pfnSafeArrayOutParamAlloc
            .ok_or_else(|| VboxError::missing("pfnSafeArrayOutParamAlloc"))?;
        let mut pointer = unsafe { allocate() };
        let hresult = invoke(self.methods(operation)?, &mut pointer)?;
        let array = unsafe { SafeArray::from_raw(api, pointer) };
        check_hr(operation, hresult)?;
        let array =
            array.ok_or_else(|| VboxError::new(operation, -1, "returned null SAFEARRAY"))?;
        let values = InterfaceOutArray::copy(api, &array, operation)?;
        values
            .pointers()
            .iter()
            .copied()
            .map(|value| map(&values, value))
            .collect()
    }
}

impl ComPtr<raw::IMachine> {
    fn summary(&self, api: NonNull<raw::VBOXCAPI>) -> Result<MachineSummary> {
        let methods = self.methods("IMachine")?;
        let name = output_bstr(api, "IMachine::get_Name", |out| {
            let get = methods
                .get_Name
                .ok_or_else(|| VboxError::missing("IMachine::get_Name"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })?;
        let id = output_bstr(api, "IMachine::get_Id", |out| {
            let get = methods
                .get_Id
                .ok_or_else(|| VboxError::missing("IMachine::get_Id"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })?;
        Ok(MachineSummary { id, name })
    }

    fn unregister(&self, api: NonNull<raw::VBOXCAPI>) -> Result<SafeArray> {
        let methods = self.methods("IMachine::Unregister")?;
        let unregister = methods
            .Unregister
            .ok_or_else(|| VboxError::missing("IMachine::Unregister"))?;
        SafeArray::output(api, "IMachine::Unregister", |out| unsafe {
            unregister(self.as_ptr(), CLEANUP_FULL, out)
        })
    }

    fn delete_config(&self, media: &SafeArray) -> Result<Progress> {
        let methods = self.methods("IMachine::DeleteConfig")?;
        let delete = methods
            .DeleteConfig
            .ok_or_else(|| VboxError::missing("IMachine::DeleteConfig"))?;
        let mut pointer = ptr::null_mut();
        let hresult = unsafe { delete(self.as_ptr(), media.as_ptr(), &mut pointer) };
        check_hr("IMachine::DeleteConfig", hresult)?;
        Ok(Progress {
            api: media.api,
            com: unsafe { ComPtr::from_owned(pointer, "IMachine::DeleteConfig")? },
        })
    }

    fn state(&self) -> Result<raw::MachineState> {
        let methods = self.methods("IMachine::get_State")?;
        let get = methods
            .get_State
            .ok_or_else(|| VboxError::missing("IMachine::get_State"))?;
        let mut state = 0;
        check_hr("IMachine::get_State", unsafe {
            get(self.as_ptr(), &mut state)
        })?;
        Ok(state)
    }

    fn snapshot_count(&self) -> Result<u32> {
        let methods = self.methods("IMachine::get_SnapshotCount")?;
        let get = methods
            .get_SnapshotCount
            .ok_or_else(|| VboxError::missing("IMachine::get_SnapshotCount"))?;
        let mut count = 0;
        check_hr("IMachine::get_SnapshotCount", unsafe {
            get(self.as_ptr(), &mut count)
        })?;
        Ok(count)
    }

    fn current_snapshot(&self) -> Result<Option<ComPtr<raw::ISnapshot>>> {
        self.out_com_optional("IMachine::get_CurrentSnapshot", |methods, out| {
            let get = methods
                .get_CurrentSnapshot
                .ok_or_else(|| VboxError::missing("IMachine::get_CurrentSnapshot"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })
    }

    fn current_state_modified(&self) -> Result<bool> {
        let methods = self.methods("IMachine::get_CurrentStateModified")?;
        let get = methods
            .get_CurrentStateModified
            .ok_or_else(|| VboxError::missing("IMachine::get_CurrentStateModified"))?;
        let mut modified = 0;
        check_hr("IMachine::get_CurrentStateModified", unsafe {
            get(self.as_ptr(), &mut modified)
        })?;
        Ok(modified != 0)
    }

    fn session_state(&self) -> Result<i32> {
        let methods = self.methods("IMachine::get_SessionState")?;
        let get = methods
            .get_SessionState
            .ok_or_else(|| VboxError::missing("IMachine::get_SessionState"))?;
        let mut state = 0;
        check_hr("IMachine::get_SessionState", unsafe {
            get(self.as_ptr(), &mut state)
        })?;
        Ok(state)
    }

    fn storage_attachments(&self, api: NonNull<raw::VBOXCAPI>) -> Result<Vec<StorageAttachment>> {
        let methods = self.methods("IMachine::get_MediumAttachments")?;
        let get = methods
            .get_MediumAttachments
            .ok_or_else(|| VboxError::missing("IMachine::get_MediumAttachments"))?;
        let array = SafeArray::output(api, "IMachine::get_MediumAttachments", |out| unsafe {
            get(self.as_ptr(), out)
        })?;
        let attachments = InterfaceOutArray::<raw::IMediumAttachment>::copy(
            api,
            &array,
            "IMachine::get_MediumAttachments",
        )?;
        let mut result = Vec::new();
        for attachment in attachments.pointers().iter().copied() {
            let methods =
                unsafe { borrowed_methods(&attachments, attachment, "IMediumAttachment")? };
            let controller = output_bstr(api, "IMediumAttachment::get_Controller", |out| {
                let get = methods
                    .get_Controller
                    .ok_or_else(|| VboxError::missing("IMediumAttachment::get_Controller"))?;
                Ok(unsafe { get(attachment, out) })
            })?;
            let mut port = 0;
            let mut device = 0;
            let mut device_type = DEVICE_NULL;
            let get_port = methods
                .get_Port
                .ok_or_else(|| VboxError::missing("IMediumAttachment::get_Port"))?;
            let get_device = methods
                .get_Device
                .ok_or_else(|| VboxError::missing("IMediumAttachment::get_Device"))?;
            let get_type = methods
                .get_Type
                .ok_or_else(|| VboxError::missing("IMediumAttachment::get_Type"))?;
            check_hr("IMediumAttachment::get_Port", unsafe {
                get_port(attachment, &mut port)
            })?;
            check_hr("IMediumAttachment::get_Device", unsafe {
                get_device(attachment, &mut device)
            })?;
            check_hr("IMediumAttachment::get_Type", unsafe {
                get_type(attachment, &mut device_type)
            })?;
            let get_medium = methods
                .get_Medium
                .ok_or_else(|| VboxError::missing("IMediumAttachment::get_Medium"))?;
            let mut medium_pointer = ptr::null_mut();
            let hresult = unsafe { get_medium(attachment, &mut medium_pointer) };
            check_hr("IMediumAttachment::get_Medium", hresult)?;
            let mut medium_chain = Vec::new();
            if !medium_pointer.is_null() {
                let mut medium = unsafe {
                    ComPtr::<raw::IMedium>::from_owned(
                        medium_pointer,
                        "IMediumAttachment::get_Medium",
                    )?
                };
                let mut visited = HashSet::new();
                for _ in 0..128 {
                    let record = medium.storage_medium(api)?;
                    if !visited.insert(record.id.clone()) {
                        return Err(VboxError::new(
                            "IMedium parent chain verification",
                            -1,
                            "medium chain contains a cycle",
                        ));
                    }
                    medium_chain.push(record);
                    match medium.out_com_optional("IMedium::get_Parent", |methods, out| {
                        let get = methods
                            .get_Parent
                            .ok_or_else(|| VboxError::missing("IMedium::get_Parent"))?;
                        Ok(unsafe { get(medium.as_ptr(), out) })
                    })? {
                        Some(parent) => medium = parent,
                        None => break,
                    }
                }
                if medium_chain.len() == 128 {
                    return Err(VboxError::new(
                        "IMedium parent chain verification",
                        -1,
                        "medium chain exceeded 128 parents",
                    ));
                }
            }
            result.push(StorageAttachment {
                controller,
                port,
                device,
                device_type,
                medium_chain,
            });
        }
        result.sort_by(|left, right| {
            (&left.controller, left.port, left.device).cmp(&(
                &right.controller,
                right.port,
                right.device,
            ))
        });
        Ok(result)
    }

    fn os_type_id(&self, api: NonNull<raw::VBOXCAPI>) -> Result<String> {
        let methods = self.methods("IMachine::get_OSTypeId")?;
        output_bstr(api, "IMachine::get_OSTypeId", |out| {
            let get = methods
                .get_OSTypeId
                .ok_or_else(|| VboxError::missing("IMachine::get_OSTypeId"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })
    }

    fn extra_data(&self, api: NonNull<raw::VBOXCAPI>, key: &str) -> Result<String> {
        let key = Bstr::input(api, key)?;
        let methods = self.methods("IMachine::GetExtraData")?;
        output_bstr(api, "IMachine::GetExtraData", |out| {
            let get = methods
                .GetExtraData
                .ok_or_else(|| VboxError::missing("IMachine::GetExtraData"))?;
            Ok(unsafe { get(self.as_ptr(), key.as_ptr(), out) })
        })
    }

    fn groups(&self, api: NonNull<raw::VBOXCAPI>) -> Result<Vec<String>> {
        let methods = self.methods("IMachine::get_Groups")?;
        let get = methods
            .get_Groups
            .ok_or_else(|| VboxError::missing("IMachine::get_Groups"))?;
        let groups = SafeArray::output(api, "IMachine::get_Groups", |out| unsafe {
            get(self.as_ptr(), out)
        })?;
        groups.to_bstrs("IMachine::get_Groups")
    }

    fn mac_address(&self, api: NonNull<raw::VBOXCAPI>) -> Result<String> {
        let adapter: ComPtr<raw::INetworkAdapter> =
            self.out_com("IMachine::GetNetworkAdapter", |methods, out| {
                let get = methods
                    .GetNetworkAdapter
                    .ok_or_else(|| VboxError::missing("IMachine::GetNetworkAdapter"))?;
                Ok(unsafe { get(self.as_ptr(), 0, out) })
            })?;
        let methods = adapter.methods("INetworkAdapter::get_MACAddress")?;
        output_bstr(api, "INetworkAdapter::get_MACAddress", |out| {
            let get = methods
                .get_MACAddress
                .ok_or_else(|| VboxError::missing("INetworkAdapter::get_MACAddress"))?;
            Ok(unsafe { get(adapter.as_ptr(), out) })
        })
    }

    fn nat_engine(&self) -> Result<ComPtr<raw::INATEngine>> {
        let adapter: ComPtr<raw::INetworkAdapter> =
            self.out_com("IMachine::GetNetworkAdapter", |methods, out| {
                let get = methods
                    .GetNetworkAdapter
                    .ok_or_else(|| VboxError::missing("IMachine::GetNetworkAdapter"))?;
                Ok(unsafe { get(self.as_ptr(), 0, out) })
            })?;
        adapter.out_com("INetworkAdapter::get_NATEngine", |methods, out| {
            let get = methods
                .get_NATEngine
                .ok_or_else(|| VboxError::missing("INetworkAdapter::get_NATEngine"))?;
            Ok(unsafe { get(adapter.as_ptr(), out) })
        })
    }

    fn nat_redirects(&self, api: NonNull<raw::VBOXCAPI>) -> Result<Vec<NatRedirectRule>> {
        let engine = self.nat_engine()?;
        let methods = engine.methods("INATEngine::get_Redirects")?;
        let get = methods
            .get_Redirects
            .ok_or_else(|| VboxError::missing("INATEngine::get_Redirects"))?;
        let array = SafeArray::output(api, "INATEngine::get_Redirects", |out| unsafe {
            get(engine.as_ptr(), out)
        })?;
        array
            .to_bstrs("INATEngine::get_Redirects")?
            .into_iter()
            .map(|entry| parse_nat_redirect(&entry))
            .collect()
    }

    fn find_snapshot(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        snapshot_id: &str,
    ) -> Result<ComPtr<raw::ISnapshot>> {
        let snapshot_id = Bstr::input(api, snapshot_id)?;
        self.out_com("IMachine::FindSnapshot", |methods, out| {
            let find = methods
                .FindSnapshot
                .ok_or_else(|| VboxError::missing("IMachine::FindSnapshot"))?;
            Ok(unsafe { find(self.as_ptr(), snapshot_id.as_ptr(), out) })
        })
    }

    fn hard_disk_chain(&self, api: NonNull<raw::VBOXCAPI>) -> Result<Vec<String>> {
        let methods = self.methods("IMachine::get_MediumAttachments")?;
        let get = methods
            .get_MediumAttachments
            .ok_or_else(|| VboxError::missing("IMachine::get_MediumAttachments"))?;
        let array = SafeArray::output(api, "IMachine::get_MediumAttachments", |out| unsafe {
            get(self.as_ptr(), out)
        })?;
        let attachments = InterfaceOutArray::<raw::IMediumAttachment>::copy(
            api,
            &array,
            "IMachine::get_MediumAttachments",
        )?;
        let mut disks = Vec::new();
        for attachment in attachments.pointers().iter().copied() {
            let attachment_methods =
                unsafe { borrowed_methods(&attachments, attachment, "IMediumAttachment")? };
            let get_type = attachment_methods
                .get_Type
                .ok_or_else(|| VboxError::missing("IMediumAttachment::get_Type"))?;
            let mut device_type = DEVICE_NULL;
            check_hr("IMediumAttachment::get_Type", unsafe {
                get_type(attachment, &mut device_type)
            })?;
            if device_type != DEVICE_HARD_DISK {
                continue;
            }
            let get_medium = attachment_methods
                .get_Medium
                .ok_or_else(|| VboxError::missing("IMediumAttachment::get_Medium"))?;
            let mut pointer = ptr::null_mut();
            let hresult = unsafe { get_medium(attachment, &mut pointer) };
            check_hr("IMediumAttachment::get_Medium", hresult)?;
            disks.push(unsafe {
                ComPtr::<raw::IMedium>::from_owned(pointer, "IMediumAttachment::get_Medium")?
            });
        }
        if disks.len() != 1 {
            return Err(VboxError::new(
                "IMachine hard disk verification",
                -1,
                format!(
                    "expected exactly one attached hard disk, found {}",
                    disks.len()
                ),
            ));
        }
        let mut current = disks.pop().expect("verified one attached disk");
        let mut chain = Vec::new();
        for _ in 0..128 {
            chain.push(current.medium_id(api)?);
            let parent = current.out_com_optional("IMedium::get_Parent", |methods, out| {
                let get = methods
                    .get_Parent
                    .ok_or_else(|| VboxError::missing("IMedium::get_Parent"))?;
                Ok(unsafe { get(current.as_ptr(), out) })
            })?;
            match parent {
                Some(parent) => current = parent,
                None => return Ok(chain),
            }
        }
        Err(VboxError::new(
            "IMedium parent chain verification",
            -1,
            "medium chain exceeded 128 parents",
        ))
    }

    fn serial_port(&self, slot: u32) -> Result<ComPtr<raw::ISerialPort>> {
        self.out_com("IMachine::GetSerialPort", |methods, out| {
            let get = methods
                .GetSerialPort
                .ok_or_else(|| VboxError::missing("IMachine::GetSerialPort"))?;
            Ok(unsafe { get(self.as_ptr(), slot, out) })
        })
    }
}

impl ComPtr<raw::ISnapshot> {
    fn id(&self, api: NonNull<raw::VBOXCAPI>) -> Result<String> {
        let methods = self.methods("ISnapshot::get_Id")?;
        output_bstr(api, "ISnapshot::get_Id", |out| {
            let get = methods
                .get_Id
                .ok_or_else(|| VboxError::missing("ISnapshot::get_Id"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })
    }

    fn online(&self) -> Result<bool> {
        let methods = self.methods("ISnapshot::get_Online")?;
        let get = methods
            .get_Online
            .ok_or_else(|| VboxError::missing("ISnapshot::get_Online"))?;
        let mut online = 0;
        check_hr("ISnapshot::get_Online", unsafe {
            get(self.as_ptr(), &mut online)
        })?;
        Ok(online != 0)
    }

    fn machine(&self) -> Result<ComPtr<raw::IMachine>> {
        self.out_com("ISnapshot::get_Machine", |methods, out| {
            let get = methods
                .get_Machine
                .ok_or_else(|| VboxError::missing("ISnapshot::get_Machine"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })
    }

    fn name(&self, api: NonNull<raw::VBOXCAPI>) -> Result<String> {
        let methods = self.methods("ISnapshot::get_Name")?;
        output_bstr(api, "ISnapshot::get_Name", |out| {
            let get = methods
                .get_Name
                .ok_or_else(|| VboxError::missing("ISnapshot::get_Name"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })
    }

    fn description(&self, api: NonNull<raw::VBOXCAPI>) -> Result<String> {
        let methods = self.methods("ISnapshot::get_Description")?;
        output_bstr(api, "ISnapshot::get_Description", |out| {
            let get = methods
                .get_Description
                .ok_or_else(|| VboxError::missing("ISnapshot::get_Description"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })
    }

    fn timestamp_ms(&self) -> Result<i64> {
        let methods = self.methods("ISnapshot::get_TimeStamp")?;
        let get = methods
            .get_TimeStamp
            .ok_or_else(|| VboxError::missing("ISnapshot::get_TimeStamp"))?;
        let mut timestamp = 0;
        check_hr("ISnapshot::get_TimeStamp", unsafe {
            get(self.as_ptr(), &mut timestamp)
        })?;
        Ok(timestamp)
    }

    fn parent(&self) -> Result<Option<ComPtr<raw::ISnapshot>>> {
        self.out_com_optional("ISnapshot::get_Parent", |methods, out| {
            let get = methods
                .get_Parent
                .ok_or_else(|| VboxError::missing("ISnapshot::get_Parent"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })
    }

    fn children(&self, api: NonNull<raw::VBOXCAPI>) -> Result<Vec<ComPtr<raw::ISnapshot>>> {
        let methods = self.methods("ISnapshot::get_Children")?;
        let get = methods
            .get_Children
            .ok_or_else(|| VboxError::missing("ISnapshot::get_Children"))?;
        let array = SafeArray::output(api, "ISnapshot::get_Children", |out| unsafe {
            get(self.as_ptr(), out)
        })?;
        let children =
            InterfaceOutArray::<raw::ISnapshot>::copy(api, &array, "ISnapshot::get_Children")?;
        children
            .pointers()
            .iter()
            .copied()
            .map(|pointer| {
                unsafe { <raw::ISnapshot as Interface>::add_ref(pointer) };
                unsafe { ComPtr::from_owned(pointer, "ISnapshot::get_Children") }
            })
            .collect()
    }
}

impl ComPtr<raw::IMedium> {
    fn medium_id(&self, api: NonNull<raw::VBOXCAPI>) -> Result<String> {
        let methods = self.methods("IMedium::get_Id")?;
        output_bstr(api, "IMedium::get_Id", |out| {
            let get = methods
                .get_Id
                .ok_or_else(|| VboxError::missing("IMedium::get_Id"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })
    }

    fn storage_medium(&self, api: NonNull<raw::VBOXCAPI>) -> Result<StorageMedium> {
        let methods = self.methods("IMedium")?;
        let location = output_bstr(api, "IMedium::get_Location", |out| {
            let get = methods
                .get_Location
                .ok_or_else(|| VboxError::missing("IMedium::get_Location"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })?;
        let format = output_bstr(api, "IMedium::get_Format", |out| {
            let get = methods
                .get_Format
                .ok_or_else(|| VboxError::missing("IMedium::get_Format"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })?;
        let mut medium_type = 0;
        let mut device_type = 0;
        let mut logical_size = 0;
        let get_type = methods
            .get_Type
            .ok_or_else(|| VboxError::missing("IMedium::get_Type"))?;
        let get_device_type = methods
            .get_DeviceType
            .ok_or_else(|| VboxError::missing("IMedium::get_DeviceType"))?;
        let get_logical_size = methods
            .get_LogicalSize
            .ok_or_else(|| VboxError::missing("IMedium::get_LogicalSize"))?;
        check_hr("IMedium::get_Type", unsafe {
            get_type(self.as_ptr(), &mut medium_type)
        })?;
        check_hr("IMedium::get_DeviceType", unsafe {
            get_device_type(self.as_ptr(), &mut device_type)
        })?;
        check_hr("IMedium::get_LogicalSize", unsafe {
            get_logical_size(self.as_ptr(), &mut logical_size)
        })?;
        Ok(StorageMedium {
            id: canonical_uuid(&self.medium_id(api)?),
            location,
            format,
            medium_type,
            device_type,
            logical_size,
        })
    }
}

impl ComPtr<raw::ISerialPort> {
    fn state(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        machine: MachineSummary,
    ) -> Result<SerialPortState> {
        let methods = self.methods("ISerialPort")?;
        let mut slot = 0;
        let mut enabled = 0;
        let mut io_address = 0;
        let mut irq = 0;
        let mut host_mode = 0;
        let mut server = 0;
        macro_rules! get_value {
            ($operation:literal, $field:ident, $out:expr) => {{
                let get = methods
                    .$field
                    .ok_or_else(|| VboxError::missing($operation))?;
                check_hr($operation, unsafe { get(self.as_ptr(), $out) })?;
            }};
        }
        get_value!("ISerialPort::get_Slot", get_Slot, &mut slot);
        get_value!("ISerialPort::get_Enabled", get_Enabled, &mut enabled);
        get_value!("ISerialPort::get_IOAddress", get_IOAddress, &mut io_address);
        get_value!("ISerialPort::get_IRQ", get_IRQ, &mut irq);
        get_value!("ISerialPort::get_HostMode", get_HostMode, &mut host_mode);
        get_value!("ISerialPort::get_Server", get_Server, &mut server);
        let path = output_bstr(api, "ISerialPort::get_Path", |out| {
            let get = methods
                .get_Path
                .ok_or_else(|| VboxError::missing("ISerialPort::get_Path"))?;
            Ok(unsafe { get(self.as_ptr(), out) })
        })?;
        Ok(SerialPortState {
            machine,
            slot,
            enabled: enabled != 0,
            io_address,
            irq,
            host_mode,
            server: server != 0,
            path,
        })
    }
}

struct LockedMachine {
    machine: ComPtr<raw::IMachine>,
    session: ComPtr<raw::ISession>,
    unlocked: bool,
}

impl LockedMachine {
    fn lock(machine: ComPtr<raw::IMachine>, session: ComPtr<raw::ISession>) -> Result<Self> {
        machine.call("IMachine::LockMachine", |methods| {
            let lock = methods
                .LockMachine
                .ok_or_else(|| VboxError::missing("IMachine::LockMachine"))?;
            Ok(unsafe { lock(machine.as_ptr(), session.as_ptr(), LOCK_WRITE) })
        })?;
        let mutable = session.out_com("ISession::get_Machine", |methods, out| {
            let get = methods
                .get_Machine
                .ok_or_else(|| VboxError::missing("ISession::get_Machine"))?;
            Ok(unsafe { get(session.as_ptr(), out) })
        })?;
        Ok(Self {
            machine: mutable,
            session,
            unlocked: false,
        })
    }

    fn set_cpu_count(&self, count: u32) -> Result<()> {
        self.machine.call("IMachine::put_CPUCount", |methods| {
            let put = methods
                .put_CPUCount
                .ok_or_else(|| VboxError::missing("IMachine::put_CPUCount"))?;
            Ok(unsafe { put(self.machine.as_ptr(), count) })
        })
    }

    fn set_memory_mb(&self, memory_mb: u32) -> Result<()> {
        self.machine.call("IMachine::put_MemorySize", |methods| {
            let put = methods
                .put_MemorySize
                .ok_or_else(|| VboxError::missing("IMachine::put_MemorySize"))?;
            Ok(unsafe { put(self.machine.as_ptr(), memory_mb) })
        })
    }

    fn save_settings(&self) -> Result<()> {
        self.machine.call("IMachine::SaveSettings", |methods| {
            let save = methods
                .SaveSettings
                .ok_or_else(|| VboxError::missing("IMachine::SaveSettings"))?;
            Ok(unsafe { save(self.machine.as_ptr()) })
        })
    }

    fn set_extra_data(&self, api: NonNull<raw::VBOXCAPI>, key: &str, value: &str) -> Result<()> {
        let key = Bstr::input(api, key)?;
        let value = Bstr::input(api, value)?;
        self.machine.call("IMachine::SetExtraData", |methods| {
            let set = methods
                .SetExtraData
                .ok_or_else(|| VboxError::missing("IMachine::SetExtraData"))?;
            Ok(unsafe { set(self.machine.as_ptr(), key.as_ptr(), value.as_ptr()) })
        })
    }

    fn set_groups(&self, api: NonNull<raw::VBOXCAPI>, groups: &[&str]) -> Result<()> {
        let groups = SafeArray::input_bstrs(api, groups)?;
        self.machine.call("IMachine::put_Groups", |methods| {
            let put = methods
                .put_Groups
                .ok_or_else(|| VboxError::missing("IMachine::put_Groups"))?;
            Ok(unsafe { put(self.machine.as_ptr(), groups.as_ptr()) })
        })
    }

    fn configure_serial_pipe(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        enabled: bool,
        path: &str,
    ) -> Result<()> {
        let port = self.machine.serial_port(0)?;
        let methods = port.methods("ISerialPort")?;
        macro_rules! put_value {
            ($operation:literal, $field:ident, $value:expr) => {{
                let put = methods
                    .$field
                    .ok_or_else(|| VboxError::missing($operation))?;
                check_hr($operation, unsafe { put(port.as_ptr(), $value) })?;
            }};
        }
        if enabled {
            let path = Bstr::input(api, path)?;
            put_value!("ISerialPort::put_IOAddress", put_IOAddress, 0x3F8);
            put_value!("ISerialPort::put_IRQ", put_IRQ, 4);
            put_value!("ISerialPort::put_UartType", put_UartType, UART_TYPE_16550A);
            // VirtualBox validates HostPipe mode against the current path, so
            // populate the path before switching away from Disconnected.
            put_value!("ISerialPort::put_Path", put_Path, path.as_ptr());
            put_value!("ISerialPort::put_Server", put_Server, 1);
            put_value!(
                "ISerialPort::put_HostMode",
                put_HostMode,
                PORT_MODE_HOST_PIPE
            );
            put_value!("ISerialPort::put_Enabled", put_Enabled, 1);
        } else {
            put_value!("ISerialPort::put_Enabled", put_Enabled, 0);
        }
        Ok(())
    }

    fn configure_nat_redirect(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        rule: &NatRedirectRule,
        enabled: bool,
    ) -> Result<()> {
        let engine = self.machine.nat_engine()?;
        let methods = engine.methods("INATEngine")?;
        let name = Bstr::input(api, &rule.name)?;
        if enabled {
            let host_ip = Bstr::input(api, &rule.host_ip)?;
            let guest_ip = Bstr::input(api, &rule.guest_ip)?;
            let add = methods
                .AddRedirect
                .ok_or_else(|| VboxError::missing("INATEngine::AddRedirect"))?;
            check_hr("INATEngine::AddRedirect", unsafe {
                add(
                    engine.as_ptr(),
                    name.as_ptr(),
                    NAT_PROTOCOL_TCP,
                    host_ip.as_ptr(),
                    rule.host_port,
                    guest_ip.as_ptr(),
                    rule.guest_port,
                )
            })?;
        } else {
            let remove = methods
                .RemoveRedirect
                .ok_or_else(|| VboxError::missing("INATEngine::RemoveRedirect"))?;
            check_hr("INATEngine::RemoveRedirect", unsafe {
                remove(engine.as_ptr(), name.as_ptr())
            })?;
        }
        Ok(())
    }

    fn begin_snapshot(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        name: &str,
        description: &str,
    ) -> Result<(String, Progress)> {
        let name = Bstr::input(api, name)?;
        let description = Bstr::input(api, description)?;
        let methods = self.machine.methods("IMachine::TakeSnapshot")?;
        let take = methods
            .TakeSnapshot
            .ok_or_else(|| VboxError::missing("IMachine::TakeSnapshot"))?;
        let mut id_pointer = ptr::null_mut();
        let mut progress_pointer = ptr::null_mut();
        let hresult = unsafe {
            take(
                self.machine.as_ptr(),
                name.as_ptr(),
                description.as_ptr(),
                1,
                &mut id_pointer,
                &mut progress_pointer,
            )
        };
        let id = unsafe { Bstr::from_raw(api, id_pointer) };
        if failed(hresult) {
            let message = take_exception_message(api)
                .unwrap_or_else(|| "VirtualBox snapshot request failed".to_owned());
            if !progress_pointer.is_null() {
                unsafe { raw::IProgress::release(progress_pointer) };
            }
            return Err(VboxError::new("IMachine::TakeSnapshot", hresult, message));
        }
        let snapshot_id = id.to_string()?;
        let progress = Progress {
            api,
            com: unsafe { ComPtr::from_owned(progress_pointer, "IMachine::TakeSnapshot")? },
        };
        Ok((snapshot_id, progress))
    }

    fn begin_restore(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        snapshot: &ComPtr<raw::ISnapshot>,
    ) -> Result<Progress> {
        let methods = self.machine.methods("IMachine::RestoreSnapshot")?;
        let restore = methods
            .RestoreSnapshot
            .ok_or_else(|| VboxError::missing("IMachine::RestoreSnapshot"))?;
        let mut pointer = ptr::null_mut();
        let hresult = unsafe { restore(self.machine.as_ptr(), snapshot.as_ptr(), &mut pointer) };
        if failed(hresult) {
            if !pointer.is_null() {
                unsafe { raw::IProgress::release(pointer) };
            }
            return Err(VboxError::new(
                "IMachine::RestoreSnapshot",
                hresult,
                take_exception_message(api)
                    .unwrap_or_else(|| "VirtualBox restore request failed".to_owned()),
            ));
        }
        Ok(Progress {
            api,
            com: unsafe { ComPtr::from_owned(pointer, "IMachine::RestoreSnapshot")? },
        })
    }

    fn begin_delete_snapshot(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        snapshot_id: &str,
    ) -> Result<Progress> {
        let id = Bstr::input(api, snapshot_id)?;
        let methods = self.machine.methods("IMachine::DeleteSnapshot")?;
        let delete = methods
            .DeleteSnapshot
            .ok_or_else(|| VboxError::missing("IMachine::DeleteSnapshot"))?;
        let mut pointer = ptr::null_mut();
        let hresult = unsafe { delete(self.machine.as_ptr(), id.as_ptr(), &mut pointer) };
        if failed(hresult) {
            if !pointer.is_null() {
                unsafe { raw::IProgress::release(pointer) };
            }
            return Err(VboxError::new(
                "IMachine::DeleteSnapshot",
                hresult,
                take_exception_message(api)
                    .unwrap_or_else(|| "VirtualBox delete snapshot request failed".to_owned()),
            ));
        }
        Ok(Progress {
            api,
            com: unsafe { ComPtr::from_owned(pointer, "IMachine::DeleteSnapshot")? },
        })
    }

    fn read_settings(&self) -> Result<(u32, u32)> {
        let methods = self.machine.methods("IMachine settings")?;
        let get_cpu = methods
            .get_CPUCount
            .ok_or_else(|| VboxError::missing("IMachine::get_CPUCount"))?;
        let get_memory = methods
            .get_MemorySize
            .ok_or_else(|| VboxError::missing("IMachine::get_MemorySize"))?;
        let mut cpu = 0;
        let mut memory = 0;
        check_hr("IMachine::get_CPUCount", unsafe {
            get_cpu(self.machine.as_ptr(), &mut cpu)
        })?;
        check_hr("IMachine::get_MemorySize", unsafe {
            get_memory(self.machine.as_ptr(), &mut memory)
        })?;
        Ok((cpu, memory))
    }

    fn configure_base_hardware(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        cpu_count: u32,
        memory_mb: u32,
        medium: &ComPtr<raw::IMedium>,
        ownership_key: &str,
        ownership_value: &str,
    ) -> Result<String> {
        self.set_cpu_count(cpu_count)?;
        self.set_memory_mb(memory_mb)?;
        let controller_name = Bstr::input(api, "SATA")?;

        {
            let controller: ComPtr<raw::IStorageController> =
                self.machine
                    .out_com("IMachine::AddStorageController", |methods, out| {
                        let add = methods
                            .AddStorageController
                            .ok_or_else(|| VboxError::missing("IMachine::AddStorageController"))?;
                        Ok(unsafe {
                            add(
                                self.machine.as_ptr(),
                                controller_name.as_ptr(),
                                STORAGE_BUS_SATA,
                                out,
                            )
                        })
                    })?;
            drop(controller);
        }
        self.machine.call("IMachine::AttachDevice", |methods| {
            let attach = methods
                .AttachDevice
                .ok_or_else(|| VboxError::missing("IMachine::AttachDevice"))?;
            Ok(unsafe {
                attach(
                    self.machine.as_ptr(),
                    controller_name.as_ptr(),
                    0,
                    0,
                    DEVICE_HARD_DISK,
                    medium.as_ptr(),
                )
            })
        })?;

        {
            let firmware: ComPtr<raw::IFirmwareSettings> =
                self.machine
                    .out_com("IMachine::get_FirmwareSettings", |methods, out| {
                        let get = methods
                            .get_FirmwareSettings
                            .ok_or_else(|| VboxError::missing("IMachine::get_FirmwareSettings"))?;
                        Ok(unsafe { get(self.machine.as_ptr(), out) })
                    })?;
            firmware.call("IFirmwareSettings::put_FirmwareType", |methods| {
                let put = methods
                    .put_FirmwareType
                    .ok_or_else(|| VboxError::missing("IFirmwareSettings::put_FirmwareType"))?;
                Ok(unsafe { put(firmware.as_ptr(), FIRMWARE_BIOS) })
            })?;
            firmware.call("IFirmwareSettings::put_IOAPICEnabled", |methods| {
                let put = methods
                    .put_IOAPICEnabled
                    .ok_or_else(|| VboxError::missing("IFirmwareSettings::put_IOAPICEnabled"))?;
                Ok(unsafe { put(firmware.as_ptr(), 1) })
            })?;
        }

        let mac_address = {
            let adapter: ComPtr<raw::INetworkAdapter> =
                self.machine
                    .out_com("IMachine::GetNetworkAdapter", |methods, out| {
                        let get = methods
                            .GetNetworkAdapter
                            .ok_or_else(|| VboxError::missing("IMachine::GetNetworkAdapter"))?;
                        Ok(unsafe { get(self.machine.as_ptr(), 0, out) })
                    })?;
            adapter.call("INetworkAdapter::put_Enabled", |methods| {
                let put = methods
                    .put_Enabled
                    .ok_or_else(|| VboxError::missing("INetworkAdapter::put_Enabled"))?;
                Ok(unsafe { put(adapter.as_ptr(), 1) })
            })?;
            adapter.call("INetworkAdapter::put_AttachmentType", |methods| {
                let put = methods
                    .put_AttachmentType
                    .ok_or_else(|| VboxError::missing("INetworkAdapter::put_AttachmentType"))?;
                Ok(unsafe { put(adapter.as_ptr(), NETWORK_NAT) })
            })?;
            let methods = adapter.methods("INetworkAdapter::get_MACAddress")?;
            output_bstr(api, "INetworkAdapter::get_MACAddress", |out| {
                let get = methods
                    .get_MACAddress
                    .ok_or_else(|| VboxError::missing("INetworkAdapter::get_MACAddress"))?;
                Ok(unsafe { get(adapter.as_ptr(), out) })
            })?
        };

        self.set_boot_order(&[DEVICE_DVD, DEVICE_HARD_DISK, DEVICE_NULL, DEVICE_NULL])?;

        let ownership_key = Bstr::input(api, ownership_key)?;
        let ownership_value = Bstr::input(api, ownership_value)?;
        self.machine.call("IMachine::SetExtraData", |methods| {
            let set = methods
                .SetExtraData
                .ok_or_else(|| VboxError::missing("IMachine::SetExtraData"))?;
            Ok(unsafe {
                set(
                    self.machine.as_ptr(),
                    ownership_key.as_ptr(),
                    ownership_value.as_ptr(),
                )
            })
        })?;
        Ok(mac_address)
    }

    fn set_boot_order(&self, devices: &[raw::DeviceType; 4]) -> Result<()> {
        for (index, device) in devices.iter().copied().enumerate() {
            let position = u32::try_from(index + 1)
                .map_err(|_| VboxError::new("IMachine::SetBootOrder", -1, "index overflow"))?;
            self.machine.call("IMachine::SetBootOrder", |methods| {
                let set = methods
                    .SetBootOrder
                    .ok_or_else(|| VboxError::missing("IMachine::SetBootOrder"))?;
                Ok(unsafe { set(self.machine.as_ptr(), position, device) })
            })?;
        }
        Ok(())
    }

    fn unmount_dvd_media(&self, api: NonNull<raw::VBOXCAPI>) -> Result<u32> {
        let methods = self.machine.methods("IMachine::get_MediumAttachments")?;
        let get = methods
            .get_MediumAttachments
            .ok_or_else(|| VboxError::missing("IMachine::get_MediumAttachments"))?;
        let array = SafeArray::output(api, "IMachine::get_MediumAttachments", |out| unsafe {
            get(self.machine.as_ptr(), out)
        })?;
        let attachments = InterfaceOutArray::<raw::IMediumAttachment>::copy(
            api,
            &array,
            "IMachine::get_MediumAttachments",
        )?;
        let mut unmounted = 0u32;
        for attachment in attachments.pointers().iter().copied() {
            let attachment_methods =
                unsafe { borrowed_methods(&attachments, attachment, "IMediumAttachment")? };
            let get_type = attachment_methods
                .get_Type
                .ok_or_else(|| VboxError::missing("IMediumAttachment::get_Type"))?;
            let mut device_type = DEVICE_NULL;
            check_hr("IMediumAttachment::get_Type", unsafe {
                get_type(attachment, &mut device_type)
            })?;
            if device_type != DEVICE_DVD {
                continue;
            }
            let controller = output_bstr(api, "IMediumAttachment::get_Controller", |out| {
                let getter = attachment_methods
                    .get_Controller
                    .ok_or_else(|| VboxError::missing("IMediumAttachment::get_Controller"))?;
                Ok(unsafe { getter(attachment, out) })
            })?;
            let get_port = attachment_methods
                .get_Port
                .ok_or_else(|| VboxError::missing("IMediumAttachment::get_Port"))?;
            let get_device = attachment_methods
                .get_Device
                .ok_or_else(|| VboxError::missing("IMediumAttachment::get_Device"))?;
            let mut port = 0;
            let mut device = 0;
            check_hr("IMediumAttachment::get_Port", unsafe {
                get_port(attachment, &mut port)
            })?;
            check_hr("IMediumAttachment::get_Device", unsafe {
                get_device(attachment, &mut device)
            })?;
            let controller = Bstr::input(api, &controller)?;
            self.machine.call("IMachine::UnmountMedium", |methods| {
                let unmount = methods
                    .UnmountMedium
                    .ok_or_else(|| VboxError::missing("IMachine::UnmountMedium"))?;
                Ok(unsafe { unmount(self.machine.as_ptr(), controller.as_ptr(), port, device, 1) })
            })?;
            unmounted = unmounted.saturating_add(1);
        }
        Ok(unmounted)
    }

    fn unlock(&mut self) -> Result<()> {
        if self.unlocked {
            return Ok(());
        }
        self.session.call("ISession::UnlockMachine", |methods| {
            let unlock = methods
                .UnlockMachine
                .ok_or_else(|| VboxError::missing("ISession::UnlockMachine"))?;
            Ok(unsafe { unlock(self.session.as_ptr()) })
        })?;
        self.unlocked = true;
        Ok(())
    }
}

impl Drop for LockedMachine {
    fn drop(&mut self) {
        if !self.unlocked
            && let Ok(methods) = self.session.methods("ISession::UnlockMachine")
            && let Some(unlock) = methods.UnlockMachine
        {
            unsafe { unlock(self.session.as_ptr()) };
        }
    }
}

struct Medium {
    api: NonNull<raw::VBOXCAPI>,
    com: ComPtr<raw::IMedium>,
}

impl Medium {
    fn id(&self, api: NonNull<raw::VBOXCAPI>) -> Result<String> {
        let methods = self.com.methods("IMedium::get_Id")?;
        output_bstr(api, "IMedium::get_Id", |out| {
            let get = methods
                .get_Id
                .ok_or_else(|| VboxError::missing("IMedium::get_Id"))?;
            Ok(unsafe { get(self.com.as_ptr(), out) })
        })
    }

    fn location(&self, api: NonNull<raw::VBOXCAPI>) -> Result<String> {
        let methods = self.com.methods("IMedium::get_Location")?;
        output_bstr(api, "IMedium::get_Location", |out| {
            let get = methods
                .get_Location
                .ok_or_else(|| VboxError::missing("IMedium::get_Location"))?;
            Ok(unsafe { get(self.com.as_ptr(), out) })
        })
    }

    fn create_base_storage(
        &self,
        api: NonNull<raw::VBOXCAPI>,
        bytes: i64,
    ) -> Result<ProgressReport> {
        let variants = SafeArray::input_i32s(api, &[MEDIUM_VARIANT_STANDARD])?;
        let methods = self.com.methods("IMedium::CreateBaseStorage")?;
        let create = methods
            .CreateBaseStorage
            .ok_or_else(|| VboxError::missing("IMedium::CreateBaseStorage"))?;
        let mut pointer = ptr::null_mut();
        let hresult = unsafe { create(self.com.as_ptr(), bytes, variants.as_ptr(), &mut pointer) };
        check_hr("IMedium::CreateBaseStorage", hresult)?;
        Progress {
            api,
            com: unsafe { ComPtr::from_owned(pointer, "IMedium::CreateBaseStorage")? },
        }
        .wait(-1)
    }

    fn delete_storage(&self) -> Result<Progress> {
        let methods = self.com.methods("IMedium::DeleteStorage")?;
        let delete = methods
            .DeleteStorage
            .ok_or_else(|| VboxError::missing("IMedium::DeleteStorage"))?;
        let mut pointer = ptr::null_mut();
        let hresult = unsafe { delete(self.com.as_ptr(), &mut pointer) };
        check_hr("IMedium::DeleteStorage", hresult)?;
        Ok(Progress {
            api: self.api,
            com: unsafe { ComPtr::from_owned(pointer, "IMedium::DeleteStorage")? },
        })
    }
}

struct Progress {
    api: NonNull<raw::VBOXCAPI>,
    com: ComPtr<raw::IProgress>,
}

impl Progress {
    fn wait(self, timeout_ms: i32) -> Result<ProgressReport> {
        let methods = self.com.methods("IProgress")?;
        let wait = methods
            .WaitForCompletion
            .ok_or_else(|| VboxError::missing("IProgress::WaitForCompletion"))?;
        check_hr("IProgress::WaitForCompletion", unsafe {
            wait(self.com.as_ptr(), timeout_ms)
        })?;

        let mut completed = 0;
        let mut canceled = 0;
        let get_completed = methods
            .get_Completed
            .ok_or_else(|| VboxError::missing("IProgress::get_Completed"))?;
        let get_canceled = methods
            .get_Canceled
            .ok_or_else(|| VboxError::missing("IProgress::get_Canceled"))?;
        check_hr("IProgress::get_Completed", unsafe {
            get_completed(self.com.as_ptr(), &mut completed)
        })?;
        check_hr("IProgress::get_Canceled", unsafe {
            get_canceled(self.com.as_ptr(), &mut canceled)
        })?;
        if completed == 0 {
            return Err(VboxError::new(
                "IProgress completion",
                -1,
                "WaitForCompletion reached its timeout without a completed progress object",
            ));
        }
        let mut result_code = 0;
        let get_result = methods
            .get_ResultCode
            .ok_or_else(|| VboxError::missing("IProgress::get_ResultCode"))?;
        check_hr("IProgress::get_ResultCode", unsafe {
            get_result(self.com.as_ptr(), &mut result_code)
        })?;
        let error_info = self.error_info()?;
        let report = ProgressReport {
            completed: true,
            canceled: canceled != 0,
            result_code,
            error_info,
        };
        if report.canceled {
            return Err(VboxError::new(
                "IProgress completion",
                result_code,
                report
                    .error_info
                    .clone()
                    .unwrap_or_else(|| "operation was canceled".to_owned()),
            ));
        }
        if failed(result_code) {
            return Err(VboxError::new(
                "IProgress resultCode",
                result_code,
                report
                    .error_info
                    .clone()
                    .unwrap_or_else(|| "asynchronous operation failed".to_owned()),
            ));
        }
        Ok(report)
    }

    fn error_info(&self) -> Result<Option<String>> {
        let methods = self.com.methods("IProgress::get_ErrorInfo")?;
        let get = methods
            .get_ErrorInfo
            .ok_or_else(|| VboxError::missing("IProgress::get_ErrorInfo"))?;
        let mut pointer = ptr::null_mut();
        let hresult = unsafe { get(self.com.as_ptr(), &mut pointer) };
        if failed(hresult) {
            if !pointer.is_null() {
                unsafe { raw::IVirtualBoxErrorInfo::release(pointer) };
            }
            return Err(VboxError::new(
                "IProgress::get_ErrorInfo",
                hresult,
                "could not read progress error information",
            ));
        }
        if pointer.is_null() {
            return Ok(None);
        }
        let error: ComPtr<raw::IVirtualBoxErrorInfo> =
            unsafe { ComPtr::from_owned(pointer, "IProgress::get_ErrorInfo")? };
        let methods = error.methods("IVirtualBoxErrorInfo")?;
        let text = output_bstr(self.api, "IVirtualBoxErrorInfo::get_Text", |out| {
            let get_text = methods
                .get_Text
                .ok_or_else(|| VboxError::missing("IVirtualBoxErrorInfo::get_Text"))?;
            Ok(unsafe { get_text(error.as_ptr(), out) })
        })?;
        Ok((!text.is_empty()).then_some(text))
    }
}

struct Bstr {
    api: NonNull<raw::VBOXCAPI>,
    pointer: raw::BSTR,
}

impl Bstr {
    fn input(api: NonNull<raw::VBOXCAPI>, value: &str) -> Result<Self> {
        let value = CString::new(value)
            .map_err(|_| VboxError::new("BSTR input", -1, "string contains NUL"))?;
        let convert = unsafe { api.as_ref() }
            .pfnUtf8ToUtf16
            .ok_or_else(|| VboxError::missing("pfnUtf8ToUtf16"))?;
        let mut pointer = ptr::null_mut();
        let status = unsafe { convert(value.as_ptr(), &mut pointer) };
        if status != 0 || pointer.is_null() {
            if !pointer.is_null() {
                unsafe { api.as_ref().pfnUtf16Free.expect("validated allocator")(pointer) };
            }
            return Err(VboxError::new(
                "pfnUtf8ToUtf16",
                status,
                "UTF-8 to UTF-16 conversion failed",
            ));
        }
        Ok(Self { api, pointer })
    }

    unsafe fn from_raw(api: NonNull<raw::VBOXCAPI>, pointer: raw::BSTR) -> Self {
        Self { api, pointer }
    }

    fn as_ptr(&self) -> raw::BSTR {
        self.pointer
    }

    /// Transfers this allocator-owned string to a VT_BSTR SAFEARRAY. The
    /// array becomes the sole owner and releases it from SafeArrayDestroy.
    fn into_raw(mut self) -> raw::BSTR {
        let pointer = self.pointer;
        self.pointer = ptr::null_mut();
        pointer
    }

    fn to_string(&self) -> Result<String> {
        bstr_to_owned(self.api, self.pointer)
    }
}

impl Drop for Bstr {
    fn drop(&mut self) {
        if !self.pointer.is_null() {
            unsafe { self.api.as_ref().pfnUtf16Free.expect("validated allocator")(self.pointer) };
            self.pointer = ptr::null_mut();
        }
    }
}

struct Utf8 {
    api: NonNull<raw::VBOXCAPI>,
    pointer: *mut c_char,
}

impl Utf8 {
    unsafe fn from_raw(api: NonNull<raw::VBOXCAPI>, pointer: *mut c_char) -> Self {
        Self { api, pointer }
    }
}

impl Drop for Utf8 {
    fn drop(&mut self) {
        if !self.pointer.is_null() {
            unsafe { self.api.as_ref().pfnUtf8Free.expect("validated allocator")(self.pointer) };
            self.pointer = ptr::null_mut();
        }
    }
}

struct SafeArray {
    api: NonNull<raw::VBOXCAPI>,
    pointer: NonNull<raw::SAFEARRAY>,
}

impl SafeArray {
    unsafe fn from_raw(api: NonNull<raw::VBOXCAPI>, pointer: *mut raw::SAFEARRAY) -> Option<Self> {
        NonNull::new(pointer).map(|pointer| Self { api, pointer })
    }

    fn output(
        api: NonNull<raw::VBOXCAPI>,
        operation: &str,
        invoke: impl FnOnce(*mut *mut raw::SAFEARRAY) -> raw::HRESULT,
    ) -> Result<Self> {
        let allocate = unsafe { api.as_ref() }
            .pfnSafeArrayOutParamAlloc
            .ok_or_else(|| VboxError::missing("pfnSafeArrayOutParamAlloc"))?;
        let mut pointer = unsafe { allocate() };
        let hresult = invoke(&mut pointer);
        let holder = unsafe { Self::from_raw(api, pointer) };
        check_hr(operation, hresult)?;
        holder.ok_or_else(|| VboxError::new(operation, -1, "returned null SAFEARRAY"))
    }

    fn input_bstrs(api: NonNull<raw::VBOXCAPI>, values: &[&str]) -> Result<Self> {
        let mut array = Self::create(api, VT_BSTR, values.len())?;
        for (slot, value) in array
            .elements_mut::<raw::BSTR>("BSTR SAFEARRAY")?
            .iter_mut()
            .zip(values)
        {
            *slot = Bstr::input(api, value)?.into_raw();
        }
        Ok(array)
    }

    fn input_i32s(api: NonNull<raw::VBOXCAPI>, values: &[i32]) -> Result<Self> {
        let array = Self::create(api, VT_I4, values.len())?;
        array.copy_in(values, "I4 SAFEARRAY")?;
        Ok(array)
    }

    fn create(api: NonNull<raw::VBOXCAPI>, vartype: raw::VARTYPE, count: usize) -> Result<Self> {
        let create = unsafe { api.as_ref() }
            .pfnSafeArrayCreateVector
            .ok_or_else(|| VboxError::missing("pfnSafeArrayCreateVector"))?;
        let count = u32::try_from(count)
            .map_err(|_| VboxError::new("SAFEARRAY", -1, "element count exceeds u32"))?;
        let pointer = unsafe { create(vartype, 0, count) };
        unsafe { Self::from_raw(api, pointer) }
            .ok_or_else(|| VboxError::new("pfnSafeArrayCreateVector", -1, "allocation failed"))
    }

    fn as_ptr(&self) -> *mut raw::SAFEARRAY {
        self.pointer.as_ptr()
    }

    fn copy_in<T>(&self, values: &[T], operation: &str) -> Result<()> {
        let bytes = values
            .len()
            .checked_mul(std::mem::size_of::<T>())
            .ok_or_else(|| VboxError::new(operation, -1, "input array size overflow"))?;
        let bytes = u32::try_from(bytes)
            .map_err(|_| VboxError::new(operation, -1, "input array exceeds u32"))?;
        let copy = unsafe { self.api.as_ref() }
            .pfnSafeArrayCopyInParamHelper
            .ok_or_else(|| VboxError::missing("pfnSafeArrayCopyInParamHelper"))?;
        check_hr(operation, unsafe {
            copy(self.pointer.as_ptr(), values.as_ptr().cast(), bytes)
        })
    }

    fn elements_mut<T>(&mut self, operation: &str) -> Result<&mut [T]> {
        let metadata = unsafe { self.pointer.as_ref() };
        if metadata.cDims != 1 || metadata.cbElements as usize != std::mem::size_of::<T>() {
            return Err(VboxError::new(operation, -1, "unexpected SAFEARRAY layout"));
        }
        let count = metadata.rgsabound[0].cElements as usize;
        if count == 0 {
            return Ok(&mut []);
        }
        if metadata.pvData.is_null() {
            return Err(VboxError::new(operation, -1, "SAFEARRAY data is null"));
        }
        Ok(unsafe { slice::from_raw_parts_mut(metadata.pvData.cast::<T>(), count) })
    }

    fn to_bstrs(&self, operation: &str) -> Result<Vec<String>> {
        let values = BstrOutArray::copy(self.api, self, operation)?;
        values
            .pointers()
            .iter()
            .map(|pointer| bstr_to_owned(self.api, *pointer))
            .collect()
    }

    fn to_u32s(&self, operation: &str) -> Result<Vec<u32>> {
        let values = PodOutArray::<u32>::copy(self.api, self, VT_UI4, operation)?;
        Ok(values.values().to_vec())
    }

    fn to_bytes(&self, operation: &str) -> Result<Vec<u8>> {
        let values = PodOutArray::<u8>::copy(self.api, self, VT_UI1, operation)?;
        Ok(values.values().to_vec())
    }
}

impl Drop for SafeArray {
    fn drop(&mut self) {
        let destroy = unsafe { self.api.as_ref() }
            .pfnSafeArrayDestroy
            .expect("validated SAFEARRAY allocator");
        let hresult = unsafe { destroy(self.pointer.as_ptr()) };
        debug_assert!(!failed(hresult), "pfnSafeArrayDestroy failed: {hresult:#x}");
    }
}

struct InterfaceOutArray<I: Interface> {
    api: NonNull<raw::VBOXCAPI>,
    pointer: *mut *mut I,
    count: usize,
}

impl<I: Interface> InterfaceOutArray<I> {
    fn copy(api: NonNull<raw::VBOXCAPI>, array: &SafeArray, operation: &str) -> Result<Self> {
        let copy = unsafe { api.as_ref() }
            .pfnSafeArrayCopyOutIfaceParamHelper
            .ok_or_else(|| VboxError::missing("pfnSafeArrayCopyOutIfaceParamHelper"))?;
        let mut pointer: *mut *mut raw::IUnknown = ptr::null_mut();
        let mut count = 0;
        let hresult = unsafe { copy(&mut pointer, &mut count, array.as_ptr()) };
        let holder = Self {
            api,
            pointer: pointer.cast::<*mut I>(),
            count: count as usize,
        };
        check_hr(operation, hresult)?;
        if holder.count > 0 && holder.pointer.is_null() {
            return Err(VboxError::new(
                operation,
                -1,
                "interface out array returned a null buffer",
            ));
        }
        Ok(holder)
    }

    fn pointers(&self) -> &[*mut I] {
        if self.count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(self.pointer, self.count) }
        }
    }
}

impl<I: Interface> Drop for InterfaceOutArray<I> {
    fn drop(&mut self) {
        if !self.pointer.is_null() {
            for pointer in self
                .pointers()
                .iter()
                .copied()
                .filter(|value| !value.is_null())
            {
                unsafe { I::release(pointer) };
            }
            let free = unsafe { self.api.as_ref() }
                .pfnArrayOutFree
                .expect("validated out-array allocator");
            let hresult = unsafe { free(self.pointer.cast()) };
            debug_assert!(!failed(hresult), "pfnArrayOutFree failed: {hresult:#x}");
            self.pointer = ptr::null_mut();
            self.count = 0;
        }
    }
}

struct BstrOutArray {
    api: NonNull<raw::VBOXCAPI>,
    pointer: *mut raw::BSTR,
    count: usize,
}

impl BstrOutArray {
    fn copy(api: NonNull<raw::VBOXCAPI>, array: &SafeArray, operation: &str) -> Result<Self> {
        let copy = unsafe { api.as_ref() }
            .pfnSafeArrayCopyOutParamHelper
            .ok_or_else(|| VboxError::missing("pfnSafeArrayCopyOutParamHelper"))?;
        let mut pointer = ptr::null_mut();
        let mut bytes = 0;
        let hresult = unsafe { copy(&mut pointer, &mut bytes, VT_BSTR, array.as_ptr()) };
        let holder = Self {
            api,
            pointer: pointer.cast::<raw::BSTR>(),
            count: bytes as usize / std::mem::size_of::<raw::BSTR>(),
        };
        check_hr(operation, hresult)?;
        if !(bytes as usize).is_multiple_of(std::mem::size_of::<raw::BSTR>()) {
            return Err(VboxError::new(operation, -1, "misaligned BSTR out array"));
        }
        if holder.count > 0 && holder.pointer.is_null() {
            return Err(VboxError::new(
                operation,
                -1,
                "BSTR out array buffer is null",
            ));
        }
        Ok(holder)
    }

    fn pointers(&self) -> &[raw::BSTR] {
        if self.count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(self.pointer, self.count) }
        }
    }
}

impl Drop for BstrOutArray {
    fn drop(&mut self) {
        if !self.pointer.is_null() {
            let free_string = unsafe { self.api.as_ref() }
                .pfnComUnallocString
                .expect("validated COM string allocator");
            for pointer in self
                .pointers()
                .iter()
                .copied()
                .filter(|value| !value.is_null())
            {
                unsafe { free_string(pointer) };
            }
            let free_array = unsafe { self.api.as_ref() }
                .pfnArrayOutFree
                .expect("validated out-array allocator");
            let hresult = unsafe { free_array(self.pointer.cast()) };
            debug_assert!(!failed(hresult), "pfnArrayOutFree failed: {hresult:#x}");
            self.pointer = ptr::null_mut();
            self.count = 0;
        }
    }
}

struct PodOutArray<T> {
    api: NonNull<raw::VBOXCAPI>,
    pointer: *mut T,
    count: usize,
}

impl<T> PodOutArray<T> {
    fn copy(
        api: NonNull<raw::VBOXCAPI>,
        array: &SafeArray,
        vartype: raw::VARTYPE,
        operation: &str,
    ) -> Result<Self> {
        let copy = unsafe { api.as_ref() }
            .pfnSafeArrayCopyOutParamHelper
            .ok_or_else(|| VboxError::missing("pfnSafeArrayCopyOutParamHelper"))?;
        let mut pointer = ptr::null_mut();
        let mut bytes = 0;
        let hresult = unsafe { copy(&mut pointer, &mut bytes, vartype, array.as_ptr()) };
        let holder = Self {
            api,
            pointer: pointer.cast::<T>(),
            count: bytes as usize / std::mem::size_of::<T>(),
        };
        check_hr(operation, hresult)?;
        if !(bytes as usize).is_multiple_of(std::mem::size_of::<T>()) {
            return Err(VboxError::new(operation, -1, "misaligned POD out array"));
        }
        if holder.count > 0 && holder.pointer.is_null() {
            return Err(VboxError::new(
                operation,
                -1,
                "POD out array buffer is null",
            ));
        }
        Ok(holder)
    }

    fn values(&self) -> &[T] {
        if self.count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(self.pointer, self.count) }
        }
    }
}

impl<T> Drop for PodOutArray<T> {
    fn drop(&mut self) {
        if !self.pointer.is_null() {
            let free = unsafe { self.api.as_ref() }
                .pfnArrayOutFree
                .expect("validated out-array allocator");
            let hresult = unsafe { free(self.pointer.cast()) };
            debug_assert!(!failed(hresult), "pfnArrayOutFree failed: {hresult:#x}");
            self.pointer = ptr::null_mut();
            self.count = 0;
        }
    }
}

unsafe fn borrowed_methods<'a, I: Interface, O>(
    _owner: &'a O,
    pointer: *mut I,
    operation: &str,
) -> Result<&'a I::Vtbl> {
    let pointer = NonNull::new(pointer)
        .ok_or_else(|| VboxError::new(operation, -1, "interface pointer is null"))?;
    let table = unsafe { I::vtable(pointer.as_ptr()) };
    unsafe { table.as_ref() }.ok_or_else(|| VboxError::new(operation, -1, "vtable pointer is null"))
}

fn output_bstr(
    api: NonNull<raw::VBOXCAPI>,
    operation: &str,
    invoke: impl FnOnce(*mut raw::BSTR) -> Result<raw::HRESULT>,
) -> Result<String> {
    let mut pointer = ptr::null_mut();
    let hresult = invoke(&mut pointer)?;
    let value = unsafe { Bstr::from_raw(api, pointer) };
    check_hr(operation, hresult)?;
    value.to_string()
}

fn canonical_uuid(value: &str) -> String {
    value
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_ascii_lowercase()
}

fn collect_snapshot_nodes(
    api: NonNull<raw::VBOXCAPI>,
    snapshot: &ComPtr<raw::ISnapshot>,
    parent_snapshot_id: Option<String>,
    depth: usize,
    visited: &mut HashSet<String>,
    nodes: &mut Vec<BranchSnapshotNode>,
) -> Result<()> {
    if depth >= 128 {
        return Err(VboxError::new(
            "ISnapshot tree traversal",
            -1,
            "snapshot tree exceeded depth 128",
        ));
    }
    let snapshot_id = canonical_uuid(&snapshot.id(api)?);
    if !visited.insert(snapshot_id.clone()) {
        return Err(VboxError::new(
            "ISnapshot tree traversal",
            -1,
            "snapshot tree contains a cycle or duplicate UUID",
        ));
    }
    let mut children = snapshot.children(api)?;
    children.sort_by_key(|child| child.id(api).unwrap_or_default());
    let child_snapshot_ids = children
        .iter()
        .map(|child| child.id(api).map(|value| canonical_uuid(&value)))
        .collect::<Result<Vec<_>>>()?;
    let machine = snapshot.machine()?;
    nodes.push(BranchSnapshotNode {
        snapshot_id: snapshot_id.clone(),
        name: snapshot.name(api)?,
        description: snapshot.description(api)?,
        timestamp_ms: snapshot.timestamp_ms()?,
        online: snapshot.online()?,
        parent_snapshot_id,
        child_snapshot_ids,
        attachments: machine.storage_attachments(api)?,
    });
    for child in children {
        collect_snapshot_nodes(
            api,
            &child,
            Some(snapshot_id.clone()),
            depth + 1,
            visited,
            nodes,
        )?;
    }
    Ok(())
}

fn validate_snapshot_tree(report: &SnapshotTreeReport) -> Result<()> {
    if report.nodes.len() > 200_000 {
        return Err(VboxError::new(
            "ISnapshot tree verification",
            -1,
            "snapshot tree exceeds the safety limit",
        ));
    }
    let ids = report
        .nodes
        .iter()
        .map(|node| node.snapshot_id.as_str())
        .collect::<HashSet<_>>();
    if ids.len() != report.nodes.len() {
        return Err(VboxError::new(
            "ISnapshot tree verification",
            -1,
            "snapshot UUIDs are not unique",
        ));
    }
    if !report.nodes.is_empty()
        && report
            .nodes
            .iter()
            .filter(|node| node.parent_snapshot_id.is_none())
            .count()
            != 1
    {
        return Err(VboxError::new(
            "ISnapshot tree verification",
            -1,
            "snapshot tree must contain exactly one root",
        ));
    }
    for node in &report.nodes {
        if node
            .parent_snapshot_id
            .as_deref()
            .is_some_and(|parent| !ids.contains(parent))
            || node
                .child_snapshot_ids
                .iter()
                .any(|child| !ids.contains(child.as_str()))
        {
            return Err(VboxError::new(
                "ISnapshot tree verification",
                -1,
                "snapshot tree references a missing parent or child",
            ));
        }
    }
    Ok(())
}

fn validate_cold_snapshot_mutation(report: &SnapshotTreeReport) -> Result<()> {
    if !report.machine_state.powered_off || report.machine_state.saved {
        return Err(VboxError::new(
            "branch snapshot cold-point verification",
            -1,
            format!(
                "branch snapshot mutation requires PoweredOff/non-Saved state, got {}",
                report.machine_state.state_code
            ),
        ));
    }
    if report.session_state_code != 1 {
        return Err(VboxError::new(
            "branch snapshot session verification",
            -1,
            format!(
                "branch snapshot mutation requires an unlocked machine session, got {}",
                report.session_state_code
            ),
        ));
    }
    Ok(())
}

fn validate_supported_storage(attachments: &[StorageAttachment]) -> Result<()> {
    let hard_disks = attachments
        .iter()
        .filter(|attachment| attachment.device_type == DEVICE_HARD_DISK)
        .collect::<Vec<_>>();
    if hard_disks.len() != 1 || hard_disks[0].medium_chain.is_empty() {
        return Err(VboxError::new(
            "branch snapshot storage verification",
            -1,
            format!(
                "UNSUPPORTED_STORAGE_LAYOUT: expected exactly one attached hard disk, found {}",
                hard_disks.len()
            ),
        ));
    }
    if hard_disks[0].medium_chain.len() > 8 {
        return Err(VboxError::new(
            "branch snapshot storage verification",
            -1,
            "UNSUPPORTED_STORAGE_LAYOUT: medium chain exceeds depth 8",
        ));
    }
    if hard_disks[0].medium_chain.iter().any(|medium| {
        medium.medium_type != MEDIUM_TYPE_NORMAL
            || medium.device_type != DEVICE_HARD_DISK
            || !medium.format.eq_ignore_ascii_case("VDI")
    }) {
        return Err(VboxError::new(
            "branch snapshot storage verification",
            -1,
            "UNSUPPORTED_STORAGE_LAYOUT: only Normal VDI hard-disk chains are supported",
        ));
    }
    Ok(())
}

fn snapshot_is_ancestor(
    report: &SnapshotTreeReport,
    candidate: &str,
    current: Option<&str>,
) -> bool {
    let mut cursor = current;
    for _ in 0..128 {
        let Some(uuid) = cursor else {
            return false;
        };
        if uuid == candidate {
            return true;
        }
        cursor = report
            .nodes
            .iter()
            .find(|node| node.snapshot_id == uuid)
            .and_then(|node| node.parent_snapshot_id.as_deref());
    }
    true
}

fn parse_nat_redirect(value: &str) -> Result<NatRedirectRule> {
    let fields = value.splitn(6, ',').collect::<Vec<_>>();
    if fields.len() != 6 {
        return Err(VboxError::new(
            "INATEngine::get_Redirects",
            -1,
            format!("unexpected redirect encoding {value:?}"),
        ));
    }
    let protocol = match fields[1].trim().to_ascii_lowercase().as_str() {
        "1" | "tcp" => "tcp".to_owned(),
        "0" | "udp" => "udp".to_owned(),
        other => other.to_owned(),
    };
    let parse_port = |field: &str| {
        field.trim().parse::<u16>().map_err(|error| {
            VboxError::new(
                "INATEngine::get_Redirects",
                -1,
                format!("invalid redirect port {field:?}: {error}"),
            )
        })
    };
    Ok(NatRedirectRule {
        name: fields[0].trim().to_owned(),
        protocol,
        host_ip: fields[2].trim().to_owned(),
        host_port: parse_port(fields[3])?,
        guest_ip: fields[4].trim().to_owned(),
        guest_port: parse_port(fields[5])?,
    })
}

fn validate_nat_redirect(rule: &NatRedirectRule) -> Result<()> {
    if !rule.name.starts_with("winbranch-")
        || rule.name.len() > 96
        || !rule
            .name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(VboxError::new(
            "VirtualBox::configure_nat_redirect",
            -1,
            "redirect name must be a safe project-owned winbranch-* identifier",
        ));
    }
    if !rule.protocol.eq_ignore_ascii_case("tcp") {
        return Err(VboxError::new(
            "VirtualBox::configure_nat_redirect",
            -1,
            "project-owned NAT redirects only support TCP",
        ));
    }
    if rule.host_ip != "127.0.0.1" || !rule.guest_ip.is_empty() {
        return Err(VboxError::new(
            "VirtualBox::configure_nat_redirect",
            -1,
            "remote debug NAT must bind host loopback and use the NAT-assigned guest address",
        ));
    }
    if rule.host_port < 1024 || rule.guest_port < 1024 {
        return Err(VboxError::new(
            "VirtualBox::configure_nat_redirect",
            -1,
            "remote debug NAT ports must be unprivileged",
        ));
    }
    Ok(())
}

fn bstr_to_owned(api: NonNull<raw::VBOXCAPI>, pointer: raw::BSTR) -> Result<String> {
    if pointer.is_null() {
        return Ok(String::new());
    }
    let convert = unsafe { api.as_ref() }
        .pfnUtf16ToUtf8
        .ok_or_else(|| VboxError::missing("pfnUtf16ToUtf8"))?;
    let mut utf8_pointer = ptr::null_mut();
    let status = unsafe { convert(pointer, &mut utf8_pointer) };
    let utf8 = unsafe { Utf8::from_raw(api, utf8_pointer) };
    if status != 0 || utf8.pointer.is_null() {
        return Err(VboxError::new(
            "pfnUtf16ToUtf8",
            status,
            "UTF-16 to UTF-8 conversion failed",
        ));
    }
    Ok(unsafe { CStr::from_ptr(utf8.pointer) }
        .to_string_lossy()
        .into_owned())
}

fn failed(hresult: raw::HRESULT) -> bool {
    hresult < 0
}

fn check_hr(operation: &str, hresult: raw::HRESULT) -> Result<()> {
    if failed(hresult) {
        Err(VboxError::new(
            operation,
            hresult,
            "VirtualBox COM operation returned failure",
        ))
    } else {
        Ok(())
    }
}

fn validate_allocators(api: NonNull<raw::VBOXCAPI>) -> Result<()> {
    let api = unsafe { api.as_ref() };
    for (name, present) in [
        ("pfnUtf8ToUtf16", api.pfnUtf8ToUtf16.is_some()),
        ("pfnUtf16ToUtf8", api.pfnUtf16ToUtf8.is_some()),
        ("pfnUtf8Free", api.pfnUtf8Free.is_some()),
        ("pfnUtf16Free", api.pfnUtf16Free.is_some()),
        (
            "pfnSafeArrayCreateVector",
            api.pfnSafeArrayCreateVector.is_some(),
        ),
        (
            "pfnSafeArrayOutParamAlloc",
            api.pfnSafeArrayOutParamAlloc.is_some(),
        ),
        (
            "pfnSafeArrayCopyInParamHelper",
            api.pfnSafeArrayCopyInParamHelper.is_some(),
        ),
        (
            "pfnSafeArrayCopyOutParamHelper",
            api.pfnSafeArrayCopyOutParamHelper.is_some(),
        ),
        (
            "pfnSafeArrayCopyOutIfaceParamHelper",
            api.pfnSafeArrayCopyOutIfaceParamHelper.is_some(),
        ),
        ("pfnSafeArrayDestroy", api.pfnSafeArrayDestroy.is_some()),
        ("pfnArrayOutFree", api.pfnArrayOutFree.is_some()),
        ("pfnComUnallocString", api.pfnComUnallocString.is_some()),
        ("pfnClientUninitialize", api.pfnClientUninitialize.is_some()),
    ] {
        if !present {
            return Err(VboxError::missing(name));
        }
    }
    Ok(())
}

unsafe fn glue_error_message() -> String {
    let pointer = ptr::addr_of!(raw::g_szVBoxErrMsg).cast::<c_char>();
    let mut length = 0usize;
    while length < 256 && unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    String::from_utf8_lossy(unsafe { slice::from_raw_parts(pointer.cast::<u8>(), length) })
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_redirect_parser_normalizes_tcp_and_preserves_loopback() {
        let rule = parse_nat_redirect("winbranch-remote-test,tcp,127.0.0.1,25000,,5005")
            .expect("valid VirtualBox redirect");
        assert_eq!(rule.protocol, "tcp");
        assert_eq!(rule.host_ip, "127.0.0.1");
        assert_eq!(rule.host_port, 25_000);
        assert_eq!(rule.guest_port, 5_005);
        assert!(validate_nat_redirect(&rule).is_ok());
    }

    #[test]
    fn s_false_is_success() {
        assert!(!failed(1));
        assert!(check_hr("S_FALSE", 1).is_ok());
        assert!(failed(i32::MIN));
    }

    #[test]
    fn guest_process_timeout_requests_virtualbox_termination_before_returning() {
        let source = include_str!("windows.rs");
        let start = source.find("fn execute_process(").unwrap();
        let end = source[start..].find("fn copy_file(").unwrap() + start;
        let implementation = &source[start..end];
        let timeout = implementation
            .find("if remaining.is_zero()")
            .expect("timeout branch");
        let terminate = implementation[timeout..]
            .find("IGuestProcess::Terminate")
            .expect("termination request");
        let error = implementation[timeout..]
            .find("guest process timed out")
            .expect("timeout error");
        assert!(terminate < error);
    }

    #[test]
    fn guest_process_capture_truncates_without_returning_an_error() {
        let mut output = vec![0_u8; MAX_CAPTURE_BYTES - 2];
        let mut truncated = false;
        append_capture(&mut output, vec![1, 2, 3, 4], &mut truncated);
        assert_eq!(output.len(), MAX_CAPTURE_BYTES);
        assert_eq!(&output[output.len() - 2..], &[1, 2]);
        assert!(truncated);
    }

    #[test]
    fn guest_process_cancellation_requests_termination() {
        let source = include_str!("windows.rs");
        let start = source.find("fn execute_process(").unwrap();
        let end = source[start..].find("fn copy_file(").unwrap() + start;
        let implementation = &source[start..end];
        let cancel = implementation
            .find("cancel_requested")
            .expect("cancellation check");
        let terminate = implementation[cancel..]
            .find("IGuestProcess::Terminate")
            .expect("termination request");
        let error = implementation[cancel..]
            .find("guest process canceled")
            .expect("cancellation result");
        assert!(terminate < error);
    }
}
