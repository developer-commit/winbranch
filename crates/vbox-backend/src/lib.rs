mod native;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fmt, fs,
    path::{Path, PathBuf},
    process::Command,
    str::FromStr,
};
use winbranch_hypervisor::{HypervisorBackend, IsoInspection, MachineSummary, ProgressReport};

pub use native::NativeVBoxBackend;
pub use winbranch_hypervisor::TakeBranchSnapshotSpec;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// Kept only so archived pre-retirement contract reports remain readable.
    Legacy,
    Native,
}

impl fmt::Display for BackendKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Legacy => "legacy",
            Self::Native => "native",
        })
    }
}

impl FromStr for BackendKind {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "legacy" => bail!(
                "legacy is archival-only after the virtualbox_rs backend retirement; use native"
            ),
            "native" | "raw" => Ok(Self::Native),
            _ => bail!("unknown VirtualBox backend {value:?}; expected native"),
        }
    }
}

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

/// Serialization shape retained for archived native-vs-legacy contract reports.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContractHostEnvironment {
    pub architecture: String,
    pub virtualbox_version: String,
    pub virtualbox_api_version: u32,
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
pub struct ProcessMetrics {
    pub handle_count: u64,
    pub working_set_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IsoDetectionSmokeReport {
    pub iterations: u32,
    pub inspection: IsoInspection,
    pub before: ProcessMetrics,
    pub after: ProcessMetrics,
    pub handle_growth: i64,
    pub working_set_growth_bytes: i64,
    pub obvious_growth: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendContractReport {
    pub implementation: BackendKind,
    pub environment: ContractHostEnvironment,
    pub machines: Vec<MachineSummary>,
    pub iso_smoke: Option<IsoDetectionSmokeReport>,
    pub abi_gate: AbiGateReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContractComparisonReport {
    pub legacy_implementation: BackendKind,
    pub native_implementation: BackendKind,
    pub environment_matches: bool,
    pub machine_inventory_matches: bool,
    pub iso_metadata_matches: bool,
    pub abi_semantics_match: bool,
    pub equivalent: bool,
}

pub fn connect_backend(kind: BackendKind) -> Result<Box<dyn HypervisorBackend>> {
    match kind {
        BackendKind::Legacy => bail!(
            "the legacy virtualbox_rs backend has been retired after native live contract validation; use native"
        ),
        BackendKind::Native => Ok(Box::new(NativeVBoxBackend::connect()?)),
    }
}

/// Native is the default only after its ISO/list/ABI methods passed the exact
/// same live contract as the transitional adapter on VirtualBox 7.2.6.
pub fn connect_default_backend() -> Result<Box<dyn HypervisorBackend>> {
    let kind = std::env::var("WINBRANCH_VBOX_BACKEND")
        .ok()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(BackendKind::Native);
    match kind {
        BackendKind::Legacy => bail!("legacy is archival-only; use the native VirtualBox adapter"),
        BackendKind::Native => Ok(Box::new(NativeVBoxBackend::connect()?)),
    }
}

pub fn run_backend_contract(
    kind: BackendKind,
    iso_path: Option<&Path>,
    gate_directory: &Path,
    smoke_iterations: u32,
) -> Result<BackendContractReport> {
    let backend = connect_backend(kind)?;
    let host = backend.host_environment();
    let environment = ContractHostEnvironment {
        architecture: host.architecture,
        virtualbox_version: host.hypervisor_version,
        virtualbox_api_version: host.hypervisor_api_version,
    };
    let machines = backend.list_machines()?;
    let iso_smoke = iso_path
        .map(|path| inspect_iso_smoke(backend.as_ref(), path, smoke_iterations))
        .transpose()?;
    drop(backend);

    let abi_gate = match kind {
        BackendKind::Legacy => unreachable!("legacy execution is rejected by connect_backend"),
        BackendKind::Native => NativeVBoxBackend::connect()?.run_abi_gate(gate_directory)?,
    };
    let report = BackendContractReport {
        implementation: kind,
        environment,
        machines,
        iso_smoke,
        abi_gate,
    };
    validate_backend_contract(&report)?;
    Ok(report)
}

fn inspect_iso_smoke(
    backend: &dyn HypervisorBackend,
    path: &Path,
    iterations: u32,
) -> Result<IsoDetectionSmokeReport> {
    if iterations == 0 {
        bail!("ISO detection smoke test requires at least one iteration");
    }
    let inspection = backend.inspect_iso(path)?;
    let expected = backend.detect_iso(&inspection.canonical_path)?;
    let before = current_process_metrics()?;
    for iteration in 0..iterations {
        let actual = backend
            .detect_iso(&inspection.canonical_path)
            .with_context(|| format!("ISO detection iteration {iteration} failed"))?;
        if actual != expected {
            bail!("ISO detection iteration {iteration} returned inconsistent metadata");
        }
    }
    let after = current_process_metrics()?;
    let handle_growth = signed_delta(after.handle_count, before.handle_count);
    let working_set_growth_bytes = signed_delta(after.working_set_bytes, before.working_set_bytes);
    let obvious_growth = handle_growth > 16 || working_set_growth_bytes > 64 * 1024 * 1024;
    Ok(IsoDetectionSmokeReport {
        iterations,
        inspection,
        before,
        after,
        handle_growth,
        working_set_growth_bytes,
        obvious_growth,
    })
}

pub fn run_iso_smoke(
    kind: BackendKind,
    path: &Path,
    iterations: u32,
) -> Result<IsoDetectionSmokeReport> {
    let backend = connect_backend(kind)?;
    inspect_iso_smoke(backend.as_ref(), path, iterations)
}

pub fn validate_backend_contract(report: &BackendContractReport) -> Result<()> {
    let runtime = &report.abi_gate.runtime;
    if runtime.major != 7 || runtime.minor != 2 || runtime.api_major != 7 || runtime.api_minor != 2
    {
        bail!("backend contract requires VirtualBox runtime and API 7.2");
    }
    if report.environment.architecture != "x86_64" {
        bail!("backend contract requires an x86_64 host");
    }
    if !report.abi_gate.client_shutdown {
        bail!("backend contract did not shut the VirtualBox client down cleanly");
    }
    for (name, progress) in [
        ("storage_create", &report.abi_gate.storage_create),
        ("storage_delete", &report.abi_gate.storage_delete),
        ("machine_delete", &report.abi_gate.machine_delete),
    ] {
        if !progress.completed || progress.canceled || progress.result_code < 0 {
            bail!("backend contract progress {name} was not successful: {progress:?}");
        }
    }
    if report
        .abi_gate
        .machines_after
        .iter()
        .any(|machine| machine.id == report.abi_gate.test_machine.id)
    {
        bail!("ABI gate test machine remained registered after cleanup");
    }
    if let Some(smoke) = &report.iso_smoke {
        if smoke.obvious_growth {
            bail!("repeated ISO detection showed obvious handle or memory growth");
        }
        if smoke.inspection.os_type_id.is_empty() || smoke.inspection.images.is_empty() {
            bail!("ISO detection did not return the required OS/image metadata");
        }
    }
    Ok(())
}

pub fn compare_backend_contracts(
    legacy: &BackendContractReport,
    native: &BackendContractReport,
) -> Result<ContractComparisonReport> {
    validate_backend_contract(legacy)?;
    validate_backend_contract(native)?;
    if legacy.implementation != BackendKind::Legacy || native.implementation != BackendKind::Native
    {
        bail!("contract comparison requires legacy then native reports");
    }
    let environment_matches = legacy.environment == native.environment;
    let machine_inventory_matches = legacy.machines == native.machines;
    let iso_metadata_matches = match (&legacy.iso_smoke, &native.iso_smoke) {
        (Some(left), Some(right)) => {
            left.iterations == right.iterations && left.inspection == right.inspection
        }
        (None, None) => true,
        _ => false,
    };
    let left_gate = &legacy.abi_gate;
    let right_gate = &native.abi_gate;
    let progress_semantics = |progress: &ProgressReport| {
        (
            progress.completed,
            progress.canceled,
            progress.result_code,
            progress.error_info.is_some(),
        )
    };
    let abi_semantics_match = left_gate.runtime == right_gate.runtime
        && left_gate.machines_before == right_gate.machines_before
        && left_gate.saved_cpu == right_gate.saved_cpu
        && left_gate.saved_memory_mb == right_gate.saved_memory_mb
        && progress_semantics(&left_gate.storage_create)
            == progress_semantics(&right_gate.storage_create)
        && progress_semantics(&left_gate.storage_delete)
            == progress_semantics(&right_gate.storage_delete)
        && progress_semantics(&left_gate.machine_delete)
            == progress_semantics(&right_gate.machine_delete)
        && left_gate.machines_after == right_gate.machines_after
        && left_gate.client_shutdown == right_gate.client_shutdown;
    let equivalent = environment_matches
        && machine_inventory_matches
        && iso_metadata_matches
        && abi_semantics_match;
    if !equivalent {
        bail!("legacy and native VirtualBox contract reports are not semantically equivalent");
    }
    Ok(ContractComparisonReport {
        legacy_implementation: legacy.implementation,
        native_implementation: native.implementation,
        environment_matches,
        machine_inventory_matches,
        iso_metadata_matches,
        abi_semantics_match,
        equivalent,
    })
}

fn signed_delta(after: u64, before: u64) -> i64 {
    i64::try_from(after).unwrap_or(i64::MAX) - i64::try_from(before).unwrap_or(i64::MAX)
}

fn current_process_metrics() -> Result<ProcessMetrics> {
    let pid = std::process::id();
    let script = format!(
        "$p=Get-Process -Id {pid}; [Console]::Out.Write(('{{0}},{{1}}' -f $p.HandleCount,$p.WorkingSet64))"
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .context("failed to query process metrics with PowerShell")?;
    if !output.status.success() {
        bail!(
            "process metrics query failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let text = String::from_utf8(output.stdout)?.trim().to_owned();
    let (handles, working_set) = text
        .split_once(',')
        .with_context(|| format!("unexpected process metrics output: {text:?}"))?;
    Ok(ProcessMetrics {
        handle_count: handles.trim().parse()?,
        working_set_bytes: working_set.trim().parse()?,
    })
}

pub fn discover_isos(workspace: &Path) -> Result<Vec<PathBuf>> {
    let mut results = Vec::new();
    visit(workspace, workspace, &mut results)?;
    results.sort();
    Ok(results)
}

fn visit(root: &Path, directory: &Path, results: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(directory)
        .with_context(|| format!("failed to read directory {}", directory.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            let relative = path.strip_prefix(root).unwrap_or(&path);
            let first = relative.components().next().map(|part| part.as_os_str());
            if first.is_some_and(|part| {
                matches!(
                    part.to_string_lossy().as_ref(),
                    "target" | ".git" | "vendor" | "state" | "artifacts"
                )
            }) {
                continue;
            }
            visit(root, &path, results)?;
        } else if file_type.is_file()
            && path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("iso"))
        {
            results.push(fs::canonicalize(&path)?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_is_case_insensitive_and_skips_build_outputs() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("a.ISO"), b"iso").unwrap();
        fs::create_dir(temp.path().join("target")).unwrap();
        fs::write(temp.path().join("target").join("ignored.iso"), b"iso").unwrap();
        let files = discover_isos(temp.path()).unwrap();
        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("a.ISO"));
    }

    #[test]
    fn backend_kind_accepts_raw_as_native_alias() {
        assert_eq!("raw".parse::<BackendKind>().unwrap(), BackendKind::Native);
    }

    #[test]
    fn legacy_backend_cannot_be_selected_for_execution() {
        assert!("legacy".parse::<BackendKind>().is_err());
        assert!(connect_backend(BackendKind::Legacy).is_err());
    }
}
