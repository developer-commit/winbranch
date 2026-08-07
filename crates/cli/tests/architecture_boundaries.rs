use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("CLI crate must be located below the workspace root")
        .to_path_buf()
}

fn metadata() -> Value {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1"])
        .current_dir(workspace_root())
        .output()
        .expect("cargo metadata must start");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("cargo metadata must return JSON")
}

fn production_dependencies(metadata: &Value, package: &str) -> BTreeSet<String> {
    let package = metadata["packages"]
        .as_array()
        .expect("metadata packages must be an array")
        .iter()
        .find(|candidate| candidate["name"].as_str() == Some(package))
        .unwrap_or_else(|| panic!("workspace metadata omitted package {package}"));
    package["dependencies"]
        .as_array()
        .expect("package dependencies must be an array")
        .iter()
        .filter(|dependency| dependency["kind"].is_null())
        .filter_map(|dependency| dependency["name"].as_str().map(str::to_owned))
        .collect()
}

fn production_dependents(metadata: &Value, dependency: &str) -> BTreeSet<String> {
    metadata["packages"]
        .as_array()
        .expect("metadata packages must be an array")
        .iter()
        .filter_map(|package| {
            let name = package["name"].as_str()?;
            production_dependencies(metadata, name)
                .contains(dependency)
                .then(|| name.to_owned())
        })
        .collect()
}

fn rust_sources(root: &Path) -> String {
    let mut source = String::new();
    for entry in fs::read_dir(root).expect("source directory must be readable") {
        let path = entry.expect("source entry must be readable").path();
        if path.is_dir() {
            source.push_str(&rust_sources(&path));
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
            source.push_str(&fs::read_to_string(path).expect("Rust source must be readable"));
        }
    }
    source
}

#[test]
fn raw_virtualbox_dependency_is_confined_to_the_safe_facade() {
    let metadata = metadata();
    assert_eq!(
        production_dependents(&metadata, "vbox_raw"),
        BTreeSet::from(["winbranch-vbox".to_owned()])
    );
    assert_eq!(
        production_dependents(&metadata, "winbranch-vbox"),
        BTreeSet::from(["winbranch-vbox-backend".to_owned()])
    );
}

#[test]
fn application_and_orchestrator_do_not_depend_on_the_virtualbox_adapter() {
    let metadata = metadata();
    assert!(
        !production_dependencies(&metadata, "winbranch-application")
            .contains("winbranch-vbox-backend")
    );
    assert!(
        !production_dependencies(&metadata, "winbranch-orchestrator")
            .contains("winbranch-vbox-backend")
    );
}

#[test]
fn cli_production_depends_on_application_instead_of_internal_layers() {
    let metadata = metadata();
    let dependencies = production_dependencies(&metadata, "winbranch-cli");
    for forbidden in [
        "winbranch-domain",
        "winbranch-hypervisor",
        "winbranch-orchestrator",
        "winbranch-state",
    ] {
        assert!(
            !dependencies.contains(forbidden),
            "CLI production dependency bypasses application: {forbidden}"
        );
    }

    let execution = fs::read_to_string(
        workspace_root()
            .join("crates")
            .join("application")
            .join("src")
            .join("execution.rs"),
    )
    .expect("application execution source must exist");
    assert!(!execution.contains("pub record: OperationRecord"));
    assert!(execution.contains("pub handle: OperationHandle"));
}

#[test]
fn production_virtualbox_backend_has_one_contract_and_no_json_dto_bridge() {
    let source_root = workspace_root()
        .join("crates")
        .join("vbox-backend")
        .join("src");
    assert!(!source_root.join("project.rs").exists());
    let source = ["lib.rs", "native.rs"]
        .into_iter()
        .map(|name| fs::read_to_string(source_root.join(name)).expect("backend source must exist"))
        .collect::<String>();
    for forbidden in [
        "ProjectVBoxBackend",
        "trait VBoxBackend",
        "impl VBoxBackend",
        "serde_json::to_value",
        "serde_json::from_value",
    ] {
        assert!(
            !source.contains(forbidden),
            "production VirtualBox backend contains retired bridge {forbidden}"
        );
    }
    assert!(source.contains("impl HypervisorBackend for NativeVBoxBackend"));
}

#[test]
fn virtualbox_representation_details_stay_below_the_orchestrator_boundary() {
    let root = workspace_root().join("crates");
    let source = [
        root.join("application").join("src"),
        root.join("orchestrator").join("src"),
    ]
    .into_iter()
    .map(|path| rust_sources(&path))
    .collect::<String>();

    for forbidden in [
        "virtualbox_path(",
        "restore_drill_log_diagnostics(",
        "VBOX_INSTALL_PATH",
        "VBoxGuestAdditions.iso",
        ".join(\"VBox.log\")",
        "device_type == 3",
        "device_type != 3",
        "host_mode == 1",
        "host_mode != 1",
        "session_state_code == 1",
        "session_state_code != 1",
    ] {
        assert!(
            !source.contains(forbidden),
            "VirtualBox representation detail escaped its adapter: {forbidden}"
        );
    }
}

#[test]
fn application_cannot_bypass_orchestrator_through_a_public_state_accessor() {
    let root = workspace_root().join("crates");
    let context = fs::read_to_string(root.join("orchestrator").join("src").join("context.rs"))
        .expect("orchestrator context source must exist");
    assert!(!context.contains("pub fn store("));
    assert!(!context.contains("store_mut("));

    let application = rust_sources(&root.join("application").join("src"));
    assert!(
        !application.contains("orchestrator.store()"),
        "application bypasses the orchestrator boundary through its state store"
    );
}

#[test]
fn orchestrator_feature_implementations_keep_distinct_module_owners() {
    let source_root = workspace_root()
        .join("crates")
        .join("orchestrator")
        .join("src");
    let module_root = source_root.join("native");
    for module in [
        "agent_runtime.rs",
        "agent_transport.rs",
        "artifact.rs",
        "base.rs",
        "branch.rs",
        "debug.rs",
        "guest.rs",
        "identity.rs",
        "lifecycle.rs",
        "payload.rs",
    ] {
        assert!(
            module_root.join(module).is_file(),
            "orchestrator feature module is missing: {module}"
        );
    }

    let native =
        fs::read_to_string(source_root.join("native.rs")).expect("native source must be readable");
    for moved_method in [
        "pub fn scan_isos",
        "pub fn artifact_list",
        "pub fn payload_stage",
        "pub fn screenshot_branch",
        "pub fn agent_tcp_enable",
        "pub fn driver_inventory",
        "pub fn create_branch",
        "pub fn create_base",
    ] {
        assert!(
            !native
                .lines()
                .any(|line| line.starts_with(&format!("    {moved_method}"))),
            "feature implementation returned to native.rs: {moved_method}"
        );
    }
}
