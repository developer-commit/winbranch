use serde::{Deserialize, Serialize};
use std::{fmt, path::PathBuf, str::FromStr};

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

impl BaseSpec {
    /// Validates the product contract shared by the JSON schema, sample
    /// recipes, and the orchestrator. Deserialization alone only establishes
    /// field shape; this method establishes the values WinBranch can honor.
    pub fn validate_contract(&self) -> Result<(), String> {
        if self.schema_version != 2 {
            return Err("base spec schema_version must be 2".to_owned());
        }
        validate_contract_identifier("project", &self.project)?;
        validate_contract_identifier("base", &self.base_id)?;
        validate_contract_identifier("credential", &self.windows.credential_id)?;
        if self.snapshot_name != "frozen-base" {
            return Err("snapshot_name must be frozen-base".to_owned());
        }
        if self.iso.id.is_some() == self.iso.path.is_some() {
            return Err("base spec iso requires exactly one of id or path".to_owned());
        }
        if let Some(id) = self.iso.id.as_deref() {
            validate_contract_identifier("iso.id", id)?;
        }
        if let Some(path) = self.iso.path.as_deref()
            && path.as_os_str().is_empty()
        {
            return Err("iso.path must not be empty".to_owned());
        }
        if !self.vm.name.starts_with("[SEALED] ") || self.vm.name.len() <= "[SEALED] ".len() {
            return Err("vm.name must start with '[SEALED] '".to_owned());
        }
        if !(1..=32).contains(&self.vm.cpu)
            || !(2048..=131_072).contains(&self.vm.memory_mb)
            || !(32..=2_048).contains(&self.vm.disk_gb)
        {
            return Err(
                "base VM limits are cpu 1..=32, memory_mb 2048..=131072, and disk_gb 32..=2048"
                    .to_owned(),
            );
        }
        if self.vm.group != "/WinBranch/Templates" {
            return Err("vm.group must be /WinBranch/Templates".to_owned());
        }
        if self.windows.username.is_empty() {
            return Err("windows.username must not be empty".to_owned());
        }
        if self
            .windows
            .hostname
            .as_deref()
            .is_some_and(|hostname| hostname.chars().count() > 15)
        {
            return Err("windows.hostname must be at most 15 characters".to_owned());
        }
        if !self.windows.install_guest_additions {
            return Err("base creation requires Windows Guest Additions installation".to_owned());
        }
        if self.guest_agent.service_name != "WinBranchAgent" {
            return Err("guest_agent.service_name must be WinBranchAgent".to_owned());
        }
        if self.timeouts.install_seconds == 0 || self.timeouts.guest_control_seconds == 0 {
            return Err("timeout values must be greater than zero".to_owned());
        }
        if !(1..=16).contains(&self.resources.max_running_branches) {
            return Err("resources.max_running_branches must be between 1 and 16".to_owned());
        }
        if self.resources.min_host_free_after_start_mb < 1_024 {
            return Err("resources.min_host_free_after_start_mb must be at least 1024".to_owned());
        }
        Ok(())
    }
}

fn validate_contract_identifier(kind: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || !value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        return Err(format!(
            "{kind} must contain only ASCII letters, digits, '-' and '_'"
        ));
    }
    Ok(())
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

impl BaseState {
    pub fn allows_transition_to(self, next: Self) -> bool {
        if self == next {
            return true;
        }
        if matches!(
            next,
            Self::Failed | Self::Drifted | Self::EnvironmentBlocked
        ) {
            return true;
        }
        match self {
            Self::Planned => matches!(next, Self::IsoVerified),
            Self::IsoVerified => matches!(next, Self::CreatingVm | Self::Installing),
            Self::CreatingVm => matches!(next, Self::IsoVerified | Self::Installing),
            Self::Installing => matches!(
                next,
                Self::IsoVerified | Self::GuestControlReady | Self::Preparing | Self::Snapshotting
            ),
            Self::NeedsUserAction => matches!(
                next,
                Self::Installing | Self::GuestControlReady | Self::Preparing | Self::Snapshotting
            ),
            Self::GuestControlReady => matches!(next, Self::Preparing | Self::AgentReady),
            Self::AgentReady => matches!(next, Self::Preparing | Self::ShuttingDown),
            Self::Preparing => matches!(
                next,
                Self::GuestControlReady | Self::AgentReady | Self::ShuttingDown
            ),
            Self::ShuttingDown => matches!(next, Self::Snapshotting),
            Self::Snapshotting => matches!(next, Self::Sealed),
            Self::Failed | Self::EnvironmentBlocked => matches!(
                next,
                Self::IsoVerified
                    | Self::Installing
                    | Self::GuestControlReady
                    | Self::Preparing
                    | Self::ShuttingDown
                    | Self::Snapshotting
            ),
            Self::Sealed | Self::BaseDirty | Self::Drifted => false,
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

impl NativeBranchState {
    pub fn allows_transition_to(self, next: Self) -> bool {
        if self == next {
            return true;
        }
        if matches!(
            next,
            Self::Failed | Self::Drifted | Self::EnvironmentBlocked
        ) {
            return true;
        }
        match self {
            Self::Planned => matches!(next, Self::Cloning),
            Self::Cloning => matches!(next, Self::Booting | Self::GuestControlReady),
            Self::Configuring | Self::Booting => matches!(next, Self::GuestControlReady),
            Self::GuestControlReady => matches!(next, Self::AgentReady),
            Self::AgentReady => matches!(
                next,
                Self::GuestControlReady
                    | Self::ApplyingUpdate
                    | Self::Ready
                    | Self::NeedsUserAction
            ),
            Self::ApplyingUpdate | Self::ApplyingUpdates => matches!(
                next,
                Self::GuestControlReady
                    | Self::Rebooting
                    | Self::RebootRequired
                    | Self::Verifying
                    | Self::Ready
                    | Self::NeedsUserAction
            ),
            Self::Rebooting | Self::RebootRequired => matches!(
                next,
                Self::GuestControlReady
                    | Self::ApplyingUpdate
                    | Self::Verifying
                    | Self::Ready
                    | Self::NeedsUserAction
            ),
            Self::Verifying => {
                matches!(
                    next,
                    Self::GuestControlReady | Self::Ready | Self::NeedsUserAction
                )
            }
            Self::NeedsUserAction => matches!(
                next,
                Self::GuestControlReady
                    | Self::ApplyingUpdate
                    | Self::Rebooting
                    | Self::Verifying
                    | Self::Ready
            ),
            Self::Ready => matches!(next, Self::GuestControlReady | Self::ApplyingUpdate),
            Self::Failed | Self::EnvironmentBlocked => matches!(
                next,
                Self::Cloning
                    | Self::Booting
                    | Self::GuestControlReady
                    | Self::AgentReady
                    | Self::ApplyingUpdate
                    | Self::Rebooting
                    | Self::Verifying
                    | Self::Ready
                    | Self::NeedsUserAction
            ),
            Self::ApplyingDrivers => {
                matches!(next, Self::Rebooting | Self::Verifying | Self::Ready)
            }
            Self::ConfiguringDebug | Self::Collecting | Self::Drifted => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::{fs, path::Path};

    #[test]
    fn base_spec_never_contains_a_password_field() {
        let yaml = r#"
schema_version: 2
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
schema_version: 2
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

    #[test]
    fn research_vm_resources_and_bounded_concurrency_are_configurable() {
        let yaml = r#"
schema_version: 2
project: lab
base_id: research
iso: { path: windows.iso }
vm: { name: "[SEALED] research", cpu: 16, memory_mb: 32768, disk_gb: 512 }
windows: { username: vmadmin, credential_id: lab-admin }
resources: { max_running_branches: 4, min_host_free_after_start_mb: 1536 }
"#;
        let spec: BaseSpec = serde_yaml::from_str(yaml).unwrap();
        spec.validate_contract().unwrap();
        assert_eq!(spec.vm.cpu, 16);
        assert_eq!(spec.vm.memory_mb, 32_768);
        assert_eq!(spec.vm.disk_gb, 512);
        assert_eq!(spec.resources.max_running_branches, 4);
    }

    #[test]
    fn every_sample_recipe_matches_schema_and_runtime_contract() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace = manifest.join("../..");
        let schema: Value = serde_json::from_str(
            &fs::read_to_string(workspace.join("schemas/base.schema.json")).unwrap(),
        )
        .unwrap();
        let mut recipes = fs::read_dir(workspace.join("recipes"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "yaml")
            })
            .collect::<Vec<_>>();
        recipes.sort();
        assert!(!recipes.is_empty());
        for path in recipes {
            let text = fs::read_to_string(&path).unwrap();
            let yaml: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
            let value = serde_json::to_value(yaml).unwrap();
            assert!(
                schema_accepts(&schema, &schema, &value),
                "JSON schema rejected {}",
                path.display()
            );
            let spec: BaseSpec = serde_yaml::from_str(&text).unwrap();
            spec.validate_contract()
                .unwrap_or_else(|error| panic!("runtime rejected {}: {error}", path.display()));
        }
    }

    #[test]
    fn schema_and_runtime_reject_the_same_high_risk_configuration_drift() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace = manifest.join("../..");
        let schema: Value = serde_json::from_str(
            &fs::read_to_string(workspace.join("schemas/base.schema.json")).unwrap(),
        )
        .unwrap();
        let base_text = fs::read_to_string(workspace.join("recipes/example.yaml")).unwrap();
        let yaml: serde_yaml::Value = serde_yaml::from_str(&base_text).unwrap();
        let base = serde_json::to_value(yaml).unwrap();

        let mut cases = Vec::new();
        let mut missing_version = base.clone();
        missing_version
            .as_object_mut()
            .unwrap()
            .remove("schema_version");
        cases.push(missing_version);

        let mut removed_field = base.clone();
        removed_field
            .as_object_mut()
            .unwrap()
            .insert("classic_debug_tools".to_owned(), json!({"enabled": true}));
        cases.push(removed_field);

        let mut low_reserve = base.clone();
        low_reserve["resources"]["min_host_free_after_start_mb"] = json!(512);
        cases.push(low_reserve);

        let mut ambiguous_iso = base.clone();
        ambiguous_iso["iso"]["id"] = json!("registered-iso");
        cases.push(ambiguous_iso);

        let mut unsupported_concurrency = base;
        unsupported_concurrency["resources"]["max_running_branches"] = json!(17);
        cases.push(unsupported_concurrency);

        for value in cases {
            assert!(!schema_accepts(&schema, &schema, &value));
            let runtime = serde_json::from_value::<BaseSpec>(value)
                .map_err(|error| error.to_string())
                .and_then(|spec| spec.validate_contract());
            assert!(runtime.is_err());
        }
    }

    fn schema_accepts(root: &Value, schema: &Value, value: &Value) -> bool {
        if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            let Some(target) = reference.strip_prefix("#/").and_then(|path| {
                path.split('/')
                    .try_fold(root, |current, component| current.get(component))
            }) else {
                return false;
            };
            return schema_accepts(root, target, value);
        }
        if let Some(constant) = schema.get("const")
            && constant != value
        {
            return false;
        }
        if let Some(values) = schema.get("enum").and_then(Value::as_array)
            && !values.contains(value)
        {
            return false;
        }
        if let Some(types) = schema.get("type")
            && !schema_type_matches(types, value)
        {
            return false;
        }
        if let Some(minimum) = schema.get("minimum").and_then(Value::as_u64)
            && value.as_u64().is_none_or(|number| number < minimum)
        {
            return false;
        }
        if let Some(maximum) = schema.get("maximum").and_then(Value::as_u64)
            && value.as_u64().is_none_or(|number| number > maximum)
        {
            return false;
        }
        if let Some(minimum) = schema.get("minLength").and_then(Value::as_u64)
            && value
                .as_str()
                .is_none_or(|text| text.chars().count() < minimum as usize)
        {
            return false;
        }
        if let Some(maximum) = schema.get("maxLength").and_then(Value::as_u64)
            && value
                .as_str()
                .is_none_or(|text| text.chars().count() > maximum as usize)
        {
            return false;
        }
        if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
            let Some(text) = value.as_str() else {
                return false;
            };
            let matched = match pattern {
                "^[A-Za-z0-9_-]+$" => {
                    !text.is_empty()
                        && text.chars().all(|character| {
                            character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
                        })
                }
                "^\\[SEALED\\] .+" => {
                    text.starts_with("[SEALED] ") && text.len() > "[SEALED] ".len()
                }
                _ => false,
            };
            if !matched {
                return false;
            }
        }
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            let Some(object) = value.as_object() else {
                return false;
            };
            if required
                .iter()
                .filter_map(Value::as_str)
                .any(|field| !object.contains_key(field))
            {
                return false;
            }
        }
        if schema.get("additionalProperties") == Some(&Value::Bool(false))
            && let (Some(object), Some(properties)) = (
                value.as_object(),
                schema.get("properties").and_then(Value::as_object),
            )
            && object.keys().any(|field| !properties.contains_key(field))
        {
            return false;
        }
        if let (Some(object), Some(properties)) = (
            value.as_object(),
            schema.get("properties").and_then(Value::as_object),
        ) {
            for (field, field_value) in object {
                if let Some(field_schema) = properties.get(field)
                    && !schema_accepts(root, field_schema, field_value)
                {
                    return false;
                }
            }
        }
        if let Some(negated) = schema.get("not")
            && schema_accepts(root, negated, value)
        {
            return false;
        }
        if let Some(branches) = schema.get("oneOf").and_then(Value::as_array)
            && branches
                .iter()
                .filter(|branch| schema_accepts(root, branch, value))
                .count()
                != 1
        {
            return false;
        }
        true
    }

    fn schema_type_matches(types: &Value, value: &Value) -> bool {
        let matches_type = |kind: &str| match kind {
            "object" => value.is_object(),
            "string" => value.is_string(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "boolean" => value.is_boolean(),
            "null" => value.is_null(),
            _ => false,
        };
        match types {
            Value::String(kind) => matches_type(kind),
            Value::Array(kinds) => kinds.iter().filter_map(Value::as_str).any(matches_type),
            _ => false,
        }
    }
}
